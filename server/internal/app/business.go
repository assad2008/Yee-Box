package app

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/stream"
)

type tunnelError struct {
	status int
	code   string
	err    error
}

func (e *tunnelError) Error() string {
	if e.err != nil {
		return e.code + ": " + e.err.Error()
	}
	return e.code
}

func (e *tunnelError) Unwrap() error { return e.err }

func mapTunnelCode(code string) (int, string) {
	switch code {
	case "NOT_FOUND", "STALE_RULE":
		return http.StatusNotFound, "not found"
	case "DEVICE_UNAVAILABLE", "DEVICE_DISABLED", "DEVICE_EXPIRED", "MAINTENANCE",
		"RULE_PAUSED", "ADMISSION_DENIED", "DEVICE_PAUSED", "BLOCKED", "QUOTA_EXCEEDED", "QUEUE_FULL":
		return http.StatusServiceUnavailable, "service unavailable"
	case "PAIR_TIMEOUT", "QUEUE_TIMEOUT", "OPEN_QUEUE_FULL":
		return http.StatusGatewayTimeout, "pairing timeout"
	case "TARGET_DENIED", "TARGET_REFUSED", "TARGET_TIMEOUT", "DNS_FAILED",
		"TLS_VERIFY_FAILED", "DATA_TLS_TIMEOUT", "NETWORK_REVIEW_REQUIRED":
		return http.StatusBadGateway, "upstream failed"
	}
	return http.StatusBadGateway, "upstream failed"
}

// BusinessAddr returns the bound business HTTP listener address, if running.
func (a *App) BusinessAddr() net.Addr {
	a.businessMu.Lock()
	defer a.businessMu.Unlock()
	if a.businessLn == nil {
		return nil
	}
	return a.businessLn.Addr()
}

func (a *App) startBusiness() error {
	cfg := a.cfg.Load()
	listenAddr := ""
	if cfg != nil && cfg.BusinessAddr.Port() != 0 {
		listenAddr = cfg.BusinessAddr.String()
	}
	if a.opts.BusinessListen != "" {
		listenAddr = a.opts.BusinessListen
	}
	if listenAddr == "" {
		return nil
	}
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return fmt.Errorf("business listen %s: %w", listenAddr, err)
	}
	srv := &http.Server{
		Handler:           a.BusinessHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	a.businessMu.Lock()
	a.businessLn = ln
	a.businessSrv = srv
	a.businessMu.Unlock()
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

func (a *App) stopBusiness() {
	a.businessMu.Lock()
	srv := a.businessSrv
	ln := a.businessLn
	a.businessSrv = nil
	a.businessLn = nil
	a.businessMu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

// BusinessHandler returns the HTTP handler for the business listener. It only
// accepts loopback proxy connections and reconstructs visitor metadata from
// trusted headers set by the local Nginx.
func (a *App) BusinessHandler() http.Handler {
	return http.HandlerFunc(a.handleBusiness)
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return ip.IsLoopback()
}

func validUpgradeRequest(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	conn := strings.ToLower(r.Header.Get("Connection"))
	has := false
	for _, part := range strings.Split(conn, ",") {
		if strings.TrimSpace(part) == "upgrade" {
			has = true
			break
		}
	}
	if !has {
		return false
	}
	return r.Header.Get("Sec-WebSocket-Key") != "" && r.Header.Get("Sec-WebSocket-Version") == "13"
}

func writeShortError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

func (a *App) resolveBusinessHost(host string) (string, string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, p, err := net.SplitHostPort(host); err == nil {
		if p != "443" && p != "80" {
			return "", ""
		}
		host = h
	}
	if host == "" || strings.Contains(host, ":") {
		return "", ""
	}
	suffix := a.DomainSuffix()
	want := "." + suffix
	if !strings.HasSuffix(host, want) {
		return "", ""
	}
	label := strings.TrimSuffix(host, want)
	if !protocol.ValidSubdomainLabel(label) {
		return "", ""
	}
	return host, label
}

func visitorAddr(r *http.Request, route *domainRoute) netip.AddrPort {
	ip := netip.Addr{}
	if s := strings.TrimSpace(r.Header.Get("X-Real-IP")); s != "" {
		if v, err := netip.ParseAddr(s); err == nil && v.Is4() && !v.Is4In6() {
			ip = v
		}
	}
	if !ip.IsValid() {
		host, portStr, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
			portStr = ""
		}
		if v, err := netip.ParseAddr(host); err == nil && v.Is4() && !v.Is4In6() {
			ip = v
		}
		if port, err := strconv.Atoi(portStr); err == nil && port >= 1 && port <= 65535 {
			return netip.AddrPortFrom(ip, uint16(port))
		}
	}
	if !ip.IsValid() {
		ip = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	port := 1
	if s := strings.TrimSpace(r.Header.Get("X-Real-Port")); s != "" {
		if p, err := strconv.Atoi(s); err == nil && p >= 1 && p <= 65535 {
			port = p
		}
	}
	return netip.AddrPortFrom(ip, uint16(port))
}

func (a *App) routeAvailable(route *domainRoute) (int, string) {
	if route == nil || route.Rule == nil || !route.Rule.Alive() ||
		route.Control == nil || !route.Control.Active() ||
		route.Control.ControlID() != route.ControlID {
		return http.StatusNotFound, "not found"
	}
	cur := a.lookupDomainRoute(route.Host)
	if cur == nil || cur.Instance != route.Instance {
		return http.StatusNotFound, "not found"
	}
	if !route.Control.AdmissionAllowed() {
		return http.StatusServiceUnavailable, "device offline or paused"
	}
	if allowed, _ := a.AllowDomainConnection(route.DeviceID, route.RuleID); !allowed {
		return http.StatusServiceUnavailable, "service unavailable"
	}
	return 0, ""
}

type halfCloseConn interface {
	net.Conn
	CloseWrite() error
}

func (a *App) openDomainStream(ctx context.Context, route *domainRoute, remote netip.AddrPort) (halfCloseConn, error) {
	if status, msg := a.routeAvailable(route); status != 0 {
		return nil, &tunnelError{status: status, code: "ROUTE_UNAVAILABLE", err: errors.New(msg)}
	}
	business, tunnel := stream.NewPipe()
	code, ok := a.sessions.AcceptAndWait(ctx, route.Rule, tunnel, remote, a.now())
	if !ok {
		_ = business.Close()
		status, msg := mapTunnelCode(code)
		return nil, &tunnelError{status: status, code: code, err: errors.New(msg)}
	}
	return business, nil
}

func (a *App) handleBusiness(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) {
		writeShortError(w, http.StatusForbidden, "forbidden")
		return
	}
	host, label := a.resolveBusinessHost(r.Host)
	if host == "" {
		writeShortError(w, http.StatusNotFound, "not found")
		return
	}
	route := a.lookupDomainRoute(host)
	if route == nil {
		// A currently owned label whose device/rule is offline or has not
		// synchronized yet is unavailable (503); historical or unknown labels
		// are not found (404).
		if a.domainOwnerCurrent(label) {
			writeShortError(w, http.StatusServiceUnavailable, "service unavailable")
			return
		}
		writeShortError(w, http.StatusNotFound, "not found")
		return
	}
	if status, msg := a.routeAvailable(route); status != 0 {
		writeShortError(w, status, msg)
		return
	}
	if route.ServiceType == "tcp" {
		a.handleTCPDomain(w, r, route)
		return
	}
	a.proxyDomainHTTP(w, r, route)
}

func (a *App) handleTCPDomain(w http.ResponseWriter, r *http.Request, route *domainRoute) {
	if validUpgradeRequest(r) {
		if r.URL.Path != "/_yb/tcp" {
			writeShortError(w, http.StatusNotFound, "not found")
			return
		}
		a.handleTCPWebSocket(w, r, route)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeShortError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>YeeBox TCP 连接说明</title>
<h1>%s</h1>
<p>这是原生 TCP 服务规则。请使用配套连接工具把该 HTTPS 地址转换为本地端口，例如：</p>
<pre>yeebox-connect %s 127.0.0.1:2222</pre>
<p>工具仅在本机回环监听，所有数据经 <code>https://%s/_yb/tcp</code> 加密传输。</p>`,
		route.Host, hostURL(route.Host), route.Host)
}

func hostURL(host string) string { return "https://" + host + "/_yb/tcp" }

func stripCookieDomain(v string) string {
	parts := strings.Split(v, ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if len(t) >= 7 && strings.EqualFold(t[:7], "domain=") {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, ";")
}

func rewriteLocation(loc, publicHost, internalHost string) string {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return loc
	}
	if strings.HasPrefix(loc, "//") {
		loc = "https:" + loc
	}
	u, err := url.Parse(loc)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return loc
	}
	public := strings.ToLower(publicHost)
	h := strings.ToLower(u.Hostname())
	if h == public {
		u.Scheme = "https"
		return u.String()
	}
	// Only rewrite redirects that point at the current backend (or obvious
	// private/internal destinations); keep unrelated external HTTP/HTTPS redirects.
	rewrite := internalHost != "" && strings.EqualFold(h, internalHost)
	if !rewrite {
		if ip, perr := netip.ParseAddr(h); perr == nil &&
			(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
			rewrite = true
		}
	}
	if !rewrite && !strings.Contains(h, ".") {
		rewrite = true
	}
	if !rewrite {
		return loc
	}
	u.Scheme = "https"
	u.Host = publicHost
	return u.String()
}

type domainVisitorCtxKey struct{}

func withDomainVisitor(ctx context.Context, remote netip.AddrPort) context.Context {
	return context.WithValue(ctx, domainVisitorCtxKey{}, remote)
}

func domainVisitorFromContext(ctx context.Context) netip.AddrPort {
	if v, ok := ctx.Value(domainVisitorCtxKey{}).(netip.AddrPort); ok && v.IsValid() {
		return v
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 1)
}

// domainHTTPProxy owns the pooled origin transport for one route instance.
// Pooling is strictly per control/rule/generation instance and idle
// connections are closed as soon as the route is replaced or removed, so a
// connection can never be shared across devices or generations. Per-request
// visitor headers are still rebuilt from the incoming request context.
type domainHTTPProxy struct {
	proxy     *httputil.ReverseProxy
	transport *http.Transport
}

func (p *domainHTTPProxy) CloseIdle() {
	if p != nil && p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}

func newDomainHTTPProxy(a *App, route *domainRoute) *domainHTTPProxy {
	maxConns := 1
	idleTimeout := 45 * time.Second
	if route != nil && route.Rule != nil {
		if n := route.Rule.MaxSessions(); n > 0 {
			maxConns = n
		}
		if d := route.Rule.IdleTimeout(); d > 0 {
			// Expire pooled connections slightly before the relay idle timer
			// so a new request never picks a tunnel session already closing.
			if d > 5*time.Second {
				idleTimeout = d - 5*time.Second
			} else {
				idleTimeout = d / 2
			}
		}
	}
	if idleTimeout < time.Second {
		idleTimeout = time.Second
	}
	tr := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        maxConns,
		MaxIdleConnsPerHost: maxConns,
		MaxConnsPerHost:     maxConns,
		IdleConnTimeout:     idleTimeout,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			remote := domainVisitorFromContext(ctx)
			conn, err := a.openDomainStream(ctx, route, remote)
			if err != nil {
				return nil, err
			}
			if route.ServiceType == "https" {
				cfg := &tls.Config{
					MinVersion: tls.VersionTLS12,
					ServerName: route.TLSName,
					RootCAs:    a.upstreamRoots,
				}
				tconn := tls.Client(conn, cfg)
				hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err := tconn.HandshakeContext(hctx)
				cancel()
				if err != nil {
					_ = conn.Close()
					return nil, &tunnelError{status: http.StatusBadGateway, code: "TLS_VERIFY_FAILED", err: err}
				}
				return tconn, nil
			}
			return conn, nil
		},
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			remote := domainVisitorFromContext(pr.In.Context())
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = route.Host
			pr.Out.Host = route.Host
			pr.Out.Header.Set("X-Forwarded-Host", route.Host)
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-For", remote.Addr().String())
			pr.Out.Header.Set("X-Real-IP", remote.Addr().String())
		},
		Transport:     tr,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			if loc := resp.Header.Get("Location"); loc != "" {
				internalHost := ""
				if route.ServiceType == "https" {
					internalHost = route.TLSName
				}
				resp.Header.Set("Location", rewriteLocation(loc, route.Host, internalHost))
			}
			if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 {
				resp.Header.Del("Set-Cookie")
				for _, c := range cookies {
					resp.Header.Add("Set-Cookie", stripCookieDomain(c))
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			var te *tunnelError
			if errors.As(err, &te) {
				msg := "upstream failed"
				switch te.status {
				case http.StatusNotFound:
					msg = "not found"
				case http.StatusServiceUnavailable:
					msg = "service unavailable"
				case http.StatusGatewayTimeout:
					msg = "pairing timeout"
				case http.StatusBadGateway:
					msg = "upstream failed"
				}
				writeShortError(w, te.status, msg)
				return
			}
			writeShortError(w, http.StatusBadGateway, "upstream failed")
		},
	}
	return &domainHTTPProxy{proxy: rp, transport: tr}
}

func (a *App) proxyDomainHTTP(w http.ResponseWriter, r *http.Request, route *domainRoute) {
	remote := visitorAddr(r, route)
	p := route.httpProxy
	if p == nil {
		// Defensive fallback for routes not created through addDomainRoute.
		p = newDomainHTTPProxy(a, route)
		defer p.CloseIdle()
	}
	p.proxy.ServeHTTP(w, r.WithContext(withDomainVisitor(r.Context(), remote)))
}

// --- minimal RFC 6455 server for /_yb/tcp ------------------------------------

func wsAcceptKey(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func writeWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var hdr [10]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	i := 2
	switch {
	case n < 126:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		i = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		i = 10
	}
	if _, err := w.Write(hdr[:i]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readWSFrame(r *bufio.Reader) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	fin := hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(b[:])
	}
	if length > 1<<20 {
		return 0, nil, errors.New("websocket frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	if !fin {
		// Assemble fragmented continuation frames.
		for {
			var oh [2]byte
			if _, err = io.ReadFull(r, oh[:]); err != nil {
				return 0, nil, err
			}
			if oh[0]&0x0f != 0 {
				return 0, nil, errors.New("invalid continuation")
			}
			m := oh[1]&0x80 != 0
			l := uint64(oh[1] & 0x7f)
			if l == 126 {
				var b [2]byte
				if _, err = io.ReadFull(r, b[:]); err != nil {
					return 0, nil, err
				}
				l = uint64(binary.BigEndian.Uint16(b[:]))
			} else if l == 127 {
				var b [8]byte
				if _, err = io.ReadFull(r, b[:]); err != nil {
					return 0, nil, err
				}
				l = binary.BigEndian.Uint64(b[:])
			}
			if uint64(len(payload))+l > 1<<20 {
				return 0, nil, errors.New("websocket frame too large")
			}
			var mk [4]byte
			if m {
				if _, err = io.ReadFull(r, mk[:]); err != nil {
					return 0, nil, err
				}
			}
			part := make([]byte, l)
			if _, err = io.ReadFull(r, part); err != nil {
				return 0, nil, err
			}
			if m {
				for i := range part {
					part[i] ^= mk[i%4]
				}
			}
			payload = append(payload, part...)
			if oh[0]&0x80 != 0 {
				break
			}
		}
	}
	return opcode, payload, nil
}

func (a *App) handleTCPWebSocket(w http.ResponseWriter, r *http.Request, route *domainRoute) {
	remote := visitorAddr(r, route)
	streamConn, err := a.openDomainStream(r.Context(), route, remote)
	if err != nil {
		status := http.StatusBadGateway
		msg := "upstream failed"
		var te *tunnelError
		if errors.As(err, &te) {
			status = te.status
			switch status {
			case http.StatusNotFound:
				msg = "not found"
			case http.StatusServiceUnavailable:
				msg = "service unavailable"
			case http.StatusGatewayTimeout:
				msg = "pairing timeout"
			}
		}
		writeShortError(w, status, msg)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = streamConn.Close()
		writeShortError(w, http.StatusInternalServerError, "upgrade unsupported")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		_ = streamConn.Close()
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		_ = streamConn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		_ = streamConn.Close()
		return
	}
	var writeMu sync.Mutex
	sendFrame := func(op byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		err := writeWSFrame(conn, op, payload)
		_ = conn.SetWriteDeadline(time.Time{})
		return err
	}
	// Protocol inside binary frames: 0x01 data, 0x02 half-close (FIN), 0x03 reset.
	var wg sync.WaitGroup
	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = streamConn.Close()
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
		})
	}
	var stateMu sync.Mutex
	clientFin, serverFin := false, false
	markFin := func(fromClient bool) {
		stateMu.Lock()
		if fromClient {
			clientFin = true
		} else {
			serverFin = true
		}
		both := clientFin && serverFin
		stateMu.Unlock()
		if both {
			// Both TCP directions ended cleanly; send a close frame and release
			// both sides only after the peer's half-close has been forwarded.
			_ = sendFrame(0x8, nil)
			closeAll()
		}
	}
	wg.Add(2)
	go func() { // WebSocket client -> tunnel stream
		defer wg.Done()
		defer closeAll()
		for {
			op, payload, err := readWSFrame(rw.Reader)
			if err != nil {
				return
			}
			switch op {
			case 0x2: // binary
				if len(payload) == 0 {
					continue
				}
				switch payload[0] {
				case 0x01:
					if len(payload) > 1 {
						if _, err := streamConn.Write(payload[1:]); err != nil {
							_ = sendFrame(0x2, []byte{0x03})
							return
						}
					}
				case 0x02:
					_ = streamConn.CloseWrite()
					markFin(true)
				case 0x03:
					_ = sendFrame(0x2, []byte{0x03})
					return
				}
			case 0x8: // close
				_ = sendFrame(0x8, nil)
				return
			case 0x9: // ping
				_ = sendFrame(0xA, payload)
			case 0xA: // pong
			case 0x1: // text ignored for TCP framing; treat as reset
				return
			}
		}
	}()
	go func() { // tunnel stream -> WebSocket client
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			n, err := streamConn.Read(buf)
			if n > 0 {
				msg := make([]byte, 1+n)
				msg[0] = 0x01
				copy(msg[1:], buf[:n])
				if werr := sendFrame(0x2, msg); werr != nil {
					closeAll()
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					if ferr := sendFrame(0x2, []byte{0x02}); ferr != nil {
						closeAll()
						return
					}
					markFin(false)
				} else {
					_ = sendFrame(0x2, []byte{0x03})
					closeAll()
				}
				return
			}
		}
	}()
	wg.Wait()
	closeAll()
}

// keep imports used if build tags change
var _ = policy.DeviceModeDomain
