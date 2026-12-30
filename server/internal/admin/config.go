package admin

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"yeebox/server/internal/config"
	"yeebox/server/internal/protocol"
)

const (
	ModeManage   = "manage"
	ModeReadOnly = "readOnly"
	// MaxBodyBytes bounds normal management write bodies (64 KiB).
	MaxBodyBytes = 64 << 10
	// MaxImportBytes bounds bulk import bodies (1 MiB).
	MaxImportBytes = 1 << 20
)

// WebhookChannel is a host-preconfigured notification target. URL and secret
// are never returned by the API.
type WebhookChannel struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

type adminConfigWire struct {
	Listen           *string           `json:"listen"`
	Origin           *string           `json:"origin"`
	CertFile         *string           `json:"certFile"`
	KeyFile          *string           `json:"keyFile"`
	StateDir         *string           `json:"stateDir"`
	Mode             *string           `json:"mode"`
	MonitorTokenHash *string           `json:"monitorTokenHash"`
	WebhookChannels  *[]WebhookChannel `json:"webhookChannels"`
}

// Config is the validated admin listener configuration.
type Config struct {
	Listen           string
	Origin           string
	CertFile         string
	KeyFile          string
	StateDir         string
	Mode             string
	MonitorTokenHash string
	WebhookChannels  []WebhookChannel

	ListenAddr netip.AddrPort
	OriginURL  *url.URL
	certMu     sync.RWMutex
	cert       *tls.Certificate
}

var channelIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// LoadConfig reads and validates an admin config file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("admin config %s: %w", path, err)
	}
	c, err := ParseConfig(data)
	if err != nil {
		return nil, fmt.Errorf("admin config %s: %w", path, err)
	}
	return c, nil
}

// ParseConfig strictly parses and validates an admin config document.
func ParseConfig(data []byte) (*Config, error) {
	var w adminConfigWire
	if err := protocol.DecodeStrict(data, &w); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	req := func(p *string, name string) (string, error) {
		if p == nil {
			return "", fmt.Errorf("missing required field %q", name)
		}
		return *p, nil
	}
	listen, err := req(w.Listen, "listen")
	if err != nil {
		return nil, err
	}
	origin, err := req(w.Origin, "origin")
	if err != nil {
		return nil, err
	}
	certFile, err := req(w.CertFile, "certFile")
	if err != nil {
		return nil, err
	}
	keyFile, err := req(w.KeyFile, "keyFile")
	if err != nil {
		return nil, err
	}
	stateDir, err := req(w.StateDir, "stateDir")
	if err != nil {
		return nil, err
	}
	mode, err := req(w.Mode, "mode")
	if err != nil {
		return nil, err
	}
	c := &Config{
		Listen: listen, Origin: origin, CertFile: certFile, KeyFile: keyFile,
		StateDir: stateDir, Mode: mode,
	}
	if w.MonitorTokenHash != nil {
		c.MonitorTokenHash = *w.MonitorTokenHash
	}
	if w.WebhookChannels != nil {
		c.WebhookChannels = append([]WebhookChannel(nil), (*w.WebhookChannels)...)
	}
	if err := c.prepare(time.Now()); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) prepare(now time.Time) error {
	if c.Mode != ModeManage && c.Mode != ModeReadOnly {
		return fmt.Errorf("mode: must be %q or %q", ModeManage, ModeReadOnly)
	}
	host, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen: must be host:port: %v", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("listen: management listener must be a loopback address (got %q)", host)
	}
	if portStr == "" || len(portStr) > 5 || strings.HasPrefix(portStr, "0") && len(portStr) > 1 {
		return fmt.Errorf("listen: invalid port %q", portStr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("listen: port out of range 1..65535")
	}
	c.ListenAddr = netip.AddrPortFrom(ip.Unmap(), uint16(port))

	u, err := url.Parse(c.Origin)
	if err != nil {
		return fmt.Errorf("origin: invalid URL: %v", err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("origin: must be an https origin without path, query or fragment")
	}
	c.OriginURL = u
	if strings.TrimSpace(c.StateDir) == "" || strings.Contains(c.StateDir, "\x00") {
		return fmt.Errorf("stateDir: required")
	}
	if len(c.StateDir) > 2048 {
		return fmt.Errorf("stateDir: too long")
	}
	if c.MonitorTokenHash != "" && !protocol.ValidTokenHash(c.MonitorTokenHash) {
		return fmt.Errorf("monitorTokenHash: must be 64 lowercase hex characters")
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return fmt.Errorf("certFile/keyFile: %v", err)
	}
	if len(cert.Certificate) == 0 {
		return fmt.Errorf("certFile: no certificate found")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("certFile: %v", err)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("certFile: certificate is not currently valid")
	}
	cert.Leaf = leaf
	c.certMu.Lock()
	c.cert = &cert
	c.certMu.Unlock()
	seenCh := map[string]bool{}
	for i, ch := range c.WebhookChannels {
		if !channelIDRe.MatchString(ch.ID) || ch.ID == "inapp" {
			return fmt.Errorf("webhookChannels[%d].id: invalid", i)
		}
		if seenCh[ch.ID] {
			return fmt.Errorf("webhookChannels[%d].id: duplicate", i)
		}
		seenCh[ch.ID] = true
		if strings.TrimSpace(ch.Name) == "" {
			return fmt.Errorf("webhookChannels[%d].name: required", i)
		}
		u, err := url.Parse(ch.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return fmt.Errorf("webhookChannels[%d].url: must be https", i)
		}
	}
	return nil
}

// ValidateAgainstHost checks the admin listen port is reserved by the host
// config and does not intersect the access listener.
func (c *Config) ValidateAgainstHost(host *config.Config) error {
	if host == nil {
		return fmt.Errorf("admin: nil host config")
	}
	port := int(c.ListenAddr.Port())
	if host.ListenAddr.Port() == uint16(port) {
		return fmt.Errorf("admin listen port %d conflicts with access listen port", port)
	}
	if !host.ReservesPort(port) {
		return fmt.Errorf("admin listen port %d must be listed in host reservedPorts", port)
	}
	// Check all effective device ranges if available.
	for _, d := range host.Devices {
		if d.AuthorizedPort(port) {
			return fmt.Errorf("admin listen port %d intersects device %s portRanges", port, d.ID)
		}
	}
	return nil
}

// TLSConfig builds the server TLS configuration. Administrators authenticate
// with username and password; no client certificate is requested.
func (c *Config) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return c.CurrentCertificate(), nil
		},
	}
}

func (c *Config) currentCert() *tls.Certificate {
	c.certMu.RLock()
	defer c.certMu.RUnlock()
	return c.cert
}

// ReloadCertificate re-reads certFile/keyFile and returns the new certificate
// without touching active connections. On failure the old certificate stays.
func (c *Config) ReloadCertificate() (*x509.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("no certificate found")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate is not currently valid")
	}
	cert.Leaf = leaf
	c.certMu.Lock()
	c.cert = &cert
	c.certMu.Unlock()
	return leaf, nil
}

// CurrentCertificate returns the currently loaded admin certificate.
func (c *Config) CurrentCertificate() *tls.Certificate { return c.currentCert() }
