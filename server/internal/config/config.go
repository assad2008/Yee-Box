// Package config parses and validates the YeeBox node policy file strictly
// (section 7.1 of the design document).
package config

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"yeebox/server/internal/protocol"
)

const (
	// MaxPortRanges is the per-device limit on authorized port ranges.
	MaxPortRanges = 8
	// MaxSourceCidrs is the per-device limit on authorized source CIDRs.
	MaxSourceCidrs = 8
	// MaxTokenHashes is the per-device limit on backup token hashes.
	MaxTokenHashes = 2
	// MaxDeviceRules is the per-device limit on enabled rules.
	MaxDeviceRules = 16
	// MaxDeviceSessions is the per-device session cap.
	MaxDeviceSessions = 4
	// MaxConfigBytes bounds the policy file size.
	MaxConfigBytes = 1 << 20
)

const (
	ModeLegacy = "legacy"
	ModeDomain = "domain"
)

// Device is one authorized device entry.
type Device struct {
	ID            string   `json:"id"`
	InternalID    string   `json:"internalId,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	Enabled       bool     `json:"enabled"`
	TokenHashes   []string `json:"tokenHashes"`
	PortRanges    [][2]int `json:"portRanges"`
	SourceCidrs   []string `json:"sourceCidrs"`
	MaxRules      int      `json:"maxRules"`
	MaxSessions   int      `json:"maxSessions"`
	MaxPending    int      `json:"maxPending"`
	MaxQueued     int      `json:"maxQueued"`
	BandwidthKbps int      `json:"bandwidthKbps"`

	sourcePrefixes []netip.Prefix
}

// IsDomain reports whether this device uses the domain-mode protocol.
func (d *Device) IsDomain() bool { return d != nil && d.Mode == ModeDomain }

// AuthorizedPort reports whether port is inside one of the device's port
// ranges (inclusive).
func (d *Device) AuthorizedPort(port int) bool {
	for _, r := range d.PortRanges {
		if port >= r[0] && port <= r[1] {
			return true
		}
	}
	return false
}

// AllowsSourcePrefix reports whether p is contained in one of the device's
// authorized source CIDRs.
func (d *Device) AllowsSourcePrefix(p netip.Prefix) bool {
	for _, dp := range d.sourcePrefixes {
		if dp.Bits() <= p.Bits() && dp.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// SourcePrefixes returns the parsed authorized source prefixes.
func (d *Device) SourcePrefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(d.sourcePrefixes))
	copy(out, d.sourcePrefixes)
	return out
}

// AuthorizedPortCount returns the number of ports covered by PortRanges.
func (d *Device) AuthorizedPortCount() int {
	n := 0
	for _, r := range d.PortRanges {
		n += r[1] - r[0] + 1
	}
	return n
}

// Config is a validated node policy snapshot. It is immutable after loading.
type Config struct {
	Listen         string
	PublicBind     string
	CertFile       string
	KeyFile        string
	PolicyFile     string
	BusinessListen string
	UpstreamCAFile string
	ReservedPorts  []int
	MaxSessions    int
	MaxPending     int
	MaxQueued      int
	QueueTimeoutMs int
	Devices        []Device

	// Derived fields.
	ListenAddr     netip.AddrPort
	PublicBindAddr netip.Addr
	BusinessAddr   netip.AddrPort
	ReservedSet    map[int]struct{}
	Certificate    *tls.Certificate

	devicesByID       map[string]*Device
	devicesByHash     map[string]*Device
	devicesByInternal map[string]*Device
}

// Device looks up a device by id.
func (c *Config) Device(id string) (*Device, bool) {
	d, ok := c.devicesByID[id]
	return d, ok
}

// DeviceByTokenHash locates a device by a configured SHA-256 token digest.
func (c *Config) DeviceByTokenHash(hash string) (*Device, bool) {
	if c == nil {
		return nil, false
	}
	d, ok := c.devicesByHash[hash]
	return d, ok
}

// DeviceByInternalID locates a device by its stable server-side internal id.
func (c *Config) DeviceByInternalID(internalID string) (*Device, bool) {
	if c == nil || internalID == "" {
		return nil, false
	}
	d, ok := c.devicesByInternal[internalID]
	return d, ok
}

// SumMaxRules returns the sum of device maxRules (listener budget).
func (c *Config) SumMaxRules() int {
	n := 0
	for i := range c.Devices {
		n += c.Devices[i].MaxRules
	}
	return n
}

// ReservesPort reports whether port is listed in reservedPorts or equals the
// control listen port.
func (c *Config) ReservesPort(port int) bool {
	if _, ok := c.ReservedSet[port]; ok {
		return true
	}
	if port == int(c.ListenAddr.Port()) {
		return true
	}
	return c.BusinessAddr.Port() != 0 && port == int(c.BusinessAddr.Port())
}

type configWire struct {
	Listen         *string       `json:"listen"`
	PublicBind     *string       `json:"publicBind"`
	CertFile       *string       `json:"certFile"`
	KeyFile        *string       `json:"keyFile"`
	PolicyFile     *string       `json:"policyFile"`
	BusinessListen *string       `json:"businessListen"`
	UpstreamCAFile *string       `json:"upstreamCaFile"`
	ReservedPorts  *[]int        `json:"reservedPorts"`
	MaxSessions    *int          `json:"maxSessions"`
	MaxPending     *int          `json:"maxPending"`
	MaxQueued      *int          `json:"maxQueued"`
	QueueTimeoutMs *int          `json:"queueTimeoutMs"`
	Devices        *[]deviceWire `json:"devices"`
}

type deviceWire struct {
	ID            *string   `json:"id"`
	InternalID    *string   `json:"internalId"`
	Mode          *string   `json:"mode"`
	Enabled       *bool     `json:"enabled"`
	TokenHashes   *[]string `json:"tokenHashes"`
	PortRanges    *[][]int  `json:"portRanges"`
	SourceCidrs   *[]string `json:"sourceCidrs"`
	MaxRules      *int      `json:"maxRules"`
	MaxSessions   *int      `json:"maxSessions"`
	MaxPending    *int      `json:"maxPending"`
	MaxQueued     *int      `json:"maxQueued"`
	BandwidthKbps *int      `json:"bandwidthKbps"`
}

func reqField[T any](p *T, name string) (T, error) {
	var zero T
	if p == nil {
		return zero, fmt.Errorf("missing or null required field %q", name)
	}
	return *p, nil
}

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("config %s: not a regular file", path)
	}
	if st.Size() > MaxConfigBytes {
		return nil, fmt.Errorf("config %s: file too large (%d bytes)", path, st.Size())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// Parse strictly parses and validates a JSON config document.
func Parse(data []byte) (*Config, error) { return parse(data, false) }

// ParseManaged allows an empty authorization list only for a managed node.
func ParseManaged(data []byte) (*Config, error) { return parse(data, true) }
func parse(data []byte, managed bool) (*Config, error) {
	if len(data) > MaxConfigBytes {
		return nil, fmt.Errorf("config too large (%d bytes)", len(data))
	}
	var w configWire
	if err := protocol.DecodeStrict(data, &w); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	listen, err := reqField(w.Listen, "listen")
	if err != nil {
		return nil, err
	}
	publicBind, err := reqField(w.PublicBind, "publicBind")
	if err != nil {
		return nil, err
	}
	certFile, err := reqField(w.CertFile, "certFile")
	if err != nil {
		return nil, err
	}
	keyFile, err := reqField(w.KeyFile, "keyFile")
	if err != nil {
		return nil, err
	}
	reserved, err := reqField(w.ReservedPorts, "reservedPorts")
	if err != nil {
		return nil, err
	}
	maxSessions, err := reqField(w.MaxSessions, "maxSessions")
	if err != nil {
		return nil, err
	}
	maxPending, err := reqField(w.MaxPending, "maxPending")
	if err != nil {
		return nil, err
	}
	maxQueued, err := reqField(w.MaxQueued, "maxQueued")
	if err != nil {
		return nil, err
	}
	queueTimeoutMs, err := reqField(w.QueueTimeoutMs, "queueTimeoutMs")
	if err != nil {
		return nil, err
	}
	policyFile := ""
	if w.PolicyFile != nil {
		policyFile = *w.PolicyFile
	}
	businessListen := ""
	if w.BusinessListen != nil {
		businessListen = *w.BusinessListen
	}
	upstreamCA := ""
	if w.UpstreamCAFile != nil {
		upstreamCA = *w.UpstreamCAFile
	}
	cfg := &Config{
		Listen:            listen,
		PublicBind:        publicBind,
		CertFile:          certFile,
		KeyFile:           keyFile,
		PolicyFile:        policyFile,
		BusinessListen:    businessListen,
		UpstreamCAFile:    upstreamCA,
		MaxSessions:       maxSessions,
		MaxPending:        maxPending,
		MaxQueued:         maxQueued,
		QueueTimeoutMs:    queueTimeoutMs,
		ReservedSet:       make(map[int]struct{}),
		devicesByID:       make(map[string]*Device),
		devicesByHash:     make(map[string]*Device),
		devicesByInternal: make(map[string]*Device),
	}
	if policyFile != "" {
		if w.Devices != nil {
			return nil, fmt.Errorf("policyFile and devices are mutually exclusive")
		}
		if policyFile != strings.TrimSpace(policyFile) || len(policyFile) > 4096 {
			return nil, fmt.Errorf("policyFile: invalid path")
		}
		if err := cfg.validateTopLevel(reserved); err != nil {
			return nil, err
		}
		if err := cfg.loadCertificate(); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	if w.Devices == nil {
		return nil, fmt.Errorf("missing or null required field \"devices\"")
	}
	rawDevices := *w.Devices

	if err := cfg.validateTopLevel(reserved); err != nil {
		return nil, err
	}
	if err := cfg.loadCertificate(); err != nil {
		return nil, err
	}
	if len(rawDevices) == 0 && !managed {
		return nil, fmt.Errorf("devices: at least one device authorization is required")
	}
	cfg.Devices = make([]Device, 0, len(rawDevices))
	seenIDs := make(map[string]struct{}, len(rawDevices))
	for i := range rawDevices {
		dev, err := cfg.validateDevice(&rawDevices[i], i)
		if err != nil {
			return nil, err
		}
		if _, dup := seenIDs[dev.ID]; dup {
			return nil, fmt.Errorf("devices[%d]: duplicate device id %q", i, dev.ID)
		}
		seenIDs[dev.ID] = struct{}{}
		cfg.Devices = append(cfg.Devices, dev)
	}
	for i := range cfg.Devices {
		cfg.devicesByID[cfg.Devices[i].ID] = &cfg.Devices[i]
		if cfg.Devices[i].InternalID != "" {
			if _, dup := cfg.devicesByInternal[cfg.Devices[i].InternalID]; dup {
				return nil, fmt.Errorf("devices[%d](%s): duplicate internalId", i, cfg.Devices[i].ID)
			}
			cfg.devicesByInternal[cfg.Devices[i].InternalID] = &cfg.Devices[i]
		}
		for _, h := range cfg.Devices[i].TokenHashes {
			if h == strings.Repeat("0", 64) {
				continue // sentinel digest for token-less drafts
			}
			if _, dup := cfg.devicesByHash[h]; dup {
				return nil, fmt.Errorf("devices[%d](%s): duplicate token hash", i, cfg.Devices[i].ID)
			}
			cfg.devicesByHash[h] = &cfg.Devices[i]
		}
	}
	if err := checkDescriptorBudget(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) validateTopLevel(reserved []int) error {
	ap, err := parseListen(c.Listen)
	if err != nil {
		return err
	}
	c.ListenAddr = ap
	pb, err := parsePublicBind(c.PublicBind)
	if err != nil {
		return err
	}
	c.PublicBindAddr = pb
	if c.CertFile == "" {
		return fmt.Errorf("certFile: must not be empty")
	}
	if c.KeyFile == "" {
		return fmt.Errorf("keyFile: must not be empty")
	}
	if len(reserved) > 65535 {
		return fmt.Errorf("reservedPorts: too many entries")
	}
	c.ReservedPorts = append([]int(nil), reserved...)
	for i, p := range reserved {
		if p < 1 || p > 65535 {
			return fmt.Errorf("reservedPorts[%d]: port %d out of range 1..65535", i, p)
		}
		if _, dup := c.ReservedSet[p]; dup {
			return fmt.Errorf("reservedPorts[%d]: duplicate port %d", i, p)
		}
		c.ReservedSet[p] = struct{}{}
	}
	if c.MaxSessions < 1 || c.MaxSessions > 1024 {
		return fmt.Errorf("maxSessions: %d out of range 1..1024", c.MaxSessions)
	}
	if c.MaxPending < 1 || c.MaxPending > c.MaxSessions {
		return fmt.Errorf("maxPending: %d must be 1..maxSessions (%d)", c.MaxPending, c.MaxSessions)
	}
	if c.MaxQueued < 0 || c.MaxQueued > c.MaxSessions {
		return fmt.Errorf("maxQueued: %d must be 0..maxSessions (%d)", c.MaxQueued, c.MaxSessions)
	}
	if c.QueueTimeoutMs < 0 || c.QueueTimeoutMs > 2000 {
		return fmt.Errorf("queueTimeoutMs: %d out of range 0..2000", c.QueueTimeoutMs)
	}
	if c.BusinessListen != "" {
		bp, err := parseListen(c.BusinessListen)
		if err != nil {
			return fmt.Errorf("businessListen: %v", err)
		}
		if !bp.Addr().IsLoopback() {
			return fmt.Errorf("businessListen: must be a loopback IPv4 address")
		}
		if bp.Port() == c.ListenAddr.Port() {
			return fmt.Errorf("businessListen: conflicts with access listen port")
		}
		c.BusinessAddr = bp
	}
	if c.UpstreamCAFile != "" && (len(c.UpstreamCAFile) > 4096 || c.UpstreamCAFile != strings.TrimSpace(c.UpstreamCAFile)) {
		return fmt.Errorf("upstreamCaFile: invalid path")
	}
	return nil
}

func (c *Config) loadCertificate() error {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return fmt.Errorf("certFile/keyFile: invalid TLS certificate or private key: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return fmt.Errorf("certFile: no certificate found")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("certFile: parse certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("certFile: certificate is not yet valid (NotBefore %s)", leaf.NotBefore.Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("certFile: certificate has expired (NotAfter %s)", leaf.NotAfter.Format(time.RFC3339))
	}
	cert.Leaf = leaf
	c.Certificate = &cert
	return nil
}

func (c *Config) validateDevice(w *deviceWire, idx int) (Device, error) {
	prefix := fmt.Sprintf("devices[%d]", idx)
	id, err := reqField(w.ID, prefix+".id")
	if err != nil {
		return Device{}, err
	}
	if !protocol.ValidID(id) {
		return Device{}, fmt.Errorf("%s.id: %q does not match ^[a-z0-9][a-z0-9_-]{0,31}$", prefix, id)
	}
	prefix = fmt.Sprintf("devices[%d](%s)", idx, id)
	mode := ModeLegacy
	if w.Mode != nil {
		mode = *w.Mode
	}
	if mode != ModeLegacy && mode != ModeDomain {
		return Device{}, fmt.Errorf("%s.mode: must be legacy or domain", prefix)
	}
	domain := mode == ModeDomain
	internalID := ""
	if w.InternalID != nil {
		internalID = *w.InternalID
		if len(internalID) > 64 {
			return Device{}, fmt.Errorf("%s.internalId: too long", prefix)
		}
	}
	if internalID == "" {
		// Inline configs have no policy store; keep a stable non-empty internal
		// identity so domain binding and label ownership work in that mode too.
		internalID = "inline_" + id
	}
	enabled, err := reqField(w.Enabled, prefix+".enabled")
	if err != nil {
		return Device{}, err
	}
	hashes, err := reqField(w.TokenHashes, prefix+".tokenHashes")
	if err != nil {
		return Device{}, err
	}
	if len(hashes) < 1 || len(hashes) > MaxTokenHashes {
		return Device{}, fmt.Errorf("%s.tokenHashes: need 1..%d hashes, got %d", prefix, MaxTokenHashes, len(hashes))
	}
	seenHash := make(map[string]struct{}, len(hashes))
	for i, h := range hashes {
		if !protocol.ValidTokenHash(h) {
			return Device{}, fmt.Errorf("%s.tokenHashes[%d]: must be 64 lowercase hex characters", prefix, i)
		}
		if _, dup := seenHash[h]; dup {
			return Device{}, fmt.Errorf("%s.tokenHashes[%d]: duplicate hash", prefix, i)
		}
		seenHash[h] = struct{}{}
	}
	var rawRanges [][]int
	if w.PortRanges != nil {
		rawRanges = *w.PortRanges
	}
	if len(rawRanges) > MaxPortRanges {
		return Device{}, fmt.Errorf("%s.portRanges: need 1..%d ranges, got %d", prefix, MaxPortRanges, len(rawRanges))
	}
	if !domain && len(rawRanges) < 1 {
		return Device{}, fmt.Errorf("%s.portRanges: legacy devices need 1..%d ranges", prefix, MaxPortRanges)
	}
	ranges := make([][2]int, 0, len(rawRanges))
	for i, pair := range rawRanges {
		if len(pair) != 2 {
			return Device{}, fmt.Errorf("%s.portRanges[%d]: must be [lo,hi]", prefix, i)
		}
		ranges = append(ranges, [2]int{pair[0], pair[1]})
	}
	if len(ranges) > 0 {
		if err := protocol.CheckPortRanges(ranges, MaxPortRanges); err != nil {
			return Device{}, fmt.Errorf("%s.portRanges: %v", prefix, err)
		}
		for i, r := range ranges {
			for p := range c.ReservedSet {
				if p >= r[0] && p <= r[1] {
					return Device{}, fmt.Errorf("%s.portRanges[%d]: [%d,%d] intersects reserved port %d", prefix, i, r[0], r[1], p)
				}
			}
			lp := int(c.ListenAddr.Port())
			if lp >= r[0] && lp <= r[1] {
				return Device{}, fmt.Errorf("%s.portRanges[%d]: [%d,%d] includes listen port %d", prefix, i, r[0], r[1], lp)
			}
			if bp := int(c.BusinessAddr.Port()); bp != 0 && bp >= r[0] && bp <= r[1] {
				return Device{}, fmt.Errorf("%s.portRanges[%d]: [%d,%d] includes business listen port %d", prefix, i, r[0], r[1], bp)
			}
		}
	}
	var srcCidrs []string
	if w.SourceCidrs != nil {
		srcCidrs = *w.SourceCidrs
	}
	if len(srcCidrs) > 0 {
		if err := protocol.CheckSourceCidrs(srcCidrs, MaxSourceCidrs); err != nil {
			return Device{}, fmt.Errorf("%s.sourceCidrs: %v", prefix, err)
		}
	} else if !domain {
		return Device{}, fmt.Errorf("%s.sourceCidrs: legacy devices need 1..%d entries", prefix, MaxSourceCidrs)
	}
	parsed := make([]netip.Prefix, 0, len(srcCidrs))
	for _, s := range srcCidrs {
		p, ok := protocol.ParseIPv4Prefix(s)
		if !ok {
			return Device{}, fmt.Errorf("%s.sourceCidrs: invalid CIDR %q", prefix, s)
		}
		parsed = append(parsed, p)
	}
	maxRules, err := reqField(w.MaxRules, prefix+".maxRules")
	if err != nil {
		return Device{}, err
	}
	limitRules := MaxDeviceRules
	if !domain {
		authPorts := 0
		for _, r := range ranges {
			authPorts += r[1] - r[0] + 1
		}
		if authPorts < limitRules {
			limitRules = authPorts
		}
	}
	if maxRules < 1 || maxRules > limitRules {
		return Device{}, fmt.Errorf("%s.maxRules: %d must be 1..%d", prefix, maxRules, limitRules)
	}
	maxSessions, err := reqField(w.MaxSessions, prefix+".maxSessions")
	if err != nil {
		return Device{}, err
	}
	limitSessions := MaxDeviceSessions
	if c.MaxSessions < limitSessions {
		limitSessions = c.MaxSessions
	}
	if maxSessions < 1 || maxSessions > limitSessions {
		return Device{}, fmt.Errorf("%s.maxSessions: %d must be 1..%d", prefix, maxSessions, limitSessions)
	}
	maxPending, err := reqField(w.MaxPending, prefix+".maxPending")
	if err != nil {
		return Device{}, err
	}
	if maxPending < 1 || maxPending > maxSessions {
		return Device{}, fmt.Errorf("%s.maxPending: %d must be 1..%d", prefix, maxPending, maxSessions)
	}
	maxQueued, err := reqField(w.MaxQueued, prefix+".maxQueued")
	if err != nil {
		return Device{}, err
	}
	if maxQueued < 0 || maxQueued > maxSessions {
		return Device{}, fmt.Errorf("%s.maxQueued: %d must be 0..%d", prefix, maxQueued, maxSessions)
	}
	bandwidth, err := reqField(w.BandwidthKbps, prefix+".bandwidthKbps")
	if err != nil {
		return Device{}, err
	}
	if !(bandwidth == 0 || (bandwidth >= 64 && bandwidth <= 100000)) {
		return Device{}, fmt.Errorf("%s.bandwidthKbps: %d must be 0 or 64..100000", prefix, bandwidth)
	}
	return Device{
		ID:             id,
		InternalID:     internalID,
		Mode:           mode,
		Enabled:        enabled,
		TokenHashes:    append([]string(nil), hashes...),
		PortRanges:     ranges,
		SourceCidrs:    append([]string(nil), srcCidrs...),
		MaxRules:       maxRules,
		MaxSessions:    maxSessions,
		MaxPending:     maxPending,
		MaxQueued:      maxQueued,
		BandwidthKbps:  bandwidth,
		sourcePrefixes: parsed,
	}, nil
}

func parseListen(s string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("listen: %q must be IPv4 host:port: %v", s, err)
	}
	addr, ok := protocol.ParseCanonicalIPv4(host)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("listen: host %q must be a canonical IPv4 address literal", host)
	}
	if portStr == "" || len(portStr) > 5 {
		return netip.AddrPort{}, fmt.Errorf("listen: invalid port %q", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return netip.AddrPort{}, fmt.Errorf("listen: invalid port %q", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || strconv.Itoa(port) != portStr || port < 1 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("listen: port %q out of range 1..65535", portStr)
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

func parsePublicBind(s string) (netip.Addr, error) {
	addr, ok := protocol.ParseCanonicalIPv4(s)
	if !ok {
		return netip.Addr{}, fmt.Errorf("publicBind: %q must be a canonical IPv4 address literal", s)
	}
	if addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, fmt.Errorf("publicBind: %q is not a valid unicast bind address", s)
	}
	return addr, nil
}

// DescriptorBudget computes the section 7.1 file descriptor budget:
// 1 + devices + Σ device.maxRules + 2*maxSessions + maxQueued + 16 + 64.
func DescriptorBudget(deviceCount, sumMaxRules, maxSessions, maxQueued int) int {
	return 1 + deviceCount + sumMaxRules + 2*maxSessions + maxQueued + 16 + 64
}

// Budget returns the descriptor budget required by this config.
func (c *Config) Budget() int {
	return DescriptorBudget(len(c.Devices), c.SumMaxRules(), c.MaxSessions, c.MaxQueued)
}

// checkBudget compares the config's descriptor budget with a soft limit.
func checkBudget(cfg *Config, softLimit uint64) error {
	budget := cfg.Budget()
	if uint64(budget) > softLimit {
		return fmt.Errorf("descriptor budget %d exceeds RLIMIT_NOFILE soft limit %d", budget, softLimit)
	}
	return nil
}
