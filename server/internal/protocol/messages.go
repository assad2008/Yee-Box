package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	idRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	domainIDRe = regexp.MustCompile(`^[a-z2-7]{16}$`)
	labelRe    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	hex32Re    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hash64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	codeRe     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,39}$`)
	firmwareRe = regexp.MustCompile(`^[\x21-\x7e]{1,64}$`)
	hostnameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// ValidID checks the shared device/rule identifier format:
// ^[a-z0-9][a-z0-9_-]{0,31}$.
func ValidID(s string) bool { return idRe.MatchString(s) }

// ValidDomainDeviceID checks the 16-character lowercase Base32 device id
// reported by domain-mode ESP32 firmware (10 random bytes, RFC 4648 alphabet
// without padding).
func ValidDomainDeviceID(s string) bool { return domainIDRe.MatchString(s) }

// NormalizeSubdomainLabel trims ASCII whitespace and lowercases a candidate
// subdomain label. It returns ok=false when the normalized value is not a
// single DNS label of 1..63 letters, digits or hyphens with alphanumeric ends.
func NormalizeSubdomainLabel(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !labelRe.MatchString(s) {
		return "", false
	}
	return s, true
}

// ValidSubdomainLabel checks an already normalized lowercase DNS label.
func ValidSubdomainLabel(s string) bool { return labelRe.MatchString(s) }

// ValidTLSServerName checks a DNS hostname or canonical IPv4 literal used for
// upstream certificate verification.
func ValidTLSServerName(s string) bool {
	if _, ok := ParseCanonicalIPv4(s); ok {
		return true
	}
	return len(s) <= 253 && hostnameRe.MatchString(s)
}

// ValidHex32 checks a 16-byte lowercase hexadecimal identifier (controlId,
// sessionId).
func ValidHex32(s string) bool { return hex32Re.MatchString(s) }

// ValidTokenHash checks a 64-character lowercase SHA-256 hex digest.
func ValidTokenHash(s string) bool { return hash64Re.MatchString(s) }

// ValidCode checks an upper-case protocol code token such as AUTH_FAILED.
func ValidCode(s string) bool { return codeRe.MatchString(s) }

// ValidTicket checks a 43-character unpadded base64url encoding of exactly 32
// bytes in canonical form.
func ValidTicket(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(b) == s
}

// ValidFirmware checks the firmware version string field.
func ValidFirmware(s string) bool { return firmwareRe.MatchString(s) }

// ParseIPv4Prefix parses a canonical, network-masked IPv4 CIDR. It rejects
// IPv4-in-IPv6 forms, non-masked forms, non-canonical spellings and /0.
func ParseIPv4Prefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if !p.Addr().Is4() || p.Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	if p.Bits() < 1 || p.Bits() > 32 {
		return netip.Prefix{}, false
	}
	if p != p.Masked() {
		return netip.Prefix{}, false
	}
	if p.String() != s {
		return netip.Prefix{}, false
	}
	return p, true
}

// ParseCanonicalIPv4 parses a canonical dotted-quad IPv4 address string.
func ParseCanonicalIPv4(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	if !a.Is4() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, false
	}
	if a.String() != s {
		return netip.Addr{}, false
	}
	return a, true
}

func validBandwidthKbps(v int) bool {
	return v == 0 || (v >= 64 && v <= 100000)
}

func validPortRangePair(lo, hi int) bool {
	return lo >= 1024 && hi <= 65535 && lo <= hi
}

// CheckPortRanges validates a list of inclusive port ranges (1..8 entries,
// within 1024..65535, lo<=hi, no overlaps).
func CheckPortRanges(ranges [][2]int, maxRanges int) error {
	if len(ranges) < 1 || (maxRanges > 0 && len(ranges) > maxRanges) {
		return fmt.Errorf("portRanges must contain 1..%d ranges", maxRanges)
	}
	type span struct{ lo, hi int }
	spans := make([]span, 0, len(ranges))
	for _, r := range ranges {
		if !validPortRangePair(r[0], r[1]) {
			return fmt.Errorf("port range [%d,%d] out of bounds or inverted", r[0], r[1])
		}
		spans = append(spans, span{r[0], r[1]})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	for i := 1; i < len(spans); i++ {
		if spans[i].lo <= spans[i-1].hi {
			return fmt.Errorf("port ranges [%d,%d] and [%d,%d] overlap", spans[i-1].lo, spans[i-1].hi, spans[i].lo, spans[i].hi)
		}
	}
	return nil
}

// CheckSourceCidrs validates 1..8 canonical IPv4 CIDRs.
func CheckSourceCidrs(cidrs []string, maxCount int) error {
	if len(cidrs) < 1 || len(cidrs) > maxCount {
		return fmt.Errorf("sourceCidrs must contain 1..%d entries", maxCount)
	}
	seen := make(map[string]struct{}, len(cidrs))
	for _, c := range cidrs {
		if _, ok := ParseIPv4Prefix(c); !ok {
			return fmt.Errorf("invalid canonical IPv4 CIDR %q", c)
		}
		if _, dup := seen[c]; dup {
			return fmt.Errorf("duplicate CIDR %q", c)
		}
		seen[c] = struct{}{}
	}
	return nil
}

func ptrValue[T any](p *T, name string) (T, error) {
	var zero T
	if p == nil {
		return zero, errf(ReasonSchema, "missing required field %q", name)
	}
	return *p, nil
}

// ---------------------------------------------------------------------------
// Public message types (section 8.2).

// Capacity is the device's local capacity advertised in AUTH/PROBE.
type Capacity struct {
	MaxRules    int `json:"maxRules"`
	MaxSessions int `json:"maxSessions"`
	MaxPending  int `json:"maxPending"`
}

// Limits is the negotiated policy returned in AUTH_OK/PROBE_OK.
type Limits struct {
	PortRanges     [][2]int `json:"portRanges,omitempty"`
	SourceCidrs    []string `json:"sourceCidrs,omitempty"`
	MaxRules       int      `json:"maxRules"`
	MaxSessions    int      `json:"maxSessions"`
	MaxPending     int      `json:"maxPending"`
	BandwidthKbps  int      `json:"bandwidthKbps"`
	QueueTimeoutMs int      `json:"queueTimeoutMs"`
	MaxQueued      int      `json:"maxQueued"`
}

// Auth is AUTH (0x01) E->S.
type Auth struct {
	ReqID       uint32   `json:"-"`
	DeviceID    string   `json:"deviceId"`
	DeviceToken string   `json:"deviceToken"`
	Firmware    string   `json:"firmware"`
	Capacity    Capacity `json:"capacity"`
	Mode        string   `json:"mode,omitempty"`
}

func (*Auth) FrameType() Type            { return TypeAuth }
func (m *Auth) MessageRequestID() uint32 { return m.ReqID }

// AuthOK is AUTH_OK (0x02) S->E.
type AuthOK struct {
	ReqID        uint32 `json:"-"`
	ControlID    string `json:"controlId"`
	HeartbeatSec int    `json:"heartbeatSec"`
	DeadSec      int    `json:"deadSec"`
	Limits       Limits `json:"limits"`
	Mode         string `json:"mode,omitempty"`
}

func (*AuthOK) FrameType() Type            { return TypeAuthOK }
func (m *AuthOK) MessageRequestID() uint32 { return m.ReqID }

// Probe is PROBE (0x03) E->S.
type Probe struct {
	ReqID       uint32   `json:"-"`
	DeviceID    string   `json:"deviceId"`
	DeviceToken string   `json:"deviceToken"`
	Firmware    string   `json:"firmware"`
	Capacity    Capacity `json:"capacity"`
	Mode        string   `json:"mode,omitempty"`
}

func (*Probe) FrameType() Type            { return TypeProbe }
func (m *Probe) MessageRequestID() uint32 { return m.ReqID }

// ProbeOK is PROBE_OK (0x04) S->E.
type ProbeOK struct {
	ReqID  uint32 `json:"-"`
	Limits Limits `json:"limits"`
	Mode   string `json:"mode,omitempty"`
}

func (*ProbeOK) FrameType() Type            { return TypeProbeOK }
func (m *ProbeOK) MessageRequestID() uint32 { return m.ReqID }

// Ping is PING (0x05) E->S; body is {}.
type Ping struct {
	ReqID uint32 `json:"-"`
}

func (*Ping) FrameType() Type            { return TypePing }
func (m *Ping) MessageRequestID() uint32 { return m.ReqID }

// Pong is PONG (0x06) S->E; body is {}.
type Pong struct {
	ReqID uint32 `json:"-"`
}

func (*Pong) FrameType() Type            { return TypePong }
func (m *Pong) MessageRequestID() uint32 { return m.ReqID }

// Rule is one enabled rule entry in RULE_SYNC.
type Rule struct {
	ID             string   `json:"id"`
	Gen            uint32   `json:"gen"`
	ServiceType    string   `json:"serviceType,omitempty"`
	Subdomain      string   `json:"subdomain,omitempty"`
	TLSName        string   `json:"tlsName,omitempty"`
	RemotePort     int      `json:"remotePort,omitempty"`
	AllowedSources []string `json:"allowedSources,omitempty"`
	MaxSessions    int      `json:"maxSessions"`
	IdleTimeoutSec int      `json:"idleTimeoutSec"`
	BandwidthKbps  int      `json:"bandwidthKbps"`
}

// IsDomain reports whether the rule uses the domain-mode schema.
func (r Rule) IsDomain() bool { return r.ServiceType != "" }

// MarshalJSON emits either the legacy port/ACL rule schema or the domain-mode
// serviceType/subdomain/tlsName schema without mixing fields.
func (r Rule) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`{"id":`)
	id, _ := json.Marshal(r.ID)
	b.Write(id)
	b.WriteString(`,"gen":`)
	b.WriteString(strconv.FormatUint(uint64(r.Gen), 10))
	if r.IsDomain() {
		st, _ := json.Marshal(r.ServiceType)
		b.WriteString(`,"serviceType":`)
		b.Write(st)
		if r.Subdomain != "" {
			sub, _ := json.Marshal(r.Subdomain)
			b.WriteString(`,"subdomain":`)
			b.Write(sub)
		}
		if r.ServiceType == "https" && r.TLSName != "" {
			tls, _ := json.Marshal(r.TLSName)
			b.WriteString(`,"tlsName":`)
			b.Write(tls)
		}
	} else {
		b.WriteString(`,"remotePort":`)
		b.WriteString(strconv.Itoa(r.RemotePort))
		b.WriteString(`,"allowedSources":[`)
		for i, src := range r.AllowedSources {
			if i > 0 {
				b.WriteByte(',')
			}
			s, _ := json.Marshal(src)
			b.Write(s)
		}
		b.WriteByte(']')
	}
	b.WriteString(`,"maxSessions":`)
	b.WriteString(strconv.Itoa(r.MaxSessions))
	b.WriteString(`,"idleTimeoutSec":`)
	b.WriteString(strconv.Itoa(r.IdleTimeoutSec))
	b.WriteString(`,"bandwidthKbps":`)
	b.WriteString(strconv.Itoa(r.BandwidthKbps))
	b.WriteByte('}')
	return b.Bytes(), nil
}

// RuleSync is RULE_SYNC (0x10) E->S.
type RuleSync struct {
	ReqID uint32 `json:"-"`
	Rev   uint32 `json:"rev"`
	Rules []Rule `json:"rules"`
}

func (*RuleSync) FrameType() Type            { return TypeRuleSync }
func (m *RuleSync) MessageRequestID() uint32 { return m.ReqID }

// RuleResultItem is one per-rule outcome in RULE_RESULT.
type RuleResultItem struct {
	ID         string  `json:"id"`
	Gen        uint32  `json:"gen"`
	Code       string  `json:"code"`
	BoundPort  *int    `json:"-"`
	PublicHost *string `json:"-"`
	// Domain marks a domain-mode result so failures encode publicHost:null
	// instead of boundPort:null.
	Domain bool `json:"-"`
}

// MarshalJSON emits the mixed legacy (boundPort) / domain (publicHost) result
// schema. Field order matches the shared protocol vectors.
func (r RuleResultItem) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`{"id":`)
	id, _ := json.Marshal(r.ID)
	b.Write(id)
	b.WriteString(`,"gen":`)
	b.WriteString(strconv.FormatUint(uint64(r.Gen), 10))
	b.WriteString(`,"code":`)
	code, _ := json.Marshal(r.Code)
	b.Write(code)
	if r.Domain {
		b.WriteString(`,"publicHost":`)
		if r.PublicHost == nil {
			b.WriteString("null")
		} else {
			h, _ := json.Marshal(*r.PublicHost)
			b.Write(h)
		}
	} else {
		b.WriteString(`,"boundPort":`)
		if r.BoundPort == nil {
			b.WriteString("null")
		} else {
			b.WriteString(strconv.Itoa(*r.BoundPort))
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// RuleResult is RULE_RESULT (0x11) S->E.
type RuleResult struct {
	ReqID   uint32           `json:"-"`
	Rev     uint32           `json:"rev"`
	Results []RuleResultItem `json:"results"`
}

func (*RuleResult) FrameType() Type            { return TypeRuleResult }
func (m *RuleResult) MessageRequestID() uint32 { return m.ReqID }

// Open is OPEN (0x20) S->E event.
type Open struct {
	ReqID     uint32 `json:"-"`
	ControlID string `json:"controlId"`
	RuleID    string `json:"ruleId"`
	Gen       uint32 `json:"gen"`
	SessionID string `json:"sessionId"`
	Ticket    string `json:"ticket"`
	PeerIP    string `json:"peerIp"`
	PeerPort  int    `json:"peerPort"`
}

func (*Open) FrameType() Type            { return TypeOpen }
func (m *Open) MessageRequestID() uint32 { return 0 }

// OpenError is OPEN_ERROR (0x21) E->S event.
type OpenError struct {
	ReqID     uint32 `json:"-"`
	SessionID string `json:"sessionId"`
	Code      string `json:"code"`
}

func (*OpenError) FrameType() Type            { return TypeOpenError }
func (m *OpenError) MessageRequestID() uint32 { return 0 }

// Cancel is CANCEL (0x22) control event, bidirectional.
type Cancel struct {
	ReqID     uint32 `json:"-"`
	SessionID string `json:"sessionId"`
	Code      string `json:"code"`
}

func (*Cancel) FrameType() Type            { return TypeCancel }
func (m *Cancel) MessageRequestID() uint32 { return 0 }

// Stats is STATS (0x23) S->E event.
type Stats struct {
	ReqID         uint32 `json:"-"`
	ControlID     string `json:"controlId"`
	Seq           uint32 `json:"seq"`
	Queued        int    `json:"queued"`
	Pending       int    `json:"pending"`
	Active        int    `json:"active"`
	QueueTimeouts uint64 `json:"queueTimeouts"`
	QuotaDrops    uint64 `json:"quotaDrops"`
	ACLDrops      uint64 `json:"aclDrops"`
	PairTimeouts  uint64 `json:"pairTimeouts"`
}

func (*Stats) FrameType() Type            { return TypeStats }
func (m *Stats) MessageRequestID() uint32 { return 0 }

// RuleDown is RULE_DOWN (0x24) S->E event.
type RuleDown struct {
	ReqID     uint32 `json:"-"`
	ControlID string `json:"controlId"`
	RuleID    string `json:"ruleId"`
	Gen       uint32 `json:"gen"`
	Code      string `json:"code"`
}

func (*RuleDown) FrameType() Type            { return TypeRuleDown }
func (m *RuleDown) MessageRequestID() uint32 { return 0 }

// Bind is BIND (0x30) E->S, first frame on a data connection.
type Bind struct {
	ReqID     uint32 `json:"-"`
	ControlID string `json:"controlId"`
	RuleID    string `json:"ruleId"`
	Gen       uint32 `json:"gen"`
	SessionID string `json:"sessionId"`
	Ticket    string `json:"ticket"`
}

func (*Bind) FrameType() Type            { return TypeBind }
func (m *Bind) MessageRequestID() uint32 { return m.ReqID }

// Ready is READY (0x31) S->E.
type Ready struct {
	ReqID     uint32 `json:"-"`
	SessionID string `json:"sessionId"`
}

func (*Ready) FrameType() Type            { return TypeReady }
func (m *Ready) MessageRequestID() uint32 { return m.ReqID }

// Data is DATA (0x40), binary payload on a data connection.
type Data struct {
	ReqID   uint32 `json:"-"`
	Payload []byte `json:"-"`
}

func (*Data) FrameType() Type            { return TypeData }
func (m *Data) MessageRequestID() uint32 { return 0 }

// Fin is FIN (0x41), empty body on a data connection.
type Fin struct {
	ReqID uint32 `json:"-"`
}

func (*Fin) FrameType() Type            { return TypeFin }
func (m *Fin) MessageRequestID() uint32 { return 0 }

// Rst is RST (0x42), abort reason on a data connection.
type Rst struct {
	ReqID uint32 `json:"-"`
	Code  string `json:"code"`
}

func (*Rst) FrameType() Type            { return TypeRst }
func (m *Rst) MessageRequestID() uint32 { return 0 }

// ErrorMsg is ERROR (0x7F) S->E failure response.
type ErrorMsg struct {
	ReqID     uint32 `json:"-"`
	Code      string `json:"code"`
	Retryable bool   `json:"retryable"`
}

func (*ErrorMsg) FrameType() Type            { return TypeError }
func (m *ErrorMsg) MessageRequestID() uint32 { return m.ReqID }

// ---------------------------------------------------------------------------
// Wire structs used for strict decoding.

type capacityWire struct {
	MaxRules    *int `json:"maxRules"`
	MaxSessions *int `json:"maxSessions"`
	MaxPending  *int `json:"maxPending"`
}

type authWire struct {
	DeviceID    *string       `json:"deviceId"`
	DeviceToken *string       `json:"deviceToken"`
	Firmware    *string       `json:"firmware"`
	Capacity    *capacityWire `json:"capacity"`
	Mode        *string       `json:"mode"`
}

type limitsWire struct {
	PortRanges     *[][]int  `json:"portRanges"`
	SourceCidrs    *[]string `json:"sourceCidrs"`
	MaxRules       *int      `json:"maxRules"`
	MaxSessions    *int      `json:"maxSessions"`
	MaxPending     *int      `json:"maxPending"`
	BandwidthKbps  *int      `json:"bandwidthKbps"`
	QueueTimeoutMs *int      `json:"queueTimeoutMs"`
	MaxQueued      *int      `json:"maxQueued"`
}

type authOKWire struct {
	ControlID    *string     `json:"controlId"`
	HeartbeatSec *int        `json:"heartbeatSec"`
	DeadSec      *int        `json:"deadSec"`
	Limits       *limitsWire `json:"limits"`
	Mode         *string     `json:"mode"`
}

type probeOKWire struct {
	Limits *limitsWire `json:"limits"`
	Mode   *string     `json:"mode"`
}

type ruleWire struct {
	ID             *string   `json:"id"`
	Gen            *uint32   `json:"gen"`
	ServiceType    *string   `json:"serviceType"`
	Subdomain      *string   `json:"subdomain"`
	TLSName        *string   `json:"tlsName"`
	RemotePort     *int      `json:"remotePort"`
	AllowedSources *[]string `json:"allowedSources"`
	MaxSessions    *int      `json:"maxSessions"`
	IdleTimeoutSec *int      `json:"idleTimeoutSec"`
	BandwidthKbps  *int      `json:"bandwidthKbps"`
}

type ruleSyncWire struct {
	Rev   *uint32     `json:"rev"`
	Rules *[]ruleWire `json:"rules"`
}

type ruleResultItemWire struct {
	ID         *string         `json:"id"`
	Gen        *uint32         `json:"gen"`
	Code       *string         `json:"code"`
	BoundPort  json.RawMessage `json:"boundPort"`
	PublicHost json.RawMessage `json:"publicHost"`
}

type ruleResultWire struct {
	Rev     *uint32               `json:"rev"`
	Results *[]ruleResultItemWire `json:"results"`
}

type openWire struct {
	ControlID *string `json:"controlId"`
	RuleID    *string `json:"ruleId"`
	Gen       *uint32 `json:"gen"`
	SessionID *string `json:"sessionId"`
	Ticket    *string `json:"ticket"`
	PeerIP    *string `json:"peerIp"`
	PeerPort  *int    `json:"peerPort"`
}

type sessionCodeWire struct {
	SessionID *string `json:"sessionId"`
	Code      *string `json:"code"`
}

type statsWire struct {
	ControlID     *string `json:"controlId"`
	Seq           *uint32 `json:"seq"`
	Queued        *int    `json:"queued"`
	Pending       *int    `json:"pending"`
	Active        *int    `json:"active"`
	QueueTimeouts *uint64 `json:"queueTimeouts"`
	QuotaDrops    *uint64 `json:"quotaDrops"`
	ACLDrops      *uint64 `json:"aclDrops"`
	PairTimeouts  *uint64 `json:"pairTimeouts"`
}

type ruleDownWire struct {
	ControlID *string `json:"controlId"`
	RuleID    *string `json:"ruleId"`
	Gen       *uint32 `json:"gen"`
	Code      *string `json:"code"`
}

type bindWire struct {
	ControlID *string `json:"controlId"`
	RuleID    *string `json:"ruleId"`
	Gen       *uint32 `json:"gen"`
	SessionID *string `json:"sessionId"`
	Ticket    *string `json:"ticket"`
}

type readyWire struct {
	SessionID *string `json:"sessionId"`
}

type rstWire struct {
	Code *string `json:"code"`
}

type errorWire struct {
	Code      *string `json:"code"`
	Retryable *bool   `json:"retryable"`
}

// ---------------------------------------------------------------------------
// Field validation helpers.

func decodeCapacity(w *capacityWire) (Capacity, error) {
	if w == nil {
		return Capacity{}, errf(ReasonSchema, "missing required field \"capacity\"")
	}
	maxRules, err := ptrValue(w.MaxRules, "capacity.maxRules")
	if err != nil {
		return Capacity{}, err
	}
	maxSessions, err := ptrValue(w.MaxSessions, "capacity.maxSessions")
	if err != nil {
		return Capacity{}, err
	}
	maxPending, err := ptrValue(w.MaxPending, "capacity.maxPending")
	if err != nil {
		return Capacity{}, err
	}
	if maxRules < 1 || maxRules > 65535 {
		return Capacity{}, errf(ReasonSchema, "capacity.maxRules out of range")
	}
	if maxSessions < 1 || maxSessions > 65535 {
		return Capacity{}, errf(ReasonSchema, "capacity.maxSessions out of range")
	}
	if maxPending < 1 || maxPending > 65535 {
		return Capacity{}, errf(ReasonSchema, "capacity.maxPending out of range")
	}
	return Capacity{MaxRules: maxRules, MaxSessions: maxSessions, MaxPending: maxPending}, nil
}

func validateLimits(l *Limits, domain bool) error {
	if domain {
		if len(l.PortRanges) != 0 || len(l.SourceCidrs) != 0 {
			return errf(ReasonSchema, "domain limits must omit portRanges and sourceCidrs")
		}
	} else {
		if err := CheckPortRanges(l.PortRanges, 8); err != nil {
			return errf(ReasonSchema, "limits.%v", err)
		}
		if err := CheckSourceCidrs(l.SourceCidrs, 8); err != nil {
			return errf(ReasonSchema, "limits.%v", err)
		}
	}
	if l.MaxRules < 1 || l.MaxRules > 4096 {
		return errf(ReasonSchema, "limits.maxRules out of range")
	}
	if l.MaxSessions < 1 || l.MaxSessions > 1024 {
		return errf(ReasonSchema, "limits.maxSessions out of range")
	}
	if l.MaxPending < 1 || l.MaxPending > l.MaxSessions {
		return errf(ReasonSchema, "limits.maxPending must be 1..maxSessions")
	}
	if !validBandwidthKbps(l.BandwidthKbps) {
		return errf(ReasonSchema, "limits.bandwidthKbps out of range")
	}
	if l.QueueTimeoutMs < 0 || l.QueueTimeoutMs > 2000 {
		return errf(ReasonSchema, "limits.queueTimeoutMs out of range")
	}
	if l.MaxQueued < 0 || l.MaxQueued > l.MaxSessions {
		return errf(ReasonSchema, "limits.maxQueued out of range")
	}
	return nil
}

func decodeLimits(w *limitsWire, domain bool) (Limits, error) {
	if w == nil {
		return Limits{}, errf(ReasonSchema, "missing required field \"limits\"")
	}
	var ranges [][2]int
	var cidrs []string
	if domain {
		if w.PortRanges != nil || w.SourceCidrs != nil {
			return Limits{}, errf(ReasonSchema, "domain limits must omit portRanges and sourceCidrs")
		}
	} else {
		rawRanges, err := ptrValue(w.PortRanges, "limits.portRanges")
		if err != nil {
			return Limits{}, err
		}
		ranges = make([][2]int, 0, len(rawRanges))
		for i, pair := range rawRanges {
			if len(pair) != 2 {
				return Limits{}, errf(ReasonSchema, "limits.portRanges[%d] must contain two integers", i)
			}
			ranges = append(ranges, [2]int{pair[0], pair[1]})
		}
		cidrs, err = ptrValue(w.SourceCidrs, "limits.sourceCidrs")
		if err != nil {
			return Limits{}, err
		}
	}
	maxRules, err := ptrValue(w.MaxRules, "limits.maxRules")
	if err != nil {
		return Limits{}, err
	}
	maxSessions, err := ptrValue(w.MaxSessions, "limits.maxSessions")
	if err != nil {
		return Limits{}, err
	}
	maxPending, err := ptrValue(w.MaxPending, "limits.maxPending")
	if err != nil {
		return Limits{}, err
	}
	bw, err := ptrValue(w.BandwidthKbps, "limits.bandwidthKbps")
	if err != nil {
		return Limits{}, err
	}
	queueMs, err := ptrValue(w.QueueTimeoutMs, "limits.queueTimeoutMs")
	if err != nil {
		return Limits{}, err
	}
	maxQueued, err := ptrValue(w.MaxQueued, "limits.maxQueued")
	if err != nil {
		return Limits{}, err
	}
	l := Limits{
		PortRanges:     ranges,
		SourceCidrs:    append([]string(nil), cidrs...),
		MaxRules:       maxRules,
		MaxSessions:    maxSessions,
		MaxPending:     maxPending,
		BandwidthKbps:  bw,
		QueueTimeoutMs: queueMs,
		MaxQueued:      maxQueued,
	}
	if err := validateLimits(&l, domain); err != nil {
		return Limits{}, err
	}
	return l, nil
}

func decodeAuthFields(w *authWire) (deviceID, token, firmware, mode string, capacity Capacity, err error) {
	deviceID, err = ptrValue(w.DeviceID, "deviceId")
	if err != nil {
		return
	}
	if w.Mode != nil {
		mode = *w.Mode
		if mode != "domain" {
			err = errf(ReasonSchema, "invalid mode %q", mode)
			return
		}
	}
	if mode == "domain" {
		if !ValidDomainDeviceID(deviceID) {
			err = errf(ReasonSchema, "domain deviceId must be 16 lowercase base32 characters")
			return
		}
	} else if !ValidID(deviceID) {
		err = errf(ReasonSchema, "invalid deviceId")
		return
	}
	token, err = ptrValue(w.DeviceToken, "deviceToken")
	if err != nil {
		return
	}
	if !ValidTicket(token) {
		err = errf(ReasonSchema, "deviceToken must be 43-character base64url")
		return
	}
	firmware, err = ptrValue(w.Firmware, "firmware")
	if err != nil {
		return
	}
	if !ValidFirmware(firmware) {
		err = errf(ReasonSchema, "invalid firmware")
		return
	}
	capacity, err = decodeCapacity(w.Capacity)
	return
}

func decodeRule(r *ruleWire) (Rule, error) {
	id, err := ptrValue(r.ID, "rule.id")
	if err != nil {
		return Rule{}, err
	}
	if !ValidID(id) {
		return Rule{}, errf(ReasonSchema, "invalid rule id %q", id)
	}
	gen, err := ptrValue(r.Gen, "rule.gen")
	if err != nil {
		return Rule{}, err
	}
	if gen < 1 {
		return Rule{}, errf(ReasonSchema, "rule.gen must be >= 1")
	}
	maxSessions, err := ptrValue(r.MaxSessions, "rule.maxSessions")
	if err != nil {
		return Rule{}, err
	}
	if maxSessions < 1 || maxSessions > 65535 {
		return Rule{}, errf(ReasonSchema, "rule.maxSessions out of range")
	}
	idle, err := ptrValue(r.IdleTimeoutSec, "rule.idleTimeoutSec")
	if err != nil {
		return Rule{}, err
	}
	if idle < 30 || idle > 86400 {
		return Rule{}, errf(ReasonSchema, "rule.idleTimeoutSec out of range")
	}
	bw, err := ptrValue(r.BandwidthKbps, "rule.bandwidthKbps")
	if err != nil {
		return Rule{}, err
	}
	if !validBandwidthKbps(bw) {
		return Rule{}, errf(ReasonSchema, "rule.bandwidthKbps out of range")
	}
	domain := r.ServiceType != nil || r.Subdomain != nil || r.TLSName != nil
	if domain {
		if r.RemotePort != nil || r.AllowedSources != nil {
			return Rule{}, errf(ReasonSchema, "domain rule must not mix remotePort/allowedSources")
		}
		svc, err := ptrValue(r.ServiceType, "rule.serviceType")
		if err != nil {
			return Rule{}, err
		}
		if svc != "http" && svc != "https" && svc != "tcp" {
			return Rule{}, errf(ReasonSchema, "invalid rule serviceType %q", svc)
		}
		sub := ""
		if r.Subdomain != nil {
			sub = *r.Subdomain
			if len(sub) > 253 {
				return Rule{}, errf(ReasonSchema, "rule.subdomain too long")
			}
		}
		tlsName := ""
		if r.TLSName != nil {
			tlsName = *r.TLSName
			if svc != "https" {
				return Rule{}, errf(ReasonSchema, "rule.tlsName only allowed for https")
			}
			if !ValidTLSServerName(tlsName) {
				return Rule{}, errf(ReasonSchema, "invalid rule.tlsName")
			}
		}
		if svc == "https" && tlsName == "" {
			return Rule{}, errf(ReasonSchema, "missing required field \"rule.tlsName\" for https")
		}
		return Rule{
			ID:             id,
			Gen:            gen,
			ServiceType:    svc,
			Subdomain:      sub,
			TLSName:        tlsName,
			MaxSessions:    maxSessions,
			IdleTimeoutSec: idle,
			BandwidthKbps:  bw,
		}, nil
	}
	port, err := ptrValue(r.RemotePort, "rule.remotePort")
	if err != nil {
		return Rule{}, err
	}
	if port < 1024 || port > 65535 {
		return Rule{}, errf(ReasonSchema, "rule.remotePort out of range")
	}
	sources, err := ptrValue(r.AllowedSources, "rule.allowedSources")
	if err != nil {
		return Rule{}, err
	}
	if len(sources) > 8 {
		return Rule{}, errf(ReasonSchema, "rule.allowedSources exceeds 8 entries")
	}
	for _, s := range sources {
		if _, ok := ParseIPv4Prefix(s); !ok {
			return Rule{}, errf(ReasonSchema, "invalid allowedSources CIDR %q", s)
		}
	}
	return Rule{
		ID:             id,
		Gen:            gen,
		RemotePort:     port,
		AllowedSources: append([]string(nil), sources...),
		MaxSessions:    maxSessions,
		IdleTimeoutSec: idle,
		BandwidthKbps:  bw,
	}, nil
}

var ruleResultCodes = map[string]struct{}{
	"OK":                  {},
	"PORT_DENIED":         {},
	"ACL_DENIED":          {},
	"QUOTA_EXCEEDED":      {},
	"PORT_IN_USE":         {},
	"LISTENER_FAILED":     {},
	"DOMAIN_INVALID":      {},
	"DOMAIN_IN_USE":       {},
	"DOMAIN_ALLOC_FAILED": {},
}

func parseBoundPort(raw json.RawMessage, code string) (*int, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errf(ReasonSchema, "missing required field \"boundPort\"")
	}
	if string(bytes.TrimSpace(raw)) == "null" {
		if code == "OK" {
			return nil, errf(ReasonSchema, "OK result requires non-null boundPort")
		}
		return nil, nil
	}
	if code != "OK" {
		return nil, errf(ReasonSchema, "failed result requires null boundPort")
	}
	var port int
	if err := json.Unmarshal(raw, &port); err != nil {
		return nil, errf(ReasonSchema, "boundPort must be an integer or null")
	}
	if port < 1024 || port > 65535 {
		return nil, errf(ReasonSchema, "boundPort out of range")
	}
	return &port, nil
}

func parsePublicHost(raw json.RawMessage, code string) (*string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errf(ReasonSchema, "missing required field \"publicHost\"")
	}
	if string(bytes.TrimSpace(raw)) == "null" {
		if code == "OK" {
			return nil, errf(ReasonSchema, "OK result requires non-null publicHost")
		}
		return nil, nil
	}
	if code != "OK" {
		return nil, errf(ReasonSchema, "failed result requires null publicHost")
	}
	var host string
	if err := json.Unmarshal(raw, &host); err != nil {
		return nil, errf(ReasonSchema, "publicHost must be a string or null")
	}
	if len(host) < 3 || len(host) > 253 {
		return nil, errf(ReasonSchema, "publicHost out of range")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return nil, errf(ReasonSchema, "publicHost must be a fully qualified domain")
	}
	for _, l := range labels {
		if !ValidSubdomainLabel(l) {
			return nil, errf(ReasonSchema, "invalid publicHost label %q", l)
		}
	}
	return &host, nil
}

// DecodeBody decodes a frame body for the given type and requestId. The frame
// layer must already have validated type, role, requestId and length.
func DecodeBody(t Type, body []byte, reqID uint32) (Message, error) {
	switch t {
	case TypeData:
		payload := make([]byte, len(body))
		copy(payload, body)
		return &Data{Payload: payload}, nil
	case TypeFin:
		return &Fin{}, nil
	}
	switch t {
	case TypeAuth:
		var w authWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		id, token, fw, mode, cap, err := decodeAuthFields(&w)
		if err != nil {
			return nil, err
		}
		return &Auth{ReqID: reqID, DeviceID: id, DeviceToken: token, Firmware: fw, Capacity: cap, Mode: mode}, nil
	case TypeProbe:
		var w authWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		id, token, fw, mode, cap, err := decodeAuthFields(&w)
		if err != nil {
			return nil, err
		}
		return &Probe{ReqID: reqID, DeviceID: id, DeviceToken: token, Firmware: fw, Capacity: cap, Mode: mode}, nil
	case TypeAuthOK:
		var w authOKWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		cid, err := ptrValue(w.ControlID, "controlId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(cid) {
			return nil, errf(ReasonSchema, "invalid controlId")
		}
		hb, err := ptrValue(w.HeartbeatSec, "heartbeatSec")
		if err != nil {
			return nil, err
		}
		dead, err := ptrValue(w.DeadSec, "deadSec")
		if err != nil {
			return nil, err
		}
		mode := ""
		if w.Mode != nil {
			mode = *w.Mode
			if mode != "domain" {
				return nil, errf(ReasonSchema, "invalid mode %q", mode)
			}
		}
		if mode == "domain" {
			if hb != 30 || dead != 90 {
				return nil, errf(ReasonSchema, "domain heartbeatSec must be 30 and deadSec 90")
			}
		} else if hb != 15 || dead != 45 {
			return nil, errf(ReasonSchema, "heartbeatSec must be 15 and deadSec 45")
		}
		limits, err := decodeLimits(w.Limits, mode == "domain")
		if err != nil {
			return nil, err
		}
		return &AuthOK{ReqID: reqID, ControlID: cid, HeartbeatSec: hb, DeadSec: dead, Limits: limits, Mode: mode}, nil
	case TypeProbeOK:
		var w probeOKWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		mode := ""
		if w.Mode != nil {
			mode = *w.Mode
			if mode != "domain" {
				return nil, errf(ReasonSchema, "invalid mode %q", mode)
			}
		}
		limits, err := decodeLimits(w.Limits, mode == "domain")
		if err != nil {
			return nil, err
		}
		return &ProbeOK{ReqID: reqID, Limits: limits, Mode: mode}, nil
	case TypePing:
		var w struct{}
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		return &Ping{ReqID: reqID}, nil
	case TypePong:
		var w struct{}
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		return &Pong{ReqID: reqID}, nil
	case TypeRuleSync:
		var w ruleSyncWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		rev, err := ptrValue(w.Rev, "rev")
		if err != nil {
			return nil, err
		}
		if rev < 1 {
			return nil, errf(ReasonSchema, "rev must be >= 1")
		}
		rawRules, err := ptrValue(w.Rules, "rules")
		if err != nil {
			return nil, err
		}
		if len(rawRules) > 4096 {
			return nil, errf(ReasonSchema, "too many rules")
		}
		rules := make([]Rule, 0, len(rawRules))
		for i := range rawRules {
			r, err := decodeRule(&rawRules[i])
			if err != nil {
				return nil, err
			}
			rules = append(rules, r)
		}
		return &RuleSync{ReqID: reqID, Rev: rev, Rules: rules}, nil
	case TypeRuleResult:
		var w ruleResultWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		rev, err := ptrValue(w.Rev, "rev")
		if err != nil {
			return nil, err
		}
		if rev < 1 {
			return nil, errf(ReasonSchema, "rev must be >= 1")
		}
		rawResults, err := ptrValue(w.Results, "results")
		if err != nil {
			return nil, err
		}
		if len(rawResults) > 4096 {
			return nil, errf(ReasonSchema, "too many results")
		}
		results := make([]RuleResultItem, 0, len(rawResults))
		for i := range rawResults {
			ri := &rawResults[i]
			id, err := ptrValue(ri.ID, "result.id")
			if err != nil {
				return nil, err
			}
			if !ValidID(id) {
				return nil, errf(ReasonSchema, "invalid result id %q", id)
			}
			gen, err := ptrValue(ri.Gen, "result.gen")
			if err != nil {
				return nil, err
			}
			if gen < 1 {
				return nil, errf(ReasonSchema, "result.gen must be >= 1")
			}
			code, err := ptrValue(ri.Code, "result.code")
			if err != nil {
				return nil, err
			}
			if _, ok := ruleResultCodes[code]; !ok {
				return nil, errf(ReasonSchema, "invalid rule result code %q", code)
			}
			hasBP := len(bytes.TrimSpace(ri.BoundPort)) > 0
			hasPH := len(bytes.TrimSpace(ri.PublicHost)) > 0
			if hasBP == hasPH {
				return nil, errf(ReasonSchema, "result must contain exactly one of boundPort or publicHost")
			}
			if hasPH {
				ph, err := parsePublicHost(ri.PublicHost, code)
				if err != nil {
					return nil, err
				}
				results = append(results, RuleResultItem{ID: id, Gen: gen, Code: code, PublicHost: ph, Domain: true})
			} else {
				bp, err := parseBoundPort(ri.BoundPort, code)
				if err != nil {
					return nil, err
				}
				results = append(results, RuleResultItem{ID: id, Gen: gen, Code: code, BoundPort: bp})
			}
		}
		return &RuleResult{ReqID: reqID, Rev: rev, Results: results}, nil
	case TypeOpen:
		var w openWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		cid, err := ptrValue(w.ControlID, "controlId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(cid) {
			return nil, errf(ReasonSchema, "invalid controlId")
		}
		rid, err := ptrValue(w.RuleID, "ruleId")
		if err != nil {
			return nil, err
		}
		if !ValidID(rid) {
			return nil, errf(ReasonSchema, "invalid ruleId")
		}
		gen, err := ptrValue(w.Gen, "gen")
		if err != nil {
			return nil, err
		}
		if gen < 1 {
			return nil, errf(ReasonSchema, "gen must be >= 1")
		}
		sid, err := ptrValue(w.SessionID, "sessionId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(sid) {
			return nil, errf(ReasonSchema, "invalid sessionId")
		}
		ticket, err := ptrValue(w.Ticket, "ticket")
		if err != nil {
			return nil, err
		}
		if !ValidTicket(ticket) {
			return nil, errf(ReasonSchema, "invalid ticket")
		}
		peerIP, err := ptrValue(w.PeerIP, "peerIp")
		if err != nil {
			return nil, err
		}
		if _, ok := ParseCanonicalIPv4(peerIP); !ok {
			return nil, errf(ReasonSchema, "invalid peerIp")
		}
		peerPort, err := ptrValue(w.PeerPort, "peerPort")
		if err != nil {
			return nil, err
		}
		if peerPort < 1 || peerPort > 65535 {
			return nil, errf(ReasonSchema, "peerPort out of range")
		}
		return &Open{ControlID: cid, RuleID: rid, Gen: gen, SessionID: sid, Ticket: ticket, PeerIP: peerIP, PeerPort: peerPort}, nil
	case TypeOpenError:
		var w sessionCodeWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		msg, err := decodeSessionCode(&w)
		if err != nil {
			return nil, err
		}
		return &OpenError{SessionID: msg.sessionID, Code: msg.code}, nil
	case TypeCancel:
		var w sessionCodeWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		msg, err := decodeSessionCode(&w)
		if err != nil {
			return nil, err
		}
		return &Cancel{SessionID: msg.sessionID, Code: msg.code}, nil
	case TypeStats:
		var w statsWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		cid, err := ptrValue(w.ControlID, "controlId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(cid) {
			return nil, errf(ReasonSchema, "invalid controlId")
		}
		seq, err := ptrValue(w.Seq, "seq")
		if err != nil {
			return nil, err
		}
		if seq < 1 {
			return nil, errf(ReasonSchema, "seq must be >= 1")
		}
		queued, err := ptrValue(w.Queued, "queued")
		if err != nil {
			return nil, err
		}
		pending, err := ptrValue(w.Pending, "pending")
		if err != nil {
			return nil, err
		}
		active, err := ptrValue(w.Active, "active")
		if err != nil {
			return nil, err
		}
		if queued < 0 || pending < 0 || active < 0 {
			return nil, errf(ReasonSchema, "negative gauge in STATS")
		}
		qt, err := ptrValue(w.QueueTimeouts, "queueTimeouts")
		if err != nil {
			return nil, err
		}
		qd, err := ptrValue(w.QuotaDrops, "quotaDrops")
		if err != nil {
			return nil, err
		}
		ad, err := ptrValue(w.ACLDrops, "aclDrops")
		if err != nil {
			return nil, err
		}
		pt, err := ptrValue(w.PairTimeouts, "pairTimeouts")
		if err != nil {
			return nil, err
		}
		return &Stats{
			ControlID: cid, Seq: seq, Queued: queued, Pending: pending, Active: active,
			QueueTimeouts: qt, QuotaDrops: qd, ACLDrops: ad, PairTimeouts: pt,
		}, nil
	case TypeRuleDown:
		var w ruleDownWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		cid, err := ptrValue(w.ControlID, "controlId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(cid) {
			return nil, errf(ReasonSchema, "invalid controlId")
		}
		rid, err := ptrValue(w.RuleID, "ruleId")
		if err != nil {
			return nil, err
		}
		if !ValidID(rid) {
			return nil, errf(ReasonSchema, "invalid ruleId")
		}
		gen, err := ptrValue(w.Gen, "gen")
		if err != nil {
			return nil, err
		}
		if gen < 1 {
			return nil, errf(ReasonSchema, "gen must be >= 1")
		}
		code, err := ptrValue(w.Code, "code")
		if err != nil {
			return nil, err
		}
		if !ValidCode(code) {
			return nil, errf(ReasonSchema, "invalid code")
		}
		return &RuleDown{ControlID: cid, RuleID: rid, Gen: gen, Code: code}, nil
	case TypeBind:
		var w bindWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		cid, err := ptrValue(w.ControlID, "controlId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(cid) {
			return nil, errf(ReasonSchema, "invalid controlId")
		}
		rid, err := ptrValue(w.RuleID, "ruleId")
		if err != nil {
			return nil, err
		}
		if !ValidID(rid) {
			return nil, errf(ReasonSchema, "invalid ruleId")
		}
		gen, err := ptrValue(w.Gen, "gen")
		if err != nil {
			return nil, err
		}
		if gen < 1 {
			return nil, errf(ReasonSchema, "gen must be >= 1")
		}
		sid, err := ptrValue(w.SessionID, "sessionId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(sid) {
			return nil, errf(ReasonSchema, "invalid sessionId")
		}
		ticket, err := ptrValue(w.Ticket, "ticket")
		if err != nil {
			return nil, err
		}
		if !ValidTicket(ticket) {
			return nil, errf(ReasonSchema, "invalid ticket")
		}
		return &Bind{ReqID: reqID, ControlID: cid, RuleID: rid, Gen: gen, SessionID: sid, Ticket: ticket}, nil
	case TypeReady:
		var w readyWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		sid, err := ptrValue(w.SessionID, "sessionId")
		if err != nil {
			return nil, err
		}
		if !ValidHex32(sid) {
			return nil, errf(ReasonSchema, "invalid sessionId")
		}
		return &Ready{ReqID: reqID, SessionID: sid}, nil
	case TypeRst:
		var w rstWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		code, err := ptrValue(w.Code, "code")
		if err != nil {
			return nil, err
		}
		if !ValidCode(code) {
			return nil, errf(ReasonSchema, "invalid code")
		}
		return &Rst{Code: code}, nil
	case TypeError:
		var w errorWire
		if err := DecodeStrict(body, &w); err != nil {
			return nil, err
		}
		code, err := ptrValue(w.Code, "code")
		if err != nil {
			return nil, err
		}
		if !ValidCode(code) {
			return nil, errf(ReasonSchema, "invalid code")
		}
		retry, err := ptrValue(w.Retryable, "retryable")
		if err != nil {
			return nil, err
		}
		return &ErrorMsg{ReqID: reqID, Code: code, Retryable: retry}, nil
	}
	return nil, errf(ReasonType, "unknown message type 0x%02x", byte(t))
}

type sessionCode struct {
	sessionID string
	code      string
}

func decodeSessionCode(w *sessionCodeWire) (sessionCode, error) {
	sid, err := ptrValue(w.SessionID, "sessionId")
	if err != nil {
		return sessionCode{}, err
	}
	if !ValidHex32(sid) {
		return sessionCode{}, errf(ReasonSchema, "invalid sessionId")
	}
	code, err := ptrValue(w.Code, "code")
	if err != nil {
		return sessionCode{}, err
	}
	if !ValidCode(code) {
		return sessionCode{}, errf(ReasonSchema, "invalid code")
	}
	return sessionCode{sessionID: sid, code: code}, nil
}

// NormalizeRuleForCompare returns a canonical string describing the
// forwarding-relevant fields of a rule, used for snapshot generation checks.
// allowedSources ordering is not significant.
func NormalizeRuleForCompare(r Rule) string {
	var b strings.Builder
	b.WriteString(r.ID)
	if r.IsDomain() {
		b.WriteString("|domain|")
		b.WriteString(r.ServiceType)
		b.WriteByte('|')
		b.WriteString(r.Subdomain)
		b.WriteByte('|')
		b.WriteString(r.TLSName)
	} else {
		srcs := append([]string(nil), r.AllowedSources...)
		sort.Strings(srcs)
		b.WriteString("|port|")
		b.WriteString(strconv.Itoa(r.RemotePort))
		b.WriteByte('|')
		b.WriteString(strings.Join(srcs, ","))
	}
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(r.MaxSessions))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(r.IdleTimeoutSec))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(r.BandwidthKbps))
	return b.String()
}
