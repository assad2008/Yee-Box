package protocol

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

type vectorFile struct {
	Protocol string         `json:"protocol"`
	Magic    int            `json:"magic"`
	Version  int            `json:"version"`
	Types    map[string]int `json:"types"`
	Valid    []struct {
		Name      string `json:"name"`
		Type      int    `json:"type"`
		TypeName  string `json:"typeName"`
		RequestId uint32 `json:"requestId"`
		Body      string `json:"body"`
		FrameHex  string `json:"frameHex"`
		BodyHex   string `json:"bodyHex"`
		BodyBytes int    `json:"bodyBytes"`
	} `json:"valid"`
	Invalid []struct {
		Name     string `json:"name"`
		FrameHex string `json:"frameHex"`
		Reason   string `json:"reason"`
	} `json:"invalid"`
}

func loadVectors(t *testing.T) *vectorFile {
	t.Helper()
	path := filepath.Join("..", "..", "..", "tests", "protocol", "vectors.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors %s: %v", path, err)
	}
	var vf vectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if vf.Protocol != "YB/1" || vf.Magic != int(Magic) || vf.Version != int(Version) {
		t.Fatalf("unexpected vector header: %+v", vf)
	}
	if len(vf.Valid) == 0 || len(vf.Invalid) == 0 {
		t.Fatal("empty vector set")
	}
	return &vf
}

// roleForValidVector picks the connection role that legitimately emits the
// message type of a valid vector.
func roleForValidVector(t Type) Role {
	switch t {
	case TypeAuth, TypeProbe, TypePing, TypeRuleSync, TypeOpenError, TypeCancel:
		return ControlDevice
	case TypeAuthOK, TypeProbeOK, TypePong, TypeRuleResult, TypeOpen, TypeStats, TypeRuleDown, TypeError:
		return ControlServer
	case TypeBind:
		return DataDevice
	case TypeReady:
		return DataServer
	default: // DATA, FIN, RST are valid on both data roles
		return DataDevice
	}
}

func TestVectorTypesTable(t *testing.T) {
	vf := loadVectors(t)
	if len(vf.Types) != len(typeNames) {
		t.Fatalf("type count mismatch: vectors=%d code=%d", len(vf.Types), len(typeNames))
	}
	for name, v := range vf.Types {
		tp := Type(v)
		if !tp.Known() || tp.String() != name {
			t.Errorf("type %s=%d mismatch: known=%v name=%s", name, v, tp.Known(), tp)
		}
	}
}

func TestVectorsValidRoundTrip(t *testing.T) {
	vf := loadVectors(t)
	for _, v := range vf.Valid {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(v.FrameHex)
			if err != nil {
				t.Fatalf("bad frame hex: %v", err)
			}
			typ := Type(v.Type)
			if typ.String() != v.TypeName {
				t.Fatalf("typeName %q != %q", v.TypeName, typ.String())
			}
			roles := []Role{roleForValidVector(typ)}
			if typ == TypeData || typ == TypeFin || typ == TypeRst {
				roles = []Role{DataDevice, DataServer}
			}
			if typ == TypeCancel {
				roles = []Role{ControlDevice, ControlServer}
			}
			for _, role := range roles {
				// Whole buffer.
				msg, err := ReadFrame(bytes.NewReader(raw), role)
				if err != nil {
					t.Fatalf("role %s: decode valid vector: %v", role, err)
				}
				if msg.FrameType() != typ {
					t.Fatalf("decoded type %v, want %v", msg.FrameType(), typ)
				}
				if msg.MessageRequestID() != v.RequestId {
					t.Fatalf("decoded requestId %d, want %d", msg.MessageRequestID(), v.RequestId)
				}
				enc, err := EncodeFrame(msg)
				if err != nil {
					t.Fatalf("encode: %v", err)
				}
				if !bytes.Equal(enc, raw) {
					t.Fatalf("re-encoded frame differs:\n got %x\nwant %x", enc, raw)
				}

				// Byte-by-byte fragmentation (header and body split).
				msg2, err := ReadFrame(iotest.OneByteReader(bytes.NewReader(raw)), role)
				if err != nil {
					t.Fatalf("role %s: one-byte reader decode: %v", role, err)
				}
				enc2, err := EncodeFrame(msg2)
				if err != nil {
					t.Fatalf("encode (fragmented): %v", err)
				}
				if !bytes.Equal(enc2, raw) {
					t.Fatalf("fragmented re-encode differs")
				}

				// ReadFrameRaw yields the same message and raw body.
				msg3, body, hdr, err := ReadFrameRaw(iotest.OneByteReader(bytes.NewReader(raw)), role)
				if err != nil {
					t.Fatalf("role %s: ReadFrameRaw: %v", role, err)
				}
				if hdr.Type != typ || hdr.RequestID != v.RequestId || int(hdr.Length) != len(raw)-HeaderSize {
					t.Fatalf("unexpected header %+v", hdr)
				}
				if !bytes.Equal(body, raw[HeaderSize:]) {
					t.Fatalf("raw body mismatch")
				}
				enc3, _ := EncodeFrame(msg3)
				if !bytes.Equal(enc3, raw) {
					t.Fatalf("ReadFrameRaw re-encode differs")
				}
			}
			// DATA binary payload is preserved exactly.
			if typ == TypeData {
				msg, _ := ReadFrame(bytes.NewReader(raw), DataDevice)
				d := msg.(*Data)
				var want []byte
				if v.BodyHex != "" {
					want, _ = hex.DecodeString(v.BodyHex)
				} else if v.BodyBytes > 0 {
					want = bytes.Repeat([]byte{0x5a}, v.BodyBytes)
				} else {
					want = []byte(v.Body)
				}
				if !bytes.Equal(d.Payload, want) {
					t.Fatalf("DATA payload mismatch: got %d bytes want %d", len(d.Payload), len(want))
				}
			}
		})
	}
}

func TestVectorsInvalidRejected(t *testing.T) {
	vf := loadVectors(t)
	roles := []Role{ControlDevice, ControlServer, DataDevice, DataServer}
	for _, v := range vf.Invalid {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(v.FrameHex)
			if err != nil {
				t.Fatalf("bad frame hex: %v", err)
			}
			sawExpected := false
			for _, role := range roles {
				_, err := ReadFrame(bytes.NewReader(raw), role)
				if err == nil {
					t.Fatalf("role %s: invalid vector accepted", role)
				}
				if ReasonOf(err) == v.Reason {
					sawExpected = true
				}
			}
			if !sawExpected {
				t.Fatalf("expected reason %q never reported", v.Reason)
			}
			// Same must hold for a one-byte-at-a-time reader (no resync).
			for _, role := range roles {
				_, err := ReadFrame(iotest.OneByteReader(bytes.NewReader(raw)), role)
				if err == nil {
					t.Fatalf("role %s: invalid vector accepted via fragmented reader", role)
				}
			}
		})
	}
}

func TestVectorsCoalescedFrames(t *testing.T) {
	vf := loadVectors(t)
	type item struct {
		raw  []byte
		role Role
	}
	var items []item
	var stream bytes.Buffer
	for _, v := range vf.Valid {
		raw, err := hex.DecodeString(v.FrameHex)
		if err != nil {
			t.Fatalf("hex: %v", err)
		}
		typ := Type(v.Type)
		items = append(items, item{raw: raw, role: roleForValidVector(typ)})
		stream.Write(raw)
	}
	// Read all coalesced frames through a reader that returns small chunks.
	r := &chunkReader{data: stream.Bytes(), max: 5}
	for i, it := range items {
		msg, err := ReadFrame(r, it.role)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		enc, err := EncodeFrame(msg)
		if err != nil {
			t.Fatalf("frame %d encode: %v", i, err)
		}
		if !bytes.Equal(enc, it.raw) {
			t.Fatalf("frame %d re-encode differs", i)
		}
	}
	if _, err := ReadFrame(r, ControlDevice); err != io.EOF {
		t.Fatalf("expected clean io.EOF after last frame, got %v", err)
	}
	// Also via bufio.Reader which may prefetch across frame boundaries.
	br := bufio.NewReaderSize(bytes.NewReader(stream.Bytes()), 64)
	for i, it := range items {
		msg, err := ReadFrame(br, it.role)
		if err != nil {
			t.Fatalf("bufio frame %d: %v", i, err)
		}
		enc, _ := EncodeFrame(msg)
		if !bytes.Equal(enc, it.raw) {
			t.Fatalf("bufio frame %d re-encode differs", i)
		}
	}
}

type chunkReader struct {
	data []byte
	max  int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if n > c.max {
		n = c.max
	}
	if n > len(c.data) {
		n = len(c.data)
	}
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestTruncatedReads(t *testing.T) {
	ping, err := EncodeFrame(&Ping{ReqID: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(bytes.NewReader(nil), ControlDevice); err != io.EOF {
		t.Fatalf("empty reader: got %v, want io.EOF", err)
	}
	for n := 1; n < len(ping); n++ {
		prefix := ping[:n]
		_, err := ReadFrame(bytes.NewReader(prefix), ControlDevice)
		if err == nil {
			t.Fatalf("prefix len %d accepted", n)
		}
		if ReasonOf(err) != ReasonTruncated {
			t.Fatalf("prefix len %d: reason %q (%v), want TRUNCATED", n, ReasonOf(err), err)
		}
	}
	// A DATA frame truncated mid-body.
	data, _ := EncodeFrame(&Data{Payload: []byte("hello world")})
	for n := HeaderSize + 1; n < len(data); n++ {
		_, err := ReadFrame(bytes.NewReader(data[:n]), DataDevice)
		if ReasonOf(err) != ReasonTruncated {
			t.Fatalf("data prefix len %d: got %v", n, err)
		}
	}
	// Non-EOF I/O error mid-body must be preserved (not converted to TRUNCATED).
	ioErr := errors.New("boom")
	_, err = ReadFrame(io.MultiReader(bytes.NewReader(data[:HeaderSize+2]), errReader{ioErr}), DataDevice)
	if !errors.Is(err, ioErr) {
		t.Fatalf("expected underlying io error, got %v", err)
	}
	// Underlying error mid-header.
	_, err = ReadFrame(io.MultiReader(bytes.NewReader(ping[:5]), errReader{ioErr}), ControlDevice)
	if !errors.Is(err, ioErr) {
		t.Fatalf("expected underlying io error mid-header, got %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func frameWithHeader(t Type, reqID uint32, length uint32, body []byte) []byte {
	out := make([]byte, HeaderSize+len(body))
	out[0] = 0x59
	out[1] = 0x42
	out[2] = 1
	out[3] = byte(t)
	out[4] = byte(reqID >> 24)
	out[5] = byte(reqID >> 16)
	out[6] = byte(reqID >> 8)
	out[7] = byte(reqID)
	out[8] = byte(length >> 24)
	out[9] = byte(length >> 16)
	out[10] = byte(length >> 8)
	out[11] = byte(length)
	copy(out[HeaderSize:], body)
	return out
}

func TestOversizeRejectedWithoutAllocation(t *testing.T) {
	cases := []struct {
		name   string
		frame  []byte
		reason string
	}{
		{"json_len_zero", frameWithHeader(TypePing, 1, 0, nil), ReasonLength},
		{"json_len_8193", frameWithHeader(TypeStats, 0, 8193, nil), ReasonLength},
		{"json_huge_len", frameWithHeader(TypeRuleSync, 1, 0xffffffff, nil), ReasonLength},
		{"small_cap_ping", frameWithHeader(TypePing, 1, 1025, nil), ReasonLength},
		{"small_cap_open", frameWithHeader(TypeOpen, 0, 1025, nil), ReasonLength},
		{"small_cap_auth", frameWithHeader(TypeAuth, 1, 1025, nil), ReasonLength},
		{"big_cap_allowed_auth_ok", frameWithHeader(TypeAuthOK, 1, 2000, bytes.Repeat([]byte(" "), 2000)), ""},
		{"data_zero", frameWithHeader(TypeData, 0, 0, nil), ReasonLength},
		{"data_4097", frameWithHeader(TypeData, 0, 4097, nil), ReasonLength},
		{"fin_nonzero", frameWithHeader(TypeFin, 0, 2, []byte("{}")), ReasonLength},
		{"magic", frameWithHeader(TypePing, 1, 2, []byte("{}")), ""},
	}
	cases[10].frame[0] = 0x59
	cases[10].frame[1] = 0x43
	cases[10].reason = ReasonMagic
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := ReadFrame(bytes.NewReader(tc.frame), ControlDevice)
			if tc.reason == "" {
				if tc.name == "big_cap_allowed_auth_ok" {
					// Header passes length validation even if the body itself is invalid JSON.
					if ReasonOf(err) == ReasonLength || ReasonOf(err) == ReasonMagic {
						t.Fatalf("2000-byte AUTH_OK rejected at frame layer: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				_ = msg
				return
			}
			if err == nil {
				t.Fatal("oversize/invalid frame accepted")
			}
			if ReasonOf(err) != tc.reason {
				t.Fatalf("reason = %q (%v), want %q", ReasonOf(err), err, tc.reason)
			}
		})
	}
	// Verify small cap boundary exactly 1024 passes frame layer.
	body := []byte(`{"x":"` + strings.Repeat("a", 1016) + `"}`)
	if len(body) != 1024 {
		t.Fatalf("test body len %d", len(body))
	}
	if _, err := ParseHeader(frameWithHeader(TypePing, 1, 1024, nil)); err != nil {
		t.Fatalf("1024-byte PING header rejected: %v", err)
	}
	// A 1024-byte OPEN frame passes frame layer (schema rejects x).
	if _, err := ParseHeader(frameWithHeader(TypeOpen, 0, 1024, nil)); err != nil {
		t.Fatalf("1024-byte OPEN header rejected: %v", err)
	}
	// 8192-byte STATS passes frame layer, 8193 does not.
	if _, err := ParseHeader(frameWithHeader(TypeStats, 0, 8192, nil)); err != nil {
		t.Fatalf("8192-byte STATS header rejected: %v", err)
	}
	if _, err := ParseHeader(frameWithHeader(TypeStats, 0, 8193, nil)); ReasonOf(err) != ReasonLength {
		t.Fatalf("8193-byte STATS header: %v", err)
	}
}

func TestDirectionAndRequestID(t *testing.T) {
	mk := func(msg Message) []byte {
		b, err := EncodeFrame(msg)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		name   string
		frame  []byte
		role   Role
		reason string
	}{
		{"device_sends_open", mk(&Open{ControlID: "0123456789abcdef0123456789abcdef", RuleID: "r1", Gen: 1, SessionID: "fedcba9876543210fedcba9876543210", Ticket: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", PeerIP: "203.0.113.8", PeerPort: 1234}), ControlDevice, ReasonType},
		{"server_sends_ping", mk(&Ping{ReqID: 1}), ControlServer, ReasonType},
		{"server_sends_auth", mk(&Auth{ReqID: 1}), ControlServer, ReasonType},
		{"device_sends_auth_ok", mk(&AuthOK{ReqID: 1}), ControlDevice, ReasonType},
		{"device_sends_pong", mk(&Pong{ReqID: 1}), ControlDevice, ReasonType},
		{"device_sends_ready", mk(&Ready{ReqID: 1, SessionID: "fedcba9876543210fedcba9876543210"}), DataDevice, ReasonType},
		{"server_sends_bind", mk(&Bind{ReqID: 1}), DataServer, ReasonType},
		{"device_sends_error", mk(&ErrorMsg{ReqID: 1, Code: "X"}), ControlDevice, ReasonType},
		{"device_sends_data_on_control", mk(&Data{Payload: []byte{1}}), ControlDevice, ReasonType},
		{"server_sends_ping_on_data", mk(&Ping{ReqID: 1}), DataServer, ReasonType},
		{"ping_requestid_zero", mk(&Ping{ReqID: 0}), ControlDevice, ReasonRequestID},
		{"open_requestid_nonzero", frameWithHeader(TypeOpen, 5, 2, []byte("{}")), ControlServer, ReasonRequestID},
		{"data_requestid_nonzero", frameWithHeader(TypeData, 3, 1, []byte{1}), DataDevice, ReasonRequestID},
		{"fin_requestid_nonzero", frameWithHeader(TypeFin, 1, 0, nil), DataServer, ReasonRequestID},
		{"bind_requestid_zero", mk(&Bind{ReqID: 0}), DataDevice, ReasonRequestID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tc.frame), tc.role)
			if err == nil {
				t.Fatal("accepted")
			}
			if ReasonOf(err) != tc.reason {
				t.Fatalf("reason %q (%v), want %q", ReasonOf(err), err, tc.reason)
			}
		})
	}
}

type shortWriter struct {
	buf bytes.Buffer
	max int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := len(p)
	if n > w.max {
		n = w.max
	}
	return w.buf.Write(p[:n])
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

func TestShortWrites(t *testing.T) {
	msgs := []Message{
		&Auth{ReqID: 1, DeviceID: "box-01", DeviceToken: strings.Repeat("A", 43), Firmware: "2.0.0", Capacity: Capacity{MaxRules: 32, MaxSessions: 4, MaxPending: 2}},
		&Data{Payload: bytes.Repeat([]byte{0, 1, 2, 255}, 100)},
		&Fin{},
		&Ready{ReqID: 5, SessionID: strings.Repeat("ab", 16)},
	}
	for i, m := range msgs {
		want, err := EncodeFrame(m)
		if err != nil {
			t.Fatalf("msg %d encode: %v", i, err)
		}
		var out bytes.Buffer
		for off := 0; off < len(want); off += 7 {
			end := off + 7
			if end > len(want) {
				end = len(want)
			}
			if err := WriteAll(&out, want[off:end]); err != nil {
				t.Fatalf("WriteAll chunk: %v", err)
			}
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("msg %d WriteAll mismatch", i)
		}
		sw := &shortWriter{max: 1}
		if err := WriteFrame(sw, m); err != nil {
			t.Fatalf("msg %d WriteFrame short writer: %v", i, err)
		}
		if !bytes.Equal(sw.buf.Bytes(), want) {
			t.Fatalf("msg %d short writer bytes mismatch", i)
		}
		// Message decodes back through the 1-byte reader.
		role := ControlDevice
		switch m.(type) {
		case *Data:
			role = DataDevice
		case *Ready:
			role = DataServer
		case *Fin:
			role = DataServer
		}
		got, err := ReadFrame(iotest.OneByteReader(bytes.NewReader(sw.buf.Bytes())), role)
		if err != nil {
			t.Fatalf("msg %d decode: %v", i, err)
		}
		gotEnc, _ := EncodeFrame(got)
		if !bytes.Equal(gotEnc, want) {
			t.Fatalf("msg %d roundtrip mismatch", i)
		}
	}
	if err := WriteAll(zeroWriter{}, []byte("abc")); err != io.ErrShortWrite {
		t.Fatalf("zero writer: got %v, want io.ErrShortWrite", err)
	}
}

func TestEncodeLengthValidation(t *testing.T) {
	if _, err := EncodeFrame(&Data{}); ReasonOf(err) != ReasonLength {
		t.Fatalf("empty DATA encode: %v", err)
	}
	if _, err := EncodeFrame(&Data{Payload: make([]byte, MaxData+1)}); ReasonOf(err) != ReasonLength {
		t.Fatalf("oversize DATA encode: %v", err)
	}
	if _, err := EncodeFrame(&Data{Payload: make([]byte, MaxData)}); err != nil {
		t.Fatalf("max DATA encode: %v", err)
	}
	if _, err := EncodeFrame(&Fin{}); err != nil {
		t.Fatalf("FIN encode: %v", err)
	}
}

func TestPingPongEmptyObjectsOnly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  string
		role  Role
		valid bool
	}{
		{"empty", "{}", ControlDevice, true},
		{"whitespace", " { } ", ControlDevice, true},
		{"unknown", `{"x":1}`, ControlDevice, false},
		{"null", `null`, ControlDevice, false},
		{"array", `[]`, ControlDevice, false},
		{"string", `"x"`, ControlDevice, false},
		{"duplicate", `{"x":1,"x":2}`, ControlDevice, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := frameWithHeader(TypePing, 1, uint32(len(tc.body)), []byte(tc.body))
			_, err := ReadFrame(bytes.NewReader(f), tc.role)
			if tc.valid && err != nil {
				t.Fatalf("valid rejected: %v", err)
			}
			if !tc.valid && err == nil {
				t.Fatal("invalid accepted")
			}
		})
	}
}
