// Package protocol implements the YB/1 tunnel wire protocol shared by the
// YeeBox device and Go node: fixed 12-byte frames, strict JSON bodies and all
// typed messages defined in section 8 of the design document.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

const (
	// Magic is the two-byte frame magic "YB".
	Magic uint16 = 0x5942
	// Version is the only supported protocol version.
	Version byte = 1
	// HeaderSize is the fixed frame header size in bytes.
	HeaderSize = 12

	// MaxSmallJSON is the body cap for small control/data messages.
	MaxSmallJSON = 1024
	// MaxJSON is the body cap for large control messages.
	MaxJSON = 8192
	// MaxData is the maximum DATA payload size.
	MaxData = 4096
)

// Error reasons. These strings are part of the shared test vector format.
const (
	ReasonMagic     = "MAGIC"
	ReasonVersion   = "VERSION"
	ReasonType      = "TYPE"
	ReasonTruncated = "TRUNCATED"
	ReasonLength    = "LENGTH"
	ReasonSchema    = "SCHEMA"
	ReasonJSON      = "JSON"
	ReasonRequestID = "REQUEST_ID"
)

// Error is a structured protocol violation. Connections must be closed on any
// protocol error; the reader never attempts to resynchronise.
type Error struct {
	Reason string
	Msg    string
}

func (e *Error) Error() string {
	if e.Msg == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Msg
}

func errf(reason, format string, args ...any) *Error {
	return &Error{Reason: reason, Msg: fmt.Sprintf(format, args...)}
}

// ReasonOf returns the machine-readable reason of a protocol error, or "".
func ReasonOf(err error) string {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Reason
	}
	return ""
}

// Type identifies a YB/1 message type.
type Type byte

const (
	TypeAuth       Type = 0x01
	TypeAuthOK     Type = 0x02
	TypeProbe      Type = 0x03
	TypeProbeOK    Type = 0x04
	TypePing       Type = 0x05
	TypePong       Type = 0x06
	TypeRuleSync   Type = 0x10
	TypeRuleResult Type = 0x11
	TypeOpen       Type = 0x20
	TypeOpenError  Type = 0x21
	TypeCancel     Type = 0x22
	TypeStats      Type = 0x23
	TypeRuleDown   Type = 0x24
	TypeBind       Type = 0x30
	TypeReady      Type = 0x31
	TypeData       Type = 0x40
	TypeFin        Type = 0x41
	TypeRst        Type = 0x42
	TypeError      Type = 0x7f
)

var typeNames = map[Type]string{
	TypeAuth:       "AUTH",
	TypeAuthOK:     "AUTH_OK",
	TypeProbe:      "PROBE",
	TypeProbeOK:    "PROBE_OK",
	TypePing:       "PING",
	TypePong:       "PONG",
	TypeRuleSync:   "RULE_SYNC",
	TypeRuleResult: "RULE_RESULT",
	TypeOpen:       "OPEN",
	TypeOpenError:  "OPEN_ERROR",
	TypeCancel:     "CANCEL",
	TypeStats:      "STATS",
	TypeRuleDown:   "RULE_DOWN",
	TypeBind:       "BIND",
	TypeReady:      "READY",
	TypeData:       "DATA",
	TypeFin:        "FIN",
	TypeRst:        "RST",
	TypeError:      "ERROR",
}

// String returns the protocol name of the message type.
func (t Type) String() string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("UNKNOWN_0x%02x", byte(t))
}

// Known reports whether t is a defined YB/1 message type.
func (t Type) Known() bool {
	_, ok := typeNames[t]
	return ok
}

// smallJSON lists types whose JSON body is capped at MaxSmallJSON.
func smallJSON(t Type) bool {
	switch t {
	case TypeAuth, TypeProbe, TypePing, TypePong, TypeOpen, TypeOpenError,
		TypeCancel, TypeRuleDown, TypeBind, TypeReady, TypeRst, TypeError:
		return true
	}
	return false
}

// requestIDRequired reports whether the type is a request or response that
// must carry a non-zero requestId (0 is reserved for events and data frames).
func requestIDRequired(t Type) bool {
	switch t {
	case TypeAuth, TypeAuthOK, TypeProbe, TypeProbeOK, TypePing, TypePong,
		TypeRuleSync, TypeRuleResult, TypeBind, TypeReady, TypeError:
		return true
	}
	return false
}

// LengthAllowed reports whether a body of n bytes is valid for type t.
func LengthAllowed(t Type, n int) bool {
	if n < 0 {
		return false
	}
	switch t {
	case TypeData:
		return n >= 1 && n <= MaxData
	case TypeFin:
		return n == 0
	}
	if !t.Known() {
		return false
	}
	if n < 1 {
		return false
	}
	if smallJSON(t) {
		return n <= MaxSmallJSON
	}
	return n <= MaxJSON
}

// Header is a decoded 12-byte frame header.
type Header struct {
	Type      Type
	RequestID uint32
	Length    uint32
}

// ParseHeader validates the fixed header fields (magic, version, type and
// body length constraints). It never allocates based on untrusted lengths.
func ParseHeader(b []byte) (Header, error) {
	if len(b) != HeaderSize {
		return Header{}, errf(ReasonTruncated, "header needs %d bytes, got %d", HeaderSize, len(b))
	}
	if binary.BigEndian.Uint16(b[0:2]) != Magic {
		return Header{}, errf(ReasonMagic, "bad magic 0x%04x", binary.BigEndian.Uint16(b[0:2]))
	}
	if b[2] != Version {
		return Header{}, errf(ReasonVersion, "unsupported version %d", b[2])
	}
	t := Type(b[3])
	if !t.Known() {
		return Header{}, errf(ReasonType, "unknown message type 0x%02x", b[3])
	}
	reqID := binary.BigEndian.Uint32(b[4:8])
	length := binary.BigEndian.Uint32(b[8:12])
	if uint64(length) > uint64(MaxJSON) || !LengthAllowed(t, int(length)) {
		return Header{}, errf(ReasonLength, "invalid body length %d for %s", length, t)
	}
	return Header{Type: t, RequestID: reqID, Length: length}, nil
}

// EncodeHeader writes the 12-byte header for the given type, requestId and
// already-validated body length.
func EncodeHeader(t Type, requestID uint32, length int) ([HeaderSize]byte, error) {
	var out [HeaderSize]byte
	if !t.Known() {
		return out, errf(ReasonType, "unknown message type 0x%02x", byte(t))
	}
	if !LengthAllowed(t, length) {
		return out, errf(ReasonLength, "invalid body length %d for %s", length, t)
	}
	binary.BigEndian.PutUint16(out[0:2], Magic)
	out[2] = Version
	out[3] = byte(t)
	binary.BigEndian.PutUint32(out[4:8], requestID)
	binary.BigEndian.PutUint32(out[8:12], uint32(length))
	return out, nil
}

// Role identifies which side of which connection kind is reading frames.
// Direction rules are enforced per role.
type Role int

const (
	// ControlDevice is the device sending frames on a control connection.
	ControlDevice Role = iota
	// ControlServer is the server sending frames on a control connection.
	ControlServer
	// DataDevice is the device sending frames on a data connection.
	DataDevice
	// DataServer is the server sending frames on a data connection.
	DataServer
)

func (r Role) String() string {
	switch r {
	case ControlDevice:
		return "control-device"
	case ControlServer:
		return "control-server"
	case DataDevice:
		return "data-device"
	case DataServer:
		return "data-server"
	}
	return "unknown-role"
}

func roleAllows(r Role, t Type) bool {
	switch r {
	case ControlDevice:
		switch t {
		case TypeAuth, TypeProbe, TypePing, TypeRuleSync, TypeOpenError, TypeCancel:
			return true
		}
	case ControlServer:
		switch t {
		case TypeAuthOK, TypeProbeOK, TypePong, TypeRuleResult, TypeOpen, TypeCancel,
			TypeStats, TypeRuleDown, TypeError:
			return true
		}
	case DataDevice:
		switch t {
		case TypeBind, TypeData, TypeFin, TypeRst:
			return true
		}
	case DataServer:
		switch t {
		case TypeReady, TypeData, TypeFin, TypeRst, TypeError:
			return true
		}
	}
	return false
}

// ValidateForRole enforces the connection role/direction and requestId rules
// for an already parsed header.
func ValidateForRole(role Role, h Header) error {
	if !roleAllows(role, h.Type) {
		return errf(ReasonType, "%s is not allowed for %s", h.Type, role)
	}
	if requestIDRequired(h.Type) {
		if h.RequestID == 0 {
			return errf(ReasonRequestID, "%s requires non-zero requestId", h.Type)
		}
	} else if h.RequestID != 0 {
		return errf(ReasonRequestID, "%s event/data frame requires requestId 0", h.Type)
	}
	return nil
}

// ReadHeader reads and validates one 12-byte header. At a clean frame boundary
// (zero bytes read before EOF) it returns io.EOF; a partial header returns a
// TRUNCATED protocol error. Other I/O errors are returned unchanged.
func ReadHeader(r io.Reader) (Header, error) {
	var buf [HeaderSize]byte
	n, err := io.ReadFull(r, buf[:])
	if err != nil {
		if err == io.EOF && n == 0 {
			return Header{}, io.EOF
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return Header{}, errf(ReasonTruncated, "truncated header: %d of %d bytes", n, HeaderSize)
		}
		return Header{}, err
	}
	return ParseHeader(buf[:])
}

// ReadBody reads exactly h.Length bytes of body. A short read is reported as
// TRUNCATED; other I/O errors are returned unchanged.
func ReadBody(r io.Reader, h Header) ([]byte, error) {
	body := make([]byte, h.Length)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, errf(ReasonTruncated, "truncated %s body of %d bytes", h.Type, h.Length)
		}
		return nil, err
	}
	return body, nil
}

// ReadFrame reads, validates and decodes one frame for the given role. The
// caller must close the connection on any protocol error.
func ReadFrame(r io.Reader, role Role) (Message, error) {
	h, err := ReadHeader(r)
	if err != nil {
		return nil, err
	}
	if err := ValidateForRole(role, h); err != nil {
		return nil, err
	}
	body, err := ReadBody(r, h)
	if err != nil {
		return nil, err
	}
	return DecodeBody(h.Type, body, h.RequestID)
}

// ReadFrameRaw reads a frame like ReadFrame and additionally returns the raw
// body bytes (needed for exact RULE_SYNC retransmission matching).
func ReadFrameRaw(r io.Reader, role Role) (msg Message, rawBody []byte, h Header, err error) {
	h, err = ReadHeader(r)
	if err != nil {
		return nil, nil, Header{}, err
	}
	if err = ValidateForRole(role, h); err != nil {
		return nil, nil, Header{}, err
	}
	rawBody, err = ReadBody(r, h)
	if err != nil {
		return nil, nil, Header{}, err
	}
	msg, err = DecodeBody(h.Type, rawBody, h.RequestID)
	if err != nil {
		return nil, nil, Header{}, err
	}
	return msg, rawBody, h, nil
}

// Message is implemented by all typed protocol messages.
type Message interface {
	FrameType() Type
	MessageRequestID() uint32
}

func marshalBody(msg Message) ([]byte, error) {
	switch m := msg.(type) {
	case *Data:
		return m.Payload, nil
	case *Fin:
		return nil, nil
	case nil:
		return nil, fmt.Errorf("protocol: nil message")
	}
	b, err := jsonMarshal(msg)
	if err != nil {
		return nil, fmt.Errorf("protocol: encode %s body: %w", msg.FrameType(), err)
	}
	return b, nil
}

// EncodeFrame serialises a message into a complete frame. It rejects payloads
// that violate the per-type length constraints.
func EncodeFrame(msg Message) ([]byte, error) {
	if msg == nil {
		return nil, fmt.Errorf("protocol: nil message")
	}
	body, err := marshalBody(msg)
	if err != nil {
		return nil, err
	}
	t := msg.FrameType()
	hdr, err := EncodeHeader(t, msg.MessageRequestID(), len(body))
	if err != nil {
		return nil, err
	}
	out := make([]byte, HeaderSize+len(body))
	copy(out, hdr[:])
	copy(out[HeaderSize:], body)
	return out, nil
}

// AppendFrame appends an encoded frame to dst.
func AppendFrame(dst []byte, msg Message) ([]byte, error) {
	frame, err := EncodeFrame(msg)
	if err != nil {
		return dst, err
	}
	return append(dst, frame...), nil
}

// WriteAll writes b completely, tolerating short writes. A writer returning
// (0, nil) is treated as io.ErrShortWrite.
func WriteAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// WriteFrame encodes and writes one complete frame, handling short writes.
// Callers are responsible for serialising writes to the same connection.
func WriteFrame(w io.Writer, msg Message) error {
	frame, err := EncodeFrame(msg)
	if err != nil {
		return err
	}
	return WriteAll(w, frame)
}

// ValidUTF8 reports whether b is valid UTF-8; JSON bodies must be.
func ValidUTF8(b []byte) bool { return utf8.Valid(b) }
