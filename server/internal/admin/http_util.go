package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const CookieName = "__Host-yeebox_admin"

var errBodyTooLarge = errors.New("body too large")

func jsonNewEncoder(w io.Writer) *json.Encoder {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	return enc
}

func readLimited(body io.Reader, max int64) ([]byte, error) {
	if body == nil {
		return nil, errors.New("empty body")
	}
	data, err := io.ReadAll(io.LimitReader(body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errBodyTooLarge
	}
	return data, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty JSON body")
	}
	if err := validateNoDuplicateKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// validateNoDuplicateKeys walks arbitrary JSON rejecting duplicate keys at any
// depth and ensuring a single top-level value.
func validateNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON: %v", err)
	}
	if err := validateJSONValue(dec, tok); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, tok json.Token) error {
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kt.(string)
			if !ok {
				return errors.New("invalid object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate key %q", key)
			}
			seen[key] = struct{}{}
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := validateJSONValue(dec, vt); err != nil {
				return err
			}
		}
		et, err := dec.Token()
		if err != nil {
			return err
		}
		if ed, ok := et.(json.Delim); !ok || ed != '}' {
			return errors.New("malformed JSON object")
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return err
			}
			if err := validateJSONValue(dec, vt); err != nil {
				return err
			}
		}
		et, err := dec.Token()
		if err != nil {
			return err
		}
		if ed, ok := et.(json.Delim); !ok || ed != ']' {
			return errors.New("malformed JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

// decodeStrictObject validates an arbitrary JSON object and returns its
// top-level members as raw messages for per-type whitelisting.
func decodeStrictObject(raw []byte) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("empty JSON body")
	}
	if err := validateNoDuplicateKeys(raw); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("top-level JSON value must be an object")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func hasOnlyKeys(m map[string]json.RawMessage, allowed ...string) error {
	ok := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		ok[k] = true
	}
	for k := range m {
		if !ok[k] {
			return fmt.Errorf("unknown field %q", k)
		}
	}
	return nil
}

func requireKeys(m map[string]json.RawMessage, required ...string) error {
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("missing required field %q", k)
		}
	}
	return nil
}

// decodeField strictly decodes one member of a pre-validated object into dst.
func decodeField(m map[string]json.RawMessage, key string, dst any, required bool) error {
	raw, ok := m[key]
	if !ok {
		if required {
			return fmt.Errorf("missing required field %q", key)
		}
		return nil
	}
	if err := decodeStrictJSON(raw, dst); err != nil {
		return fmt.Errorf("%s: %v", key, err)
	}
	return nil
}

func decodeStringField(m map[string]json.RawMessage, key string, required bool) (string, error) {
	var s string
	if err := decodeField(m, key, &s, required); err != nil {
		return "", err
	}
	return s, nil
}

func decodeBoolField(m map[string]json.RawMessage, key string, required bool) (bool, error) {
	var b bool
	if err := decodeField(m, key, &b, required); err != nil {
		return false, err
	}
	return b, nil
}

func decodeIntField(m map[string]json.RawMessage, key string, required bool) (int, error) {
	var n int
	if err := decodeField(m, key, &n, required); err != nil {
		return 0, err
	}
	return n, nil
}

func trimmed(s string) string { return strings.TrimSpace(s) }
