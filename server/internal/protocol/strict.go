package protocol

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// jsonMarshal is a variable so tests can exercise encode failures if needed.
var jsonMarshal = json.Marshal

var rawMessageType = reflect.TypeOf(json.RawMessage{})

var structFieldCache sync.Map // reflect.Type -> map[string]reflect.Type

func structFields(t reflect.Type) map[string]reflect.Type {
	if v, ok := structFieldCache.Load(t); ok {
		return v.(map[string]reflect.Type)
	}
	m := make(map[string]reflect.Type, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		m[name] = f.Type
	}
	structFieldCache.Store(t, m)
	return m
}

func isNullable(t reflect.Type) bool {
	if t == rawMessageType {
		return true
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
		return true
	}
	return false
}

func derefType(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer && t != rawMessageType {
		t = t.Elem()
	}
	return t
}

// DecodeStrict decodes a single UTF-8 JSON object into dst with strict rules:
//   - only one top-level JSON object, no trailing data;
//   - duplicate keys are rejected at any depth;
//   - unknown fields and case-mismatched field names are rejected;
//   - field names must match json tags exactly (no case-insensitive match);
//   - null is rejected for non-pointer/non-slice fields;
//   - numbers for integer fields must be plain in-range integers;
//   - DisallowUnknownFields is enabled on the actual decode pass.
func DecodeStrict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errf(ReasonJSON, "body is not valid UTF-8")
	}
	rt := reflect.TypeOf(dst)
	if rt == nil || rt.Kind() != reflect.Pointer {
		return errf(ReasonSchema, "decode destination must be a non-nil pointer")
	}
	rv := reflect.ValueOf(dst)
	if rv.IsNil() {
		return errf(ReasonSchema, "decode destination must be a non-nil pointer")
	}
	if rt.Elem().Kind() != reflect.Struct {
		return errf(ReasonSchema, "decode destination must point to a struct")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return errf(ReasonJSON, "invalid JSON: %v", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errf(ReasonJSON, "top-level JSON value must be an object")
	}
	if err := walkObjectBody(dec, rt.Elem()); err != nil {
		return err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errf(ReasonJSON, "trailing data after JSON object (token %v)", tok)
		}
		return errf(ReasonJSON, "trailing data after JSON object: %v", err)
	}

	// Second pass performs the actual typed decode with DisallowUnknownFields.
	dec2 := json.NewDecoder(bytes.NewReader(data))
	dec2.DisallowUnknownFields()
	if err := dec2.Decode(dst); err != nil {
		return errf(ReasonSchema, "invalid body: %v", err)
	}
	if _, err := dec2.Token(); err != io.EOF {
		return errf(ReasonJSON, "trailing data after JSON object")
	}
	return nil
}

func walkObjectBody(dec *json.Decoder, t reflect.Type) error {
	t = derefType(t)
	if t == nil || t.Kind() != reflect.Struct {
		return errf(ReasonSchema, "expected JSON object for %v", t)
	}
	fields := structFields(t)
	seen := make(map[string]struct{})
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return errf(ReasonJSON, "invalid JSON object: %v", err)
		}
		key, ok := kt.(string)
		if !ok {
			return errf(ReasonJSON, "invalid JSON object key")
		}
		if _, dup := seen[key]; dup {
			return errf(ReasonJSON, "duplicate key %q", key)
		}
		seen[key] = struct{}{}
		ft, ok := fields[key]
		if !ok {
			return errf(ReasonSchema, "unknown field %q", key)
		}
		if err := walkValue(dec, ft); err != nil {
			return err
		}
	}
	et, err := dec.Token()
	if err != nil {
		return errf(ReasonJSON, "invalid JSON object: %v", err)
	}
	if d, ok := et.(json.Delim); !ok || d != '}' {
		return errf(ReasonJSON, "malformed JSON object")
	}
	return nil
}

func walkValue(dec *json.Decoder, t reflect.Type) error {
	tok, err := dec.Token()
	if err != nil {
		return errf(ReasonJSON, "invalid JSON value: %v", err)
	}
	if tok == nil {
		if isNullable(t) {
			return nil
		}
		return errf(ReasonSchema, "null is not allowed for %v", t)
	}
	return walkToken(dec, tok, t)
}

func walkToken(dec *json.Decoder, tok json.Token, t reflect.Type) error {
	if t == rawMessageType {
		return walkAnyValue(dec, tok)
	}
	t = derefType(t)
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			if t == nil || t.Kind() != reflect.Struct {
				return errf(ReasonSchema, "expected JSON object for %v", t)
			}
			return walkObjectBody(dec, t)
		case '[':
			if t == nil || (t.Kind() != reflect.Slice && t.Kind() != reflect.Array) {
				return errf(ReasonSchema, "expected JSON array for %v", t)
			}
			elem := t.Elem()
			for dec.More() {
				if err := walkValue(dec, elem); err != nil {
					return err
				}
			}
			et, err := dec.Token()
			if err != nil {
				return errf(ReasonJSON, "invalid JSON array: %v", err)
			}
			if d, ok := et.(json.Delim); !ok || d != ']' {
				return errf(ReasonJSON, "malformed JSON array")
			}
			return nil
		default:
			return errf(ReasonJSON, "unexpected JSON delimiter %q", v)
		}
	case string:
		if t == nil || t.Kind() != reflect.String {
			return errf(ReasonSchema, "expected %v, got string", t)
		}
		return nil
	case json.Number:
		if t == nil {
			return errf(ReasonSchema, "unexpected number")
		}
		switch t.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if _, err := strconv.ParseInt(string(v), 10, t.Bits()); err != nil {
				return errf(ReasonSchema, "invalid integer %q", string(v))
			}
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			if _, err := strconv.ParseUint(string(v), 10, t.Bits()); err != nil {
				return errf(ReasonSchema, "invalid unsigned integer %q", string(v))
			}
		case reflect.Float32, reflect.Float64:
			if _, err := strconv.ParseFloat(string(v), t.Bits()); err != nil {
				return errf(ReasonSchema, "invalid number %q", string(v))
			}
		default:
			return errf(ReasonSchema, "expected %v, got number", t)
		}
		return nil
	case bool:
		if t == nil || t.Kind() != reflect.Bool {
			return errf(ReasonSchema, "expected %v, got boolean", t)
		}
		return nil
	default:
		return errf(ReasonJSON, "unexpected JSON token")
	}
}

// walkAnyValue validates arbitrary JSON inside a json.RawMessage, including
// duplicate-key rejection at every depth.
func walkAnyValue(dec *json.Decoder, tok json.Token) error {
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return errf(ReasonJSON, "invalid JSON object: %v", err)
			}
			key, ok := kt.(string)
			if !ok {
				return errf(ReasonJSON, "invalid JSON object key")
			}
			if _, dup := seen[key]; dup {
				return errf(ReasonJSON, "duplicate key %q", key)
			}
			seen[key] = struct{}{}
			vt, err := dec.Token()
			if err != nil {
				return errf(ReasonJSON, "invalid JSON value: %v", err)
			}
			if err := walkAnyValue(dec, vt); err != nil {
				return err
			}
		}
		et, err := dec.Token()
		if err != nil {
			return errf(ReasonJSON, "invalid JSON object: %v", err)
		}
		if d, ok := et.(json.Delim); !ok || d != '}' {
			return errf(ReasonJSON, "malformed JSON object")
		}
	case '[':
		for dec.More() {
			vt, err := dec.Token()
			if err != nil {
				return errf(ReasonJSON, "invalid JSON array: %v", err)
			}
			if err := walkAnyValue(dec, vt); err != nil {
				return err
			}
		}
		et, err := dec.Token()
		if err != nil {
			return errf(ReasonJSON, "invalid JSON array: %v", err)
		}
		if d, ok := et.(json.Delim); !ok || d != ']' {
			return errf(ReasonJSON, "malformed JSON array")
		}
	default:
		return errf(ReasonJSON, "unexpected JSON delimiter %q", d)
	}
	return nil
}
