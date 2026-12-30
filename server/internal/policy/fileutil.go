package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func marshalIndent(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// atomicWriteFile writes data to a temporary file in the same directory,
// fsyncs it, renames it over path and syncs the directory.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return syncDir(dir)
}

// unmarshalStrictLoose decodes a single JSON object rejecting duplicate keys
// and unknown trailing data. Unlike protocol.DecodeStrict it uses standard
// json decoding for structs (safe for internal 0600 files without time.Time
// custom types; accounts use their own strict path).
func unmarshalStrictLoose(data []byte, dst any) error {
	if err := checkNoDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func checkNoDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("top-level JSON value must be an object")
	}
	if err := checkObjectDup(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func checkObjectDup(dec *json.Decoder) error {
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
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if err := checkValueDup(dec, tok); err != nil {
			return err
		}
	}
	et, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := et.(json.Delim); !ok || d != '}' {
		return errors.New("malformed JSON object")
	}
	return nil
}

func checkValueDup(dec *json.Decoder, tok json.Token) error {
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		return checkObjectDup(dec)
	case '[':
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return err
			}
			if err := checkValueDup(dec, t); err != nil {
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
	}
	return nil
}
