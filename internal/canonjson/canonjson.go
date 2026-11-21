// Package canonjson decodes JSON strictly and, for structures that are
// signed or hashed, only in the one canonical form json.Marshal produces.
package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Decode decodes b into v and accepts it only if json.Marshal(v) reproduces
// b exactly. That rejects duplicate and unknown keys, key case variants,
// missing fields, nulls for omitted fields, whitespace, escapes and lenient
// base64. Callers cap the size of b first.
func Decode(b []byte, v any) error {
	if err := DecodeStrict(b, v); err != nil {
		return err
	}
	re, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if !bytes.Equal(re, b) {
		return errors.New("not in canonical form")
	}
	return nil
}

// DecodeStrict decodes the single JSON value in b into v, rejecting unknown
// fields and trailing data, without comparing against a re-encoding.
// Callers cap the size of b first.
func DecodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
