// Package canonjson decodes JSON that must be in the one canonical form
// json.Marshal produces.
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
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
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
