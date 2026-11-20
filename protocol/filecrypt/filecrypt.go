// Package filecrypt encrypts message attachments. Each file gets a fresh
// random key; the key and the ciphertext hash travel in a Ref inside the
// encrypted message, so the relay stores only ciphertext it cannot read.
package filecrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxSize is the largest plaintext a file may have.
	MaxSize = 25 << 20
	// Overhead is the ciphertext length minus the plaintext length: version
	// byte, 12-byte nonce and 16-byte tag.
	Overhead = 1 + nonceSize + tagSize

	version   = 0x01
	nonceSize = 12
	tagSize   = 16
	maxName   = 255
	aad       = "falar-file-v1"
)

var (
	ErrTooLarge     = errors.New("filecrypt: file too large")
	ErrHashMismatch = errors.New("filecrypt: ciphertext does not match its reference")
	ErrDecrypt      = errors.New("filecrypt: decryption failed")
	ErrBadName      = errors.New("filecrypt: invalid file name")
	ErrBadRef       = errors.New("filecrypt: invalid file reference")
)

// Key is a per-file AES-256 key. Its text form is standard base64.
type Key [32]byte

// Hash is the SHA-256 of a file's ciphertext. Its text form is lowercase hex.
type Hash [32]byte

// Ref describes an encrypted file to its recipient.
type Ref struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`   // plaintext bytes
	SHA256 Hash   `json:"sha256"` // of the ciphertext
	Key    Key    `json:"key"`
	BlobID string `json:"blob_id,omitempty"` // set after upload
}

// Validate checks that the name is already safe and the size is in range.
func (r Ref) Validate() error {
	if name, err := SafeName(r.Name); err != nil || name != r.Name {
		return fmt.Errorf("%w: %w", ErrBadRef, ErrBadName)
	}
	if r.Size < 0 || r.Size > MaxSize {
		return fmt.Errorf("%w: size %d", ErrBadRef, r.Size)
	}
	return nil
}

// Encrypt reads the whole file from r and encrypts it under a fresh key as
// 0x01 || nonce || AES-256-GCM(key, nonce, plaintext, "falar-file-v1"). The
// name is reduced with SafeName. At most MaxSize+1 bytes are read.
func Encrypt(r io.Reader, name string) ([]byte, Ref, error) {
	name, err := SafeName(name)
	if err != nil {
		return nil, Ref{}, err
	}
	plain, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, Ref{}, fmt.Errorf("filecrypt: read: %w", err)
	}
	if len(plain) > MaxSize {
		return nil, Ref{}, ErrTooLarge
	}
	var key Key
	rand.Read(key[:])
	aead := newAEAD(key)
	out := make([]byte, 1+nonceSize, len(plain)+Overhead)
	out[0] = version
	rand.Read(out[1:])
	out = aead.Seal(out, out[1:1+nonceSize], plain, []byte(aad))
	return out, Ref{
		Name:   name,
		Size:   int64(len(plain)),
		SHA256: sha256.Sum256(out),
		Key:    key,
	}, nil
}

// Decrypt checks ciphertext against ref and returns the plaintext.
func Decrypt(ciphertext []byte, ref Ref) ([]byte, error) {
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	if int64(len(ciphertext)) != ref.Size+Overhead {
		return nil, fmt.Errorf("%w: length %d for size %d", ErrHashMismatch, len(ciphertext), ref.Size)
	}
	if Hash(sha256.Sum256(ciphertext)) != ref.SHA256 {
		return nil, ErrHashMismatch
	}
	if ciphertext[0] != version {
		return nil, fmt.Errorf("%w: version %d", ErrDecrypt, ciphertext[0])
	}
	nonce := ciphertext[1 : 1+nonceSize]
	plain, err := newAEAD(ref.Key).Open(nil, nonce, ciphertext[1+nonceSize:], []byte(aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

func newAEAD(key Key) cipher.AEAD {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic("filecrypt: " + err.Error()) // only for a key length other than 16, 24 or 32
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic("filecrypt: " + err.Error()) // only for a non-128-bit block cipher
	}
	return aead
}

// SafeName reduces a sender-supplied name to a single path element that is
// safe to create in the recipient's inbox, or returns ErrBadName.
func SafeName(name string) (string, error) {
	name = filepath.Base(name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) ||
		len(name) > maxName || !utf8.ValidString(name) {
		return "", ErrBadName
	}
	for _, r := range name {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "", ErrBadName
		}
	}
	return name, nil
}

func (k Key) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(k[:])), nil
}

func (k *Key) UnmarshalText(text []byte) error {
	b, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(b) != len(k) || base64.StdEncoding.EncodeToString(b) != string(text) {
		return errors.New("filecrypt: invalid key text")
	}
	copy(k[:], b)
	return nil
}

func (h Hash) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(h[:])), nil
}

func (h *Hash) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != len(h) || hex.EncodeToString(b) != string(text) {
		return errors.New("filecrypt: invalid hash text")
	}
	copy(h[:], b)
	return nil
}
