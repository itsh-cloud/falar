package keystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/devicekey"
	"falar.dev/falar/protocol/xlink"
)

// StoredLink is one link's keys: the link signing seed, the link
// encryption keys as Keys keeps them, and the inviter's invite secret until
// the link is accepted or ends.
type StoredLink struct {
	Link    string         `json:"link"`
	Seed    devicekey.Seed `json:"seed"`
	Enc     []StoredEnc    `json:"enc"`
	Secret  []byte         `json:"secret,omitempty"`
	Created time.Time      `json:"created"`
}

// LinkKeys are the keys of every link of the device. They sit in a file of
// their own because the device key file is decoded strictly, so a field
// added to it would make an older build unable to load the device's keys.
type LinkKeys struct {
	Links []StoredLink `json:"links"`
}

type linkFileFormat struct {
	V     int          `json:"v"`
	Links []StoredLink `json:"links"`
}

func (l StoredLink) keys() Keys { return Keys{Seed: l.Seed, Enc: l.Enc} }

// Current returns the link's current encryption key.
func (l StoredLink) Current() (*devicekey.EncKey, error) { return l.keys().Current() }

// Lookup returns the link's key, current or retired, whose KeyID is id.
func (l StoredLink) Lookup(id devicekey.KeyID) (*devicekey.EncKey, bool) { return l.keys().Lookup(id) }

// Rotate returns a copy of l whose current key is retired at now and a new
// random key current, as Keys.Rotate does.
func (l StoredLink) Rotate(now time.Time) (StoredLink, *devicekey.EncKey, error) {
	k, key, err := l.keys().Rotate(now)
	if err != nil {
		return StoredLink{}, nil, err
	}
	out := l
	out.Secret = bytes.Clone(l.Secret)
	out.Enc = k.Enc
	return out, key, nil
}

// Get returns the keys of link.
func (k LinkKeys) Get(link string) (StoredLink, bool) {
	for _, l := range k.Links {
		if l.Link == link {
			return l, true
		}
	}
	return StoredLink{}, false
}

// With returns a copy of k in which l replaces the entry of its link, or is
// added. The receiver is not modified.
func (k LinkKeys) With(l StoredLink) LinkKeys {
	out := LinkKeys{Links: make([]StoredLink, 0, len(k.Links)+1)}
	added := false
	for _, e := range k.Links {
		if e.Link == l.Link {
			e, added = l, true
		}
		out.Links = append(out.Links, e)
	}
	if !added {
		out.Links = append(out.Links, l)
	}
	return out
}

// Without returns a copy of k without the entry of link.
func (k LinkKeys) Without(link string) LinkKeys {
	out := LinkKeys{Links: make([]StoredLink, 0, len(k.Links))}
	for _, e := range k.Links {
		if e.Link != link {
			out.Links = append(out.Links, e)
		}
	}
	return out
}

// Prune returns a copy of k in which link keeps only the retired keys for
// whose KeyID drop reports false, and its current key.
func (k LinkKeys) Prune(link string, drop func(devicekey.KeyID) bool) LinkKeys {
	l, ok := k.Get(link)
	if !ok {
		return k
	}
	l.Enc = l.keys().Without(drop).Enc
	return k.With(l)
}

func (k LinkKeys) validate() error {
	seen := map[string]bool{}
	for _, l := range k.Links {
		if _, err := xlink.ParseID(l.Link); err != nil {
			return fmt.Errorf("%w: link ID %q", ErrCorrupt, l.Link)
		}
		if seen[l.Link] {
			return fmt.Errorf("%w: link %s twice", ErrCorrupt, l.Link)
		}
		seen[l.Link] = true
		if l.Secret != nil && len(l.Secret) != len(xlink.Secret{}) {
			return fmt.Errorf("%w: link %s secret", ErrCorrupt, l.Link)
		}
		if err := l.keys().validate(); err != nil {
			return err
		}
	}
	return nil
}

// The keys of project links have the same form in a file of their own, under
// the project's ID in Link, so an older build that reads the link key file
// drops none of them.

// LinkStore keeps LinkKeys in one JSON file under FileStore's file rules.
type LinkStore struct {
	Path string
}

// Load reads the link key file; a missing file loads as empty.
func (s LinkStore) Load() (LinkKeys, error) {
	data, err := readFile(s.Path)
	if errors.Is(err, ErrNotFound) {
		return LinkKeys{}, nil
	}
	if err != nil {
		return LinkKeys{}, err
	}
	var ff linkFileFormat
	if err := canonjson.DecodeStrict(data, &ff); err != nil {
		return LinkKeys{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if ff.V != fileVersion {
		return LinkKeys{}, fmt.Errorf("%w: version %d", ErrCorrupt, ff.V)
	}
	k := LinkKeys{Links: ff.Links}
	if err := k.validate(); err != nil {
		return LinkKeys{}, err
	}
	return k, nil
}

// Save replaces the link key file atomically, as FileStore.Save does.
func (s LinkStore) Save(k LinkKeys) error {
	if err := k.validate(); err != nil {
		return err
	}
	links := k.Links
	if links == nil {
		links = []StoredLink{}
	}
	data, err := json.Marshal(linkFileFormat{V: fileVersion, Links: links})
	if err != nil {
		return fmt.Errorf("keystore: encode: %w", err)
	}
	return writeFile(s.Path, data)
}
