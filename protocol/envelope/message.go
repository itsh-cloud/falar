package envelope

import (
	"fmt"
	"unicode/utf8"

	"falar.dev/falar/internal/canonjson"
	"falar.dev/falar/protocol/filecrypt"
)

// Message is the encrypted payload. A message with no text and no files is
// a control message announcing the sender's chain position; it is never
// shown to an agent.
type Message struct {
	Text  string          `json:"text,omitempty"`
	Files []filecrypt.Ref `json:"files,omitempty"`
}

func (m Message) validate() error {
	if len(m.Text) > MaxText {
		return fmt.Errorf("%w: text is %d bytes", ErrTooLarge, len(m.Text))
	}
	if len(m.Files) > MaxFiles {
		return fmt.Errorf("%w: %d files", ErrTooLarge, len(m.Files))
	}
	if !utf8.ValidString(m.Text) {
		return fmt.Errorf("%w: text is not valid UTF-8", ErrBadMessage)
	}
	for _, f := range m.Files {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrBadMessage, err)
		}
	}
	return nil
}

// decodeMessage decodes strictly but does not demand the canonical form:
// the bytes are already covered by the sender's signature over the sealed
// payload, and free text may hold characters whose escaping an encoder
// could change.
func decodeMessage(b []byte) (Message, error) {
	if len(b) > MaxEnvelope {
		return Message{}, fmt.Errorf("%w: %d bytes", ErrBadMessage, len(b))
	}
	var m Message
	if err := canonjson.DecodeStrict(b, &m); err != nil {
		return Message{}, fmt.Errorf("%w: %w", ErrBadMessage, err)
	}
	if err := m.validate(); err != nil {
		return Message{}, fmt.Errorf("%w: %w", ErrBadMessage, err)
	}
	return m, nil
}
