package mcpserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// dialogState ties the answer to a dialog to the operation and step it was
// asked for. The client holds it between the two calls, so it names nothing
// the model must not see.
type dialogState struct {
	Op    string `json:"op"`
	Step  int    `json:"step"`
	Tool  string `json:"tool"`
	Kind  string `json:"kind"`
	Nonce string `json:"nonce"`
	Exp   int64  `json:"exp"`
}

var (
	errState        = errors.New("not a state this process sealed for this step")
	errStateExpired = errors.New("the state has expired")
)

// stateBox seals dialog states under a key of this process, each to be
// opened once.
type stateBox struct {
	now func() time.Time
	key []byte

	mu     sync.Mutex
	ops    map[string]bool
	nonces map[string]bool // sealed and not opened yet
}

func newStateBox(now func() time.Time) *stateBox {
	b := &stateBox{now: now, key: make([]byte, 32), ops: map[string]bool{}, nonces: map[string]bool{}}
	_, _ = rand.Read(b.key) // never fails
	return b
}

// prepared lets states name the operation op.
func (b *stateBox) prepared(op string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ops[op] = true
}

func (b *stateBox) mac(raw []byte) []byte {
	h := hmac.New(sha256.New, b.key)
	h.Write(raw)
	return h.Sum(nil)
}

// seal returns st with a new nonce as an opaque string.
func (b *stateBox) seal(st dialogState) string {
	st.Nonce = rand.Text()
	b.mu.Lock()
	b.nonces[st.Nonce] = true
	b.mu.Unlock()
	raw, _ := json.Marshal(st) // strings and numbers only
	enc := base64.RawURLEncoding
	return enc.EncodeToString(raw) + "." + enc.EncodeToString(b.mac(raw))
}

// open returns the state s holds and spends it. It refuses one that this
// process did not seal, for another tool, for an operation it did not
// prepare, or opened before. An expired state is returned with
// errStateExpired.
func (b *stateBox) open(s, tool string) (dialogState, error) {
	body, sum, _ := strings.Cut(s, ".")
	raw, err1 := base64.RawURLEncoding.DecodeString(body)
	mac, err2 := base64.RawURLEncoding.DecodeString(sum)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, b.mac(raw)) {
		return dialogState{}, errState
	}
	var st dialogState
	if err := json.Unmarshal(raw, &st); err != nil {
		return dialogState{}, errState
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if st.Tool != tool || !b.ops[st.Op] || !b.nonces[st.Nonce] {
		return dialogState{}, errState
	}
	delete(b.nonces, st.Nonce)
	if b.now().Unix() >= st.Exp {
		return st, errStateExpired
	}
	return st, nil
}
