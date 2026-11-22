package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/chain"
)

var testToken = "fdt_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))

func writeAPIError(w http.ResponseWriter, err error) {
	code := api.CodeUnavailable
	var ae *relay.APIError
	if errors.As(err, &ae) {
		code = ae.Code
	}
	w.Header().Set("Content-Type", api.ContentType)
	w.WriteHeader(api.HTTPStatus(code))
	_ = json.NewEncoder(w).Encode(api.ErrorBody{Error: api.Error{Code: code}})
}

// serveChain puts f behind the relay's chain endpoints and returns a real
// relay client for it.
func serveChain(t *testing.T, f *fakeChainRelay) *relay.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+api.PathChain, func(w http.ResponseWriter, r *http.Request) {
		from, err := strconv.ParseUint(r.URL.Query().Get(api.QueryFrom), 10, 64)
		if err != nil {
			writeAPIError(w, &relay.APIError{Code: api.CodeBadRequest})
			return
		}
		p, _ := f.Chain(r.Context(), from)
		_ = json.NewEncoder(w).Encode(p)
	})
	mux.HandleFunc("POST "+api.PathChain, func(w http.ResponseWriter, r *http.Request) {
		var a api.Append
		if err := api.Decode(r.Body, api.MaxAppendBody, &a); err != nil {
			writeAPIError(w, &relay.APIError{Code: api.CodeBadRequest})
			return
		}
		ans, err := f.Append(r.Context(), a.Link, a.Seq)
		if err != nil {
			writeAPIError(w, err)
			return
		}
		_ = json.NewEncoder(w).Encode(ans)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := relay.New(srv.URL, testToken, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConflictFromRelayClient(t *testing.T) {
	w := newWorld(t)
	_, f, st := w.setup(2, w.links)
	m := w.reopen(st, serveChain(t, f))
	theirs := w.build(w.b, addBody(t, newSigner(t), "delta"), t0)
	f.before = func(f *fakeChainRelay) { f.links = append(f.links, theirs) }
	_, err := m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		return chain.Append(s, w.a, addBody(t, newSigner(t), "gamma"), t0)
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("chain_conflict through the relay client: %v, want ErrConflict", err)
	}
	if m.State().Head() != theirs.Hash() {
		t.Fatal("the relay's link was not applied")
	}

	f.modes = []appendMode{appendFail}
	_, err = m.Append(context.Background(), func(s *chain.State) (chain.Link, error) {
		return chain.Append(s, w.a, addBody(t, newSigner(t), "gamma"), t0)
	})
	if !errors.Is(err, ErrPending) {
		t.Fatalf("unavailable through the relay client: %v, want ErrPending", err)
	}
}
