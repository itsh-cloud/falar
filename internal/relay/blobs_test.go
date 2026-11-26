package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"falar.dev/falar/protocol/api"
)

const blobID = "0123456789abcdef0123456789abcdef"

func TestBlobUploadDownloadDelete(t *testing.T) {
	var stored []byte
	var gotType string
	var gotLength int64
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathBlobs, func(w http.ResponseWriter, r *http.Request) {
		gotType, gotLength = r.Header.Get("Content-Type"), r.ContentLength
		stored, _ = io.ReadAll(r.Body)
		writeJSON(w, http.StatusCreated, api.BlobCreated{ID: blobID, Expires: t0})
	})
	mux.HandleFunc("GET "+api.PathBlobs+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != blobID {
			writeJSON(w, http.StatusNotFound, api.ErrorBody{Error: api.Error{Code: api.CodeNotFound}})
			return
		}
		w.Header().Set("Content-Type", api.BlobContentType)
		_, _ = w.Write(stored)
	})
	deleted := false
	mux.HandleFunc("DELETE "+api.PathBlobs+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		deleted = r.PathValue("id") == blobID
		w.WriteHeader(http.StatusNoContent)
	})
	c, _ := newTestClient(t, mux)

	body := []byte("ciphertext bytes")
	created, err := c.PutBlob(context.Background(), bytes.NewReader(body), int64(len(body)))
	if err != nil || created.ID != blobID || !created.Expires.Equal(t0) {
		t.Fatalf("PutBlob = %+v, %v", created, err)
	}
	if gotType != api.BlobContentType || gotLength != int64(len(body)) || !bytes.Equal(stored, body) {
		t.Fatalf("upload: type %q, length %d, body %q", gotType, gotLength, stored)
	}
	got, err := c.GetBlob(context.Background(), blobID, int64(len(body)))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("GetBlob = %q, %v", got, err)
	}
	if _, err := c.GetBlob(context.Background(), blobID, int64(len(body))-1); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("GetBlob over max: %v", err)
	}
	if _, err := c.GetBlob(context.Background(), strings.Repeat("f", 32), 100); ErrorCode(err) != api.CodeNotFound {
		t.Fatalf("GetBlob unknown: %v", err)
	}
	if _, err := c.GetBlob(context.Background(), "../keys", 100); !errors.Is(err, ErrBadID) {
		t.Fatalf("GetBlob bad ID: %v", err)
	}
	if err := c.DeleteBlob(context.Background(), blobID); err != nil || !deleted {
		t.Fatalf("DeleteBlob: %v, deleted %v", err, deleted)
	}
	if c.LastAnswer().IsZero() {
		t.Fatal("no answer noted")
	}
}

func TestBlobAnswersChecked(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathBlobs, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		writeJSON(w, http.StatusCreated, api.BlobCreated{ID: "not-an-id", Expires: t0})
	})
	mux.HandleFunc("GET "+api.PathBlobs+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 1000))
	})
	c, _ := newTestClient(t, mux)
	if _, err := c.PutBlob(context.Background(), strings.NewReader("x"), 1); !errors.Is(err, ErrBadID) {
		t.Fatalf("PutBlob with a bad answer: %v", err)
	}
	if _, err := c.PutBlob(context.Background(), strings.NewReader("x"), api.MaxBlobBody+1); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("PutBlob over the cap: %v", err)
	}
	if _, err := c.GetBlob(context.Background(), blobID, 999); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("GetBlob with a long Content-Length: %v", err)
	}
}

// TestBlobCapWithoutLength: a body sent without Content-Length is held to
// the cap as it is read.
func TestBlobCapWithoutLength(t *testing.T) {
	body := bytes.Repeat([]byte{7}, 1000)
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", api.BlobContentType)
		w.(http.Flusher).Flush() // the body goes chunked, with no Content-Length
		_, _ = w.Write(body)
	}))
	if _, err := c.GetBlob(context.Background(), blobID, 999); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("GetBlob over max: %v", err)
	}
	if got, err := c.GetBlob(context.Background(), blobID, 1000); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("GetBlob at max: %d bytes, %v", len(got), err)
	}
}
