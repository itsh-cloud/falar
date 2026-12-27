package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"falar.dev/falar/protocol/api"
)

// blobTimeout bounds one blob transfer, which can outlast the default
// request timeout.
const blobTimeout = 10 * time.Minute

// ErrBlobTooLarge means a blob is over the size its caller allows: an
// upload over api.MaxBlobBody, or a download over the length its file
// reference allows.
var ErrBlobTooLarge = errors.New("relay: blob larger than allowed")

// ErrTransferCut marks the error of a transfer that broke off after bytes
// of the blob may have moved. The relay counts such a transfer: a download
// against the few each blob has, an upload's bytes against the month.
var ErrTransferCut = errors.New("relay: blob transfer cut off")

// begunReader notes whether anything was read from it.
type begunReader struct {
	io.Reader
	begun atomic.Bool
}

func (r *begunReader) Read(p []byte) (int, error) {
	r.begun.Store(true)
	return r.Reader.Read(p)
}

// PutBlob uploads size bytes of file ciphertext from r. An answer whose ID
// is not in the format of api.ValidID is an error wrapping ErrBadID.
func (c *Client) PutBlob(ctx context.Context, r io.Reader, size int64) (api.BlobCreated, error) {
	return c.putBlob(ctx, api.PathBlobs, r, size)
}

func (c *Client) putBlob(ctx context.Context, path string, r io.Reader, size int64) (api.BlobCreated, error) {
	var out api.BlobCreated
	if size < 0 || size > api.MaxBlobBody {
		return out, ErrBlobTooLarge
	}
	ctx, cancel := context.WithTimeout(ctx, blobTimeout)
	defer cancel()
	req, err := c.newRequest(ctx, http.MethodPost, path, nil, true, nil)
	if err != nil {
		return out, err
	}
	// A zero length with a non-nil body would be sent chunked.
	req.Body, req.ContentLength = http.NoBody, size
	body := &begunReader{Reader: r}
	if size > 0 {
		req.Body = io.NopCloser(body)
	}
	req.Header.Set("Content-Type", api.BlobContentType)
	if err := c.do(c.blobs, req, path, api.MaxSmallBody, &out); err != nil {
		// The relay answers bad_request to a body that stalled.
		if code := ErrorCode(err); (code == "" || code == api.CodeBadRequest) && body.begun.Load() {
			err = fmt.Errorf("%w: %w", ErrTransferCut, err)
		}
		return out, err
	}
	if !api.ValidID(out.ID) {
		return api.BlobCreated{}, fmt.Errorf("relay: blob answer: %w", ErrBadID)
	}
	return out, nil
}

// GetBlob downloads blob id. A body over max bytes, declared or read, is
// ErrBlobTooLarge; nothing past max+1 bytes is read.
func (c *Client) GetBlob(ctx context.Context, id string, max int64) ([]byte, error) {
	if !api.ValidID(id) {
		return nil, ErrBadID
	}
	return c.getBlob(ctx, api.BlobPath(id), max)
}

func (c *Client) getBlob(ctx context.Context, path string, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, blobTimeout)
	defer cancel()
	req, err := c.newRequest(ctx, http.MethodGet, path, nil, true, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.blobs.Do(req)
	if err != nil {
		return nil, fmt.Errorf("relay: GET %s: %w", path, err)
	}
	c.noteAnswer()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, c.refusal(resp)
	}
	if resp.ContentLength > max {
		return nil, fmt.Errorf("%w: declared %d bytes", ErrBlobTooLarge, resp.ContentLength)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: GET %s: %w", ErrTransferCut, path, err)
	}
	if int64(len(b)) > max {
		return nil, ErrBlobTooLarge
	}
	return b, nil
}

// DeleteBlob deletes blob id.
func (c *Client) DeleteBlob(ctx context.Context, id string) error {
	if !api.ValidID(id) {
		return ErrBadID
	}
	return c.deleteBlob(ctx, api.BlobPath(id))
}

func (c *Client) deleteBlob(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, blobTimeout)
	defer cancel()
	return c.call(ctx, c.long, http.MethodDelete, path, nil, true, nil, 0, nil)
}
