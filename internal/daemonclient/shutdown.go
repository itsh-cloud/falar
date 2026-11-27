package daemonclient

import (
	"context"
	"errors"
	"net/http"
	"time"

	"falar.dev/falar/internal/paths"
)

// Shutdown asks a running daemon to exit, through its admin socket. It
// starts no daemon and returns nil when none answers. The daemon releases
// its lock once it has exited, which the caller waits for.
func Shutdown(ctx context.Context, d paths.Dirs) error {
	path := d.AdminSocket()
	if err := probe(path, time.Now().Add(time.Second)); err != nil {
		if errors.Is(err, ErrOtherUser) {
			return err
		}
		return nil
	}
	return newClient(path).do(ctx, http.MethodPost, "/shutdown", struct{}{}, nil)
}
