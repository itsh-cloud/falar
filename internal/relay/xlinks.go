package relay

import (
	"context"
	"io"
	"net/http"

	"falar.dev/falar/protocol/api"
	"falar.dev/falar/protocol/xlink"
)

func validLink(id string) error {
	if _, err := xlink.ParseID(id); err != nil {
		return ErrBadID
	}
	return nil
}

// CreateLink registers an offer. An answer naming another link is an error
// wrapping ErrBadID.
func (c *Client) CreateLink(ctx context.Context, in api.LinkCreate) (api.LinkCreated, error) {
	var out api.LinkCreated
	if err := c.post(ctx, api.PathLinks, in, api.MaxSmallBody, &out); err != nil {
		return out, err
	}
	if validLink(out.ID) != nil {
		return api.LinkCreated{}, ErrBadID
	}
	return out, nil
}

// Links lists this device's links.
func (c *Client) Links(ctx context.Context) ([]api.LinkState, error) {
	var out api.LinkList
	err := c.get(ctx, api.PathLinks, nil, api.MaxLinkList, &out)
	return out.Links, err
}

// Link reads the state of link id.
func (c *Client) Link(ctx context.Context, id string) (api.LinkState, error) {
	var out api.LinkState
	if err := validLink(id); err != nil {
		return out, err
	}
	err := c.get(ctx, api.LinkPath(id), nil, api.MaxLinkState, &out)
	return out, err
}

// LinkOffer fetches the offer of link id, for its redeemer.
func (c *Client) LinkOffer(ctx context.Context, id string) (api.LinkOffer, error) {
	var out api.LinkOffer
	if err := validLink(id); err != nil {
		return out, err
	}
	err := c.get(ctx, api.LinkStepPath(id, api.LinkStepOffer), nil, api.MaxLinkBody, &out)
	return out, err
}

func (c *Client) linkStep(ctx context.Context, id, step string, in any) error {
	if err := validLink(id); err != nil {
		return err
	}
	return c.post(ctx, api.LinkStepPath(id, step), in, 0, nil)
}

func (c *Client) RedeemLink(ctx context.Context, id string, in api.LinkRedeem) error {
	return c.linkStep(ctx, id, api.LinkStepRedeem, in)
}

func (c *Client) AcceptLink(ctx context.Context, id string, in api.LinkAccept) error {
	return c.linkStep(ctx, id, api.LinkStepAccept, in)
}

func (c *Client) AnnounceLink(ctx context.Context, id string, in api.LinkAnnounce) error {
	return c.linkStep(ctx, id, api.LinkStepAnnounce, in)
}

func (c *Client) EndLink(ctx context.Context, id string, in api.LinkEnd) error {
	return c.linkStep(ctx, id, api.LinkStepEnd, in)
}

// SendLink posts a link envelope on link id.
func (c *Client) SendLink(ctx context.Context, id string, e xlink.Envelope) (api.Sent, error) {
	var out api.Sent
	if err := validLink(id); err != nil {
		return out, err
	}
	err := c.call(ctx, c.hc, http.MethodPost, api.LinkStepPath(id, api.LinkStepMessages), nil, true, api.LinkSend{Envelope: e}, api.MaxSmallBody, &out)
	return out, err
}

// PutLinkBlob uploads size bytes of file ciphertext on link id.
func (c *Client) PutLinkBlob(ctx context.Context, id string, r io.Reader, size int64) (api.BlobCreated, error) {
	if err := validLink(id); err != nil {
		return api.BlobCreated{}, err
	}
	return c.putBlob(ctx, api.LinkStepPath(id, api.LinkStepBlobs), r, size)
}

// GetLinkBlob downloads blob of link id, as GetBlob does.
func (c *Client) GetLinkBlob(ctx context.Context, id, blob string, max int64) ([]byte, error) {
	if validLink(id) != nil || !api.ValidID(blob) {
		return nil, ErrBadID
	}
	return c.getBlob(ctx, api.LinkBlobPath(id, blob), max)
}

// DeleteLinkBlob deletes blob of link id.
func (c *Client) DeleteLinkBlob(ctx context.Context, id, blob string) error {
	if validLink(id) != nil || !api.ValidID(blob) {
		return ErrBadID
	}
	return c.deleteBlob(ctx, api.LinkBlobPath(id, blob))
}
