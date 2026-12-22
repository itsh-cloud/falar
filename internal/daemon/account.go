package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
)

// Admin routes for the account, relayed to the relay's routes of the same
// shapes.
const (
	PathAccount  = "/account"
	PathWithdraw = "/account/withdraw"
)

// RelayHost is the host of the relay URL, or the URL when it has none.
func RelayHost(relay string) string {
	if u, err := url.Parse(relay); err == nil && u.Host != "" {
		return u.Host
	}
	return relay
}

// maxReceiptAddress is the longest receipt address, the relay's bound on
// email addresses.
const maxReceiptAddress = 254

// errTokenRefused answers an account request the relay refused as
// unauthorized; falar withdraw reads its status as "not logged in".
var errTokenRefused = userErr(http.StatusUnauthorized, "%s", StateTokenRevoked)

// Errors of CheckWithdraw, one per field.
var (
	errWithdrawName   = fmt.Errorf("the name may hold only letters, spaces and . ' -, a . only before a space or at the end, and at most %d bytes", api.MaxWithdrawName)
	errReceiptAddress = errors.New("the receipt address needs a name, an @ and a domain with a dot")
)

// CheckWithdraw refuses a withdrawal whose name or receipt address the
// relay refuses. The name goes into a mail falar sends, so it is held to
// the characters of a person's name: no digits or other numbers, and no
// dot that could join a domain name.
func CheckWithdraw(w api.Withdraw) error {
	if len(w.Name) > api.MaxWithdrawName || !utf8.ValidString(w.Name) || strings.ContainsFunc(w.Name, notNameRune) || dotInside(w.Name) {
		return errWithdrawName
	}
	if w.Email == "" {
		return nil
	}
	_, domain, _ := strings.Cut(w.Email, "@")
	if !addressShape(w.Email) || !strings.Contains(domain, ".") || strings.HasPrefix(domain, "[") {
		return errReceiptAddress
	}
	return nil
}

func notNameRune(r rune) bool {
	return !unicode.IsLetter(r) && !unicode.IsMark(r) && !strings.ContainsRune(" .'-", r)
}

// dotInside reports whether a . in name is followed by anything but a
// space, as in a domain name.
func dotInside(name string) bool {
	for i := strings.IndexByte(name, '.'); i >= 0; i = strings.IndexByte(name, '.') {
		if name = name[i+1:]; name != "" && name[0] != ' ' {
			return true
		}
	}
	return false
}

// addressShape reports whether s is at most 254 bytes of visible ASCII with
// one @ and text on both sides.
func addressShape(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	return len(s) <= maxReceiptAddress && ok && local != "" && domain != "" && !strings.Contains(domain, "@") &&
		!strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// accountInfo reads the account's ID and stored address from the relay.
func (d *daemon) accountInfo(ctx context.Context) (api.Account, error) {
	a, err := d.relay.Account(ctx)
	if err != nil {
		return api.Account{}, d.accountFailure("cannot read the account", err)
	}
	if a.ID != d.account {
		return api.Account{}, userErr(http.StatusBadGateway, "the relay answered for another account")
	}
	return a, nil
}

// withdraw sends the account's withdrawal. Once the relay received it the
// account is suspended and due for deletion, so this device's token is
// refused from then on and the daemon goes the way of a refused token at
// once. A failure that is not a relay refusal answers 504: the relay may
// have received the withdrawal, and falar withdraw must not say that
// nothing changed. That includes internal, which also stands for an error
// body that does not decode, such as a proxy's.
func (d *daemon) withdraw(ctx context.Context, w api.Withdraw) (api.Withdrawn, error) {
	if err := CheckWithdraw(w); err != nil {
		return api.Withdrawn{}, userErr(http.StatusBadRequest, "%s", err.Error())
	}
	got, err := d.relay.Withdraw(ctx, w)
	if err != nil {
		if code := relay.ErrorCode(err); code == "" || code == api.CodeInternal {
			d.log.Warn("no answer to the withdrawal", "err", cutForLog(err.Error()))
			return api.Withdrawn{}, userErr(http.StatusGatewayTimeout, "%s", noAnswer(err))
		}
		return api.Withdrawn{}, d.accountFailure("the withdrawal failed", err)
	}
	if got.Account != d.account || got.ReceivedAt.IsZero() || !got.DeleteAt.After(got.ReceivedAt) || !addressShape(got.ReceiptTo) {
		return api.Withdrawn{}, userErr(http.StatusGatewayTimeout, "the relay's answer was invalid")
	}
	d.log.Info("the account withdrew from its contract", "received_at", got.ReceivedAt)
	d.markRevoked()
	return got, nil
}

// noAnswer names why a request got no relay answer, in client-side text.
func noAnswer(err error) string {
	var ne net.Error
	switch {
	case relay.ErrorCode(err) == api.CodeInternal:
		return api.Error{Code: api.CodeInternal}.Text()
	case errors.Is(err, api.ErrMalformed), errors.Is(err, api.ErrTooLarge):
		return "the relay's answer was invalid"
	case errors.Is(err, context.Canceled):
		return "the request was cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "the request timed out"
	}
	return "the connection failed"
}

// accountFailure maps a failed account request to client-side text: a
// refused token, the relay's code, or no answer.
func (d *daemon) accountFailure(what string, err error) error {
	code := relay.ErrorCode(err)
	if code == api.CodeUnauthorized {
		return errTokenRefused
	}
	d.log.Warn(what, "err", cutForLog(err.Error()))
	if code != "" {
		return userErr(http.StatusBadGateway, "%s", api.Error{Code: code}.Text())
	}
	return userErr(http.StatusBadGateway, "the relay could not be reached")
}
