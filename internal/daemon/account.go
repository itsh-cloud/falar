package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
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

// maxReceiptAddress is the longest receipt address, the relay's bound on
// email addresses.
const maxReceiptAddress = 254

// errTokenRefused answers an account request the relay refused as
// unauthorized; falar withdraw reads its status as "not logged in".
var errTokenRefused = userErr(http.StatusUnauthorized, "%s", StateTokenRevoked)

// CheckWithdraw refuses a withdrawal whose name or receipt address the
// relay would refuse, or that would put control characters into the
// receipt.
func CheckWithdraw(w api.Withdraw) error {
	if len(w.Name) > api.MaxWithdrawName || !utf8.ValidString(w.Name) || strings.ContainsFunc(w.Name, controlOrFormat) {
		return fmt.Errorf("the name must be at most %d bytes, without control characters", api.MaxWithdrawName)
	}
	if w.Email == "" {
		return nil
	}
	local, domain, ok := strings.Cut(w.Email, "@")
	if len(w.Email) > maxReceiptAddress || !ok || local == "" || domain == "" ||
		strings.ContainsFunc(w.Email, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return errors.New("the receipt address is not an email address")
	}
	return nil
}

func controlOrFormat(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf) }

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
// account is being deleted, so this device's token is refused from then on
// and the daemon goes the way of a refused token at once. A failure that is
// not a relay refusal answers 504: the relay may have received the
// withdrawal, and falar withdraw must not say that nothing changed. That
// includes internal, which also stands for an error body that does not
// decode, such as a proxy's.
func (d *daemon) withdraw(ctx context.Context, w api.Withdraw) (api.Withdrawn, error) {
	if err := CheckWithdraw(w); err != nil {
		return api.Withdrawn{}, userErr(http.StatusBadRequest, "%s", err.Error())
	}
	got, err := d.relay.Withdraw(ctx, w)
	if code := relay.ErrorCode(err); err != nil && (code == "" || code == api.CodeInternal) {
		d.log.Warn("no answer to the withdrawal", "err", cutForLog(err.Error()))
		return api.Withdrawn{}, userErr(http.StatusGatewayTimeout, "%s", noAnswer(err))
	}
	if err != nil {
		return api.Withdrawn{}, d.accountFailure("the withdrawal failed", err)
	}
	if got.Account != d.account || got.ReceivedAt.IsZero() || got.ReceiptTo == "" || CheckWithdraw(api.Withdraw{Email: got.ReceiptTo}) != nil {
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
