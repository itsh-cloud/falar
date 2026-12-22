package mcpserver

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"falar.dev/falar/internal/daemon"
	"falar.dev/falar/internal/daemonclient"
	"falar.dev/falar/protocol/api"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const toolWithdraw = "falar_withdraw"

type withdrawIn struct{}

// withdraw prepares the account's withdrawal. The user gives it themselves,
// with the name and address only they enter.
func (t *tools) withdraw(ctx context.Context, req *mcp.CallToolRequest, _ withdrawIn) (*mcp.CallToolResult, opOut, error) {
	return t.prepare(ctx, req, toolWithdraw, daemon.OpWithdraw, daemon.OpParams{})
}

// placeholder until the dialog texts are approved
const (
	placeholderWithdrawText         = "PLACEHOLDER: statement and effects"
	placeholderWithdrawName         = "PLACEHOLDER: name"
	placeholderWithdrawNameHelp     = "PLACEHOLDER: optional"
	placeholderWithdrawEmail        = "PLACEHOLDER: receipt address"
	placeholderWithdrawEmailHelp    = "PLACEHOLDER: where the receipt goes"
	placeholderWithdrawConfirm      = "PLACEHOLDER: confirm"
	placeholderWithdrawConfirmHelp  = "PLACEHOLDER: what confirming does"
	placeholderWithdrawMayHaveGone  = "PLACEHOLDER: it is open whether the withdrawal arrived"
	placeholderWithdrawNoWithdrawal = "PLACEHOLDER: no outcome"
)

func noReceipt(v daemon.OpView) bool {
	return slices.Contains(v.Facts, daemon.OpFact{Label: daemon.FactReceipt, Value: daemon.NoReceipt})
}

// askWithdraw completes r, the form of a withdrawal. It asks for an address
// only when the account has none.
func askWithdraw(v daemon.OpView, r round) round {
	r.Message += "\n" + placeholderWithdrawText
	r.Fields = []field{{Name: "name1", Title: placeholderWithdrawName, Description: placeholderWithdrawNameHelp}}
	if noReceipt(v) {
		r.Fields = append(r.Fields, field{Name: "email1", Title: placeholderWithdrawEmail, Description: placeholderWithdrawEmailHelp})
	}
	r.Fields = append(r.Fields, field{Name: "confirm1", Bool: true, Title: placeholderWithdrawConfirm, Description: placeholderWithdrawConfirmHelp})
	return r
}

// withdrawEntries puts what the person entered into c, or returns what of
// it the relay would refuse.
func withdrawEntries(v daemon.OpView, a answer, c *daemon.OpConfirm) (invalid string) {
	c.Name, c.Email = a.text("name1"), a.text("email1")
	if daemon.CheckWithdraw(api.Withdraw{Name: c.Name}) != nil {
		return "name"
	}
	if noReceipt(v) && c.Email == "" || daemon.CheckWithdraw(api.Withdraw{Email: c.Email}) != nil {
		return "receipt address"
	}
	return ""
}

// mayHaveGone reports whether a withdrawal that failed with err may have
// reached the relay. Then no result may say that it still waits.
func mayHaveGone(err error) bool {
	var e *daemonclient.Error
	if errors.As(err, &e) {
		return e.Status >= http.StatusInternalServerError && e.Status != http.StatusBadGateway && e.Status != http.StatusServiceUnavailable
	}
	return !errors.Is(err, daemonclient.ErrOldDaemon)
}
