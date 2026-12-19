package api

import "time"

// MaxWithdrawName bounds Withdraw.Name in bytes.
const MaxWithdrawName = 200

// Account answers GET /v1/account. Email is the account's stored address,
// empty when it has none.
type Account struct {
	ID    string `json:"id"`
	Email string `json:"email,omitempty"`
}

// Withdraw is POST /v1/account/withdraw: the caller's account withdraws
// from its contract and is deleted. Name is optional. Email is where the
// receipt goes, required when the account has no stored address and
// refused when it has one, so a device cannot redirect the receipt.
type Withdraw struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// Withdrawn answers Withdraw: the relay's time of receipt and the address
// the receipt goes to.
type Withdrawn struct {
	Account    string    `json:"account"`
	ReceivedAt time.Time `json:"received_at"`
	ReceiptTo  string    `json:"receipt_to"`
	// DeleteAt is when the relay deletes the account unless a login
	// cancels the withdrawal before then.
	DeleteAt time.Time `json:"delete_at"`
}
