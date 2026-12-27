package api

import "net/http"

// Error codes.
const (
	CodeBadRequest      = "bad_request"
	CodeUnauthorized    = "unauthorized"
	CodeForbidden       = "forbidden"
	CodeNotFound        = "not_found"
	CodeConflict        = "conflict"
	CodeChainConflict   = "chain_conflict"
	CodeTooLarge        = "too_large"
	CodeRateLimited     = "rate_limited"
	CodeLimitReached    = "limit_reached"
	CodeExpired         = "expired"
	CodeInvalidCode     = "invalid_code"
	CodeDeviceNotActive = "device_not_active"
	CodeDevicePaused    = "device_paused"
	CodeNotInvited      = "not_invited"
	CodeTermsRequired   = "terms_required"
	CodeEmailRequired   = "email_required"
	CodeUnavailable     = "unavailable"
	CodeInternal        = "internal"
	// CodeProjectPaused and CodeProjectLimit answer only a caller that named
	// FeatureProjects.
	CodeProjectPaused = "project_paused"
	CodeProjectLimit  = "project_limit"
)

// Codes lists every error code.
var Codes = []string{
	CodeBadRequest, CodeUnauthorized, CodeForbidden, CodeNotFound, CodeConflict, CodeChainConflict, CodeTooLarge,
	CodeRateLimited, CodeLimitReached, CodeExpired, CodeInvalidCode, CodeDeviceNotActive, CodeDevicePaused, CodeNotInvited, CodeTermsRequired,
	CodeEmailRequired, CodeUnavailable, CodeInternal, CodeProjectPaused, CodeProjectLimit,
}

// codeInfo is each code's HTTP status and the sentence a client shows for it.
var codeInfo = map[string]struct {
	status int
	text   string
}{
	CodeBadRequest:      {http.StatusBadRequest, "The relay refused the request as invalid."},
	CodeUnauthorized:    {http.StatusUnauthorized, "This device is not logged in to the relay, or its login was revoked."},
	CodeForbidden:       {http.StatusForbidden, "The relay does not allow this device to do that."},
	CodeNotFound:        {http.StatusNotFound, "The relay does not know what the request names."},
	CodeConflict:        {http.StatusConflict, "The request conflicts with what the relay holds."},
	CodeChainConflict:   {http.StatusConflict, "The device chain on the relay has moved on; sync and try again."},
	CodeTooLarge:        {http.StatusRequestEntityTooLarge, "The request is too large for the relay."},
	CodeRateLimited:     {http.StatusTooManyRequests, "Too many requests to the relay; try again later."},
	CodeLimitReached:    {http.StatusForbidden, "An account or device limit on the relay is reached."},
	CodeExpired:         {http.StatusGone, "The request refers to something that has expired."},
	CodeInvalidCode:     {http.StatusBadRequest, "The login code is wrong or no longer valid."},
	CodeDeviceNotActive: {http.StatusForbidden, "This device is not an active device of the account."},
	CodeDevicePaused:    {http.StatusForbidden, "This device is paused: the account has more devices than its plan allows."},
	CodeNotInvited:      {http.StatusForbidden, "falar takes new accounts by invitation only at the moment. Ask for an invite at https://falar.dev."},
	CodeTermsRequired:   {http.StatusForbidden, "The relay's current terms need to be accepted first."},
	CodeEmailRequired:   {http.StatusForbidden, "GitHub reports no verified primary email address for this account. Verify one at GitHub, or log in with an email code."},
	CodeUnavailable:     {http.StatusServiceUnavailable, "The relay is temporarily unavailable; try again later."},
	CodeInternal:        {http.StatusInternalServerError, "The relay failed to handle the request."},
	CodeProjectPaused:   {http.StatusForbidden, "This project link is paused: one of the two accounts has more of them than its plan allows."},
	CodeProjectLimit:    {http.StatusForbidden, "The account has as many project links as its plan allows."},
}

// Error is the error object of an error answer. Message is free text from
// the relay for logs; RetryAfter is in seconds; Limit names the cap a link or
// project send ran into.
type Error struct {
	Code       string `json:"code"`
	Message    string `json:"message,omitempty"`
	RetryAfter int    `json:"retry_after,omitempty"`
	Limit      string `json:"limit,omitempty"`
}

// Limits a link or project send can run into.
const (
	LimitLinkRate   = "link_rate"
	LimitLinkDay    = "link_day"
	LimitLinkQueue  = "link_queue"
	LimitLinkBytes  = "link_bytes"
	LimitAccountDay = "account_day"

	LimitProjectRate  = "project_rate"
	LimitProjectDay   = "project_day"
	LimitProjectBytes = "project_bytes"
	LimitProjectQueue = "project_queue"
)

// KnownLimit reports whether s is one of the Limit values.
func KnownLimit(s string) bool {
	switch s {
	case LimitLinkRate, LimitLinkDay, LimitLinkQueue, LimitLinkBytes, LimitAccountDay,
		LimitProjectRate, LimitProjectDay, LimitProjectBytes, LimitProjectQueue:
		return true
	}
	return false
}

// ErrorBody is every error answer: {"error": {...}}.
type ErrorBody struct {
	Error Error `json:"error"`
}

func KnownCode(code string) bool {
	_, ok := codeInfo[code]
	return ok
}

// Text returns the client's fixed sentence for e.Code, the internal one for
// an unknown code. It never includes Message, which comes from the relay.
func (e Error) Text() string {
	if i, ok := codeInfo[e.Code]; ok {
		return i.text
	}
	return codeInfo[CodeInternal].text
}

// HTTPStatus returns the status the relay answers with for code, 500 for an
// unknown code.
func HTTPStatus(code string) int {
	if i, ok := codeInfo[code]; ok {
		return i.status
	}
	return http.StatusInternalServerError
}
