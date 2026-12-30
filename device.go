package oauth2

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
)

// ErrDeviceAuthorizationConflict indicates a device_code or user_code collision
// during device authorization creation.
var ErrDeviceAuthorizationConflict = errors.New("device authorization conflict")

// DeviceAuthorizationStatus is the lifecycle state of a device authorization request.
type DeviceAuthorizationStatus int

const (
	// DeviceAuthorizationPending means the user has not yet approved or denied the request.
	DeviceAuthorizationPending DeviceAuthorizationStatus = iota
	// DeviceAuthorizationApproved means the user approved the request and the device may exchange
	// the device_code for tokens once.
	DeviceAuthorizationApproved
	// DeviceAuthorizationDenied means the user denied the request.
	DeviceAuthorizationDenied
	// DeviceAuthorizationConsumed means the device_code has already been exchanged for tokens.
	DeviceAuthorizationConsumed
)

// DeviceAuthorization represents a pending device authorization request (RFC 8628).
type DeviceAuthorization struct {
	DeviceCode string
	UserCode   string
	ClientID   string
	Scope      string
	UserID     string
	Status     DeviceAuthorizationStatus
	CreatedAt  time.Time
	ExpiresAt  time.Time
	Interval   time.Duration
	LastPollAt time.Time
	// Version must be incremented on every state mutation so callers can use
	// CompareAndSwapPollState for optimistic concurrency control.
	Version uint64
}

// DeviceAuthorizationStore persists device authorization requests.
//
// Create must return ErrDeviceAuthorizationConflict when either device_code or
// user_code already exists. Approve, Deny, CompareAndSwapPollState and Consume
// must be atomic so multiple server instances can safely share a store:
//   - Approve/Deny may only transition a pending, unexpired request.
//   - CompareAndSwapPollState may only update polling state of a pending,
//     unexpired request whose Version still matches expectVersion; LastPollAt
//     must not be moved backwards by an earlier timestamp.
//   - Consume may only succeed once for an approved, unexpired request.
//
// Every successful mutation (including polling state updates) must increment
// Version so concurrent pollers detect state changes and retry.
type DeviceAuthorizationStore interface {
	Create(ctx context.Context, info *DeviceAuthorization) error
	GetByDeviceCode(ctx context.Context, deviceCode string) (*DeviceAuthorization, error)
	GetByUserCode(ctx context.Context, userCode string) (*DeviceAuthorization, error)
	Approve(ctx context.Context, userCode, userID string) (*DeviceAuthorization, error)
	Deny(ctx context.Context, userCode string) (*DeviceAuthorization, error)
	CompareAndSwapPollState(ctx context.Context, deviceCode string, expectVersion uint64, lastPollAt time.Time, interval time.Duration) (bool, error)
	Consume(ctx context.Context, deviceCode string) (*DeviceAuthorization, error)
}

// DeviceAuthorizationManager is an optional extension of Manager implemented by
// managers that support the device authorization grant.
type DeviceAuthorizationManager interface {
	Manager

	GenerateDeviceAuthorization(ctx context.Context, req *TokenGenerateRequest) (*DeviceAuthorization, error)
	PollDeviceAuthorization(ctx context.Context, req *TokenGenerateRequest) (TokenInfo, error)
	LoadDeviceAuthorization(ctx context.Context, userCode string) (*DeviceAuthorization, error)
	ApproveDeviceAuthorization(ctx context.Context, userCode, userID string) error
	DenyDeviceAuthorization(ctx context.Context, userCode string) error
}

// NormalizeDeviceUserCode canonicalizes a user-supplied user code by removing
// whitespace and dashes and converting it to upper case.
func NormalizeDeviceUserCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
