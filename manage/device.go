package manage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	stderrors "errors"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/errors"
)

const deviceUserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXYZ"
const deviceCreateMaxAttempts = 5
const devicePollCASMaxAttempts = 16

func verifyClientSecret(cli oauth2.ClientInfo, secret string) error {
	if cliPass, ok := cli.(oauth2.ClientPasswordVerifier); ok {
		if !cliPass.VerifyPassword(secret) {
			return errors.ErrInvalidClient
		}
	} else if len(cli.GetSecret()) > 0 && secret != cli.GetSecret() {
		return errors.ErrInvalidClient
	}
	return nil
}

func generateDeviceCode() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func generateUserCode() (string, error) {
	const alphabetSize = len(deviceUserCodeAlphabet)
	const maxByte = 256 - (256 % alphabetSize)

	chars := make([]byte, 0, 8)
	buf := make([]byte, 16)
	for len(chars) < 8 {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= maxByte {
				continue
			}
			chars = append(chars, deviceUserCodeAlphabet[int(b)%alphabetSize])
			if len(chars) == 8 {
				break
			}
		}
	}
	return string(chars[:4]) + "-" + string(chars[4:]), nil
}

// GenerateDeviceAuthorization creates a new pending device authorization request.
func (m *Manager) GenerateDeviceAuthorization(ctx context.Context, tgr *oauth2.TokenGenerateRequest) (*oauth2.DeviceAuthorization, error) {
	if tgr == nil || tgr.ClientID == "" {
		return nil, errors.ErrInvalidClient
	}
	cli, err := m.GetClient(ctx, tgr.ClientID)
	if err != nil {
		return nil, err
	}
	if err := verifyClientSecret(cli, tgr.ClientSecret); err != nil {
		return nil, err
	}
	if m.deviceStore == nil {
		return nil, errors.ErrServerError
	}

	exp := tgr.DeviceCodeExp
	if exp <= 0 {
		exp = m.deviceCodeExp
	}
	if exp <= 0 {
		exp = DefaultDeviceCodeExp
	}

	interval := tgr.DevicePollingInterval
	if interval <= 0 {
		interval = m.devicePollingInterval
	}
	if interval <= 0 {
		interval = DefaultDevicePollingInterval
	}

	now := time.Now()
	da := &oauth2.DeviceAuthorization{
		ClientID:   tgr.ClientID,
		Scope:      tgr.Scope,
		Status:     oauth2.DeviceAuthorizationPending,
		CreatedAt:  now,
		ExpiresAt:  now.Add(exp),
		Interval:   interval,
		LastPollAt: now,
	}

	for i := 0; i < deviceCreateMaxAttempts; i++ {
		deviceCode, err := generateDeviceCode()
		if err != nil {
			return nil, err
		}
		userCode, err := generateUserCode()
		if err != nil {
			return nil, err
		}
		da.DeviceCode = deviceCode
		da.UserCode = userCode
		if err := m.deviceStore.Create(ctx, da); err != nil {
			if stderrors.Is(err, oauth2.ErrDeviceAuthorizationConflict) {
				continue
			}
			return nil, err
		}
		return da, nil
	}
	return nil, errors.ErrServerError
}

// LoadDeviceAuthorization returns the device authorization for a user code.
func (m *Manager) LoadDeviceAuthorization(ctx context.Context, userCode string) (*oauth2.DeviceAuthorization, error) {
	if m.deviceStore == nil {
		return nil, errors.ErrServerError
	}
	normalized := oauth2.NormalizeDeviceUserCode(userCode)
	if normalized == "" {
		return nil, errors.ErrInvalidRequest
	}
	da, err := m.deviceStore.GetByUserCode(ctx, normalized)
	if err != nil {
		return nil, err
	}
	if da == nil {
		return nil, errors.ErrInvalidGrant
	}
	if !da.ExpiresAt.IsZero() && time.Now().After(da.ExpiresAt) {
		return nil, errors.ErrExpiredToken
	}
	return da, nil
}

// ApproveDeviceAuthorization marks a pending device authorization as approved for userID.
func (m *Manager) ApproveDeviceAuthorization(ctx context.Context, userCode, userID string) error {
	if userID == "" {
		return errors.ErrInvalidRequest
	}
	normalized := oauth2.NormalizeDeviceUserCode(userCode)
	if normalized == "" {
		return errors.ErrInvalidRequest
	}
	if _, err := m.LoadDeviceAuthorization(ctx, normalized); err != nil {
		return err
	}
	da, err := m.deviceStore.Approve(ctx, normalized, userID)
	if err != nil {
		return err
	}
	if da == nil {
		return errors.ErrInvalidGrant
	}
	return nil
}

// DenyDeviceAuthorization marks a pending device authorization as denied.
func (m *Manager) DenyDeviceAuthorization(ctx context.Context, userCode string) error {
	normalized := oauth2.NormalizeDeviceUserCode(userCode)
	if normalized == "" {
		return errors.ErrInvalidRequest
	}
	if _, err := m.LoadDeviceAuthorization(ctx, normalized); err != nil {
		return err
	}
	da, err := m.deviceStore.Deny(ctx, normalized)
	if err != nil {
		return err
	}
	if da == nil {
		return errors.ErrInvalidGrant
	}
	return nil
}

// PollDeviceAuthorization handles a token endpoint poll for a device code (RFC 8628).
func (m *Manager) PollDeviceAuthorization(ctx context.Context, tgr *oauth2.TokenGenerateRequest) (oauth2.TokenInfo, error) {
	if tgr == nil || tgr.DeviceCode == "" {
		return nil, errors.ErrInvalidRequest
	}
	if m.deviceStore == nil {
		return nil, errors.ErrServerError
	}

	// Authenticate the client before reading or consuming the device code so a
	// bad secret cannot invalidate an approved authorization (RFC 8628 section 3.2).
	cli, err := m.GetClient(ctx, tgr.ClientID)
	if err != nil {
		return nil, err
	}
	if err := verifyClientSecret(cli, tgr.ClientSecret); err != nil {
		return nil, err
	}

	for attempt := 0; attempt < devicePollCASMaxAttempts; attempt++ {
		da, err := m.deviceStore.GetByDeviceCode(ctx, tgr.DeviceCode)
		if err != nil {
			return nil, err
		}
		if da == nil || da.ClientID != tgr.ClientID {
			return nil, errors.ErrInvalidGrant
		}

		now := time.Now()
		if !da.ExpiresAt.IsZero() && now.After(da.ExpiresAt) {
			return nil, errors.ErrExpiredToken
		}

		switch da.Status {
		case oauth2.DeviceAuthorizationPending:
			interval := da.Interval
			if interval <= 0 {
				interval = DefaultDevicePollingInterval
			}
			slowDown := !da.LastPollAt.IsZero() && now.Sub(da.LastPollAt) < interval
			newInterval := interval
			if slowDown {
				// RFC 8628 section 3.5: increase the interval by 5 seconds
				// cumulatively for this and all subsequent requests.
				newInterval = interval + 5*time.Second
			}
			swapped, err := m.deviceStore.CompareAndSwapPollState(ctx, tgr.DeviceCode, da.Version, now, newInterval)
			if err != nil {
				return nil, err
			}
			if swapped {
				if slowDown {
					return nil, errors.ErrSlowDown
				}
				return nil, errors.ErrAuthorizationPending
			}
			// Concurrent approval, denial, expiration or another poll changed
			// the state; re-read before deciding the response.
			continue

		case oauth2.DeviceAuthorizationDenied:
			return nil, errors.ErrDeviceAccessDenied

		case oauth2.DeviceAuthorizationApproved:
			consumed, err := m.deviceStore.Consume(ctx, tgr.DeviceCode)
			if err != nil {
				return nil, err
			}
			if consumed == nil {
				return nil, errors.ErrInvalidGrant
			}
			tgr.UserID = consumed.UserID
			tgr.Scope = consumed.Scope
			return m.GenerateAccessToken(ctx, oauth2.DeviceCode, tgr)
		}
		return nil, errors.ErrInvalidGrant
	}

	// Contention on the same device code is itself a reason to back off.
	return nil, errors.ErrSlowDown
}
