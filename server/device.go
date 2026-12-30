package server

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/errors"
)

// ValidateDeviceAuthorizationRequest validates a device authorization request
// (RFC 8628 section 3.1) and builds the token generate request.
func (s *Server) ValidateDeviceAuthorizationRequest(r *http.Request) (*oauth2.TokenGenerateRequest, error) {
	if r.Method != http.MethodPost {
		return nil, errors.ErrInvalidRequest
	}
	if err := r.ParseForm(); err != nil {
		return nil, errors.ErrInvalidRequest
	}

	clientID, clientSecret, err := s.ClientInfoHandler(r)
	if err != nil {
		return nil, err
	}
	if clientID == "" {
		return nil, errors.ErrInvalidClient
	}

	tgr := &oauth2.TokenGenerateRequest{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scope:        r.FormValue("scope"),
		Request:      r,
	}

	if !s.CheckGrantType(oauth2.DeviceCode) {
		return nil, errors.ErrUnauthorizedClient
	}
	if fn := s.ClientAuthorizedHandler; fn != nil {
		allowed, err := fn(clientID, oauth2.DeviceCode)
		if err != nil {
			return nil, err
		} else if !allowed {
			return nil, errors.ErrUnauthorizedClient
		}
	}
	if fn := s.ClientScopeHandler; fn != nil {
		allowed, err := fn(tgr)
		if err != nil {
			return nil, err
		} else if !allowed {
			return nil, errors.ErrInvalidScope
		}
	}

	return tgr, nil
}

// HandleDeviceAuthorizationRequest handles the device authorization endpoint
// (RFC 8628 section 3.1).
func (s *Server) HandleDeviceAuthorizationRequest(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()

	// RFC 8628 section 3.3 requires an absolute verification URI; validate it
	// before creating a device authorization so a bad config cannot leave
	// orphaned requests in the store.
	u, err := url.Parse(s.Config.DeviceVerificationURI)
	if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return s.tokenError(ctx, w, errors.ErrServerError)
	}

	tgr, err := s.ValidateDeviceAuthorizationRequest(r)
	if err != nil {
		return s.tokenError(ctx, w, err)
	}
	tgr.DeviceCodeExp = s.Config.DeviceCodeExp
	tgr.DevicePollingInterval = s.Config.DevicePollingInterval

	dm, ok := s.Manager.(oauth2.DeviceAuthorizationManager)
	if !ok {
		return s.tokenError(ctx, w, errors.ErrServerError)
	}
	da, err := dm.GenerateDeviceAuthorization(ctx, tgr)
	if err != nil {
		return s.tokenError(ctx, w, err)
	}

	complete := *u
	q := complete.Query()
	q.Set("user_code", da.UserCode)
	complete.RawQuery = q.Encode()

	expiresIn := int64((da.ExpiresAt.Sub(da.CreatedAt) + time.Second - 1) / time.Second)
	if expiresIn <= 0 {
		expiresIn = 0
	}
	interval := int64((da.Interval + time.Second - 1) / time.Second)
	if interval <= 0 {
		interval = 1
	}

	data := map[string]interface{}{
		"device_code":               da.DeviceCode,
		"user_code":                 da.UserCode,
		"verification_uri":          s.Config.DeviceVerificationURI,
		"verification_uri_complete": complete.String(),
		"expires_in":                expiresIn,
		"interval":                  interval,
	}
	return s.token(w, data, nil)
}

// LoadDeviceAuthorization returns the device authorization associated with a
// user code, for display on the user verification page.
func (s *Server) LoadDeviceAuthorization(ctx context.Context, userCode string) (*oauth2.DeviceAuthorization, error) {
	dm, ok := s.Manager.(oauth2.DeviceAuthorizationManager)
	if !ok {
		return nil, errors.ErrServerError
	}
	return dm.LoadDeviceAuthorization(ctx, userCode)
}

// ApproveDeviceAuthorization approves the device authorization identified by
// userCode on behalf of userID.
func (s *Server) ApproveDeviceAuthorization(ctx context.Context, userCode, userID string) error {
	dm, ok := s.Manager.(oauth2.DeviceAuthorizationManager)
	if !ok {
		return errors.ErrServerError
	}
	return dm.ApproveDeviceAuthorization(ctx, userCode, userID)
}

// DenyDeviceAuthorization denies the device authorization identified by userCode.
func (s *Server) DenyDeviceAuthorization(ctx context.Context, userCode string) error {
	dm, ok := s.Manager.(oauth2.DeviceAuthorizationManager)
	if !ok {
		return errors.ErrServerError
	}
	return dm.DenyDeviceAuthorization(ctx, userCode)
}
