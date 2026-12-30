package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/errors"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/server"
	"github.com/go-oauth2/oauth2/v4/store"
)

func newDeviceTestServer(t *testing.T, configure func(*server.Config)) (*server.Server, *httptest.Server) {
	t.Helper()

	m := manage.NewDefaultManager()
	m.MustTokenStorage(store.NewMemoryTokenStore())
	m.MapDeviceAuthorizationStorage(manage.NewMemoryDeviceAuthorizationStore())

	cs := store.NewClientStore()
	cs.Set("device-client", &models.Client{
		ID:     "device-client",
		Public: true,
		Domain: "http://localhost",
	})
	cs.Set("conf-client", &models.Client{
		ID:     "conf-client",
		Secret: "secret",
		Domain: "http://localhost",
	})
	m.MapClientStorage(cs)

	cfg := server.NewConfig()
	cfg.AllowedGrantTypes = append(cfg.AllowedGrantTypes, oauth2.DeviceCode)
	cfg.DeviceVerificationURI = "https://example.com/device"
	if configure != nil {
		configure(cfg)
	}

	srv := server.NewServer(cfg, m)
	srv.SetClientInfoHandler(server.ClientFormHandler)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/device_authorization":
			if err := srv.HandleDeviceAuthorizationRequest(w, r); err != nil {
				t.Errorf("device authorization: %v", err)
			}
		case "/token":
			if err := srv.HandleTokenRequest(w, r); err != nil {
				t.Errorf("token: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return srv, ts
}

func postFormJSON(t *testing.T, endpoint string, values url.Values) (int, map[string]interface{}) {
	t.Helper()

	resp, err := http.PostForm(endpoint, values)
	if err != nil {
		t.Fatalf("post form: %v", err)
	}
	defer resp.Body.Close()

	var body map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.StatusCode, body
}

func startDeviceAuthorization(t *testing.T, baseURL, clientID, scope string) map[string]interface{} {
	t.Helper()

	status, body := postFormJSON(t, baseURL+"/device_authorization", url.Values{
		"client_id": {clientID},
		"scope":     {scope},
	})
	if status != http.StatusOK {
		t.Fatalf("device authorization status = %d, body = %v", status, body)
	}
	return body
}

func pollDeviceToken(t *testing.T, baseURL, clientID, clientSecret, deviceCode string) (int, map[string]interface{}) {
	t.Helper()

	values := url.Values{
		"grant_type":  {oauth2.DeviceCode.String()},
		"device_code": {deviceCode},
		"client_id":   {clientID},
	}
	if clientSecret != "" {
		values.Set("client_secret", clientSecret)
	}
	return postFormJSON(t, baseURL+"/token", values)
}

func TestDeviceAuthorizationFlow(t *testing.T) {
	srv, ts := newDeviceTestServer(t, nil)

	body := startDeviceAuthorization(t, ts.URL, "device-client", "read")
	deviceCode, _ := body["device_code"].(string)
	userCode, _ := body["user_code"].(string)
	if deviceCode == "" || len(deviceCode) < 43 {
		t.Fatalf("unexpected device_code: %q", deviceCode)
	}
	userCodePattern := regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXYZ]{4}-[BCDFGHJKLMNPQRSTVWXYZ]{4}$`)
	if !userCodePattern.MatchString(userCode) {
		t.Fatalf("unexpected user_code: %q", userCode)
	}
	if got := body["verification_uri"]; got != "https://example.com/device" {
		t.Fatalf("verification_uri = %v", got)
	}
	complete, _ := body["verification_uri_complete"].(string)
	if !strings.Contains(complete, "user_code="+url.QueryEscape(userCode)) {
		t.Fatalf("unexpected verification_uri_complete: %q", complete)
	}
	if got, ok := body["interval"].(float64); !ok || got != 5 {
		t.Fatalf("interval = %v", body["interval"])
	}

	// Polling before the interval returns slow_down.
	status, errorBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status != http.StatusBadRequest || errorBody["error"] != "slow_down" {
		t.Fatalf("expected slow_down, status = %d, body = %v", status, errorBody)
	}

	// Approve using a normalized (lowercase, no hyphen) user code.
	normalized := strings.ToLower(strings.ReplaceAll(userCode, "-", ""))
	if err := srv.ApproveDeviceAuthorization(context.Background(), normalized, "user-1"); err != nil {
		t.Fatalf("approve: %v", err)
	}

	status, tokenBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status != http.StatusOK {
		t.Fatalf("token status = %d, body = %v", status, tokenBody)
	}
	accessToken, _ := tokenBody["access_token"].(string)
	if accessToken == "" {
		t.Fatalf("missing access_token: %v", tokenBody)
	}
	if tokenBody["token_type"] != "Bearer" || tokenBody["scope"] != "read" {
		t.Fatalf("unexpected token response: %v", tokenBody)
	}
	if refresh, _ := tokenBody["refresh_token"].(string); refresh == "" {
		t.Fatalf("expected refresh_token: %v", tokenBody)
	}

	ti, err := srv.Manager.LoadAccessToken(context.Background(), accessToken)
	if err != nil {
		t.Fatalf("load access token: %v", err)
	}
	if ti.GetUserID() != "user-1" || ti.GetClientID() != "device-client" || ti.GetScope() != "read" {
		t.Fatalf("unexpected token info: user=%q client=%q scope=%q",
			ti.GetUserID(), ti.GetClientID(), ti.GetScope())
	}

	// The device code is single use.
	status, replayBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status == http.StatusOK || replayBody["error"] != "invalid_grant" {
		t.Fatalf("expected invalid_grant on replay, status = %d, body = %v", status, replayBody)
	}
}

func TestDeviceAuthorizationPending(t *testing.T) {
	srv, ts := newDeviceTestServer(t, func(cfg *server.Config) {
		cfg.DevicePollingInterval = time.Second
	})

	body := startDeviceAuthorization(t, ts.URL, "device-client", "read")
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)

	time.Sleep(1100 * time.Millisecond)

	status, errorBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status != http.StatusBadRequest || errorBody["error"] != "authorization_pending" {
		t.Fatalf("expected authorization_pending, status = %d, body = %v", status, errorBody)
	}

	if err := srv.ApproveDeviceAuthorization(context.Background(), userCode, "user-2"); err != nil {
		t.Fatalf("approve: %v", err)
	}

	status, tokenBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status != http.StatusOK {
		t.Fatalf("token status = %d, body = %v", status, tokenBody)
	}
	if tokenBody["access_token"] == "" {
		t.Fatalf("missing access_token: %v", tokenBody)
	}
}

func TestDeviceAuthorizationDenied(t *testing.T) {
	srv, ts := newDeviceTestServer(t, nil)

	body := startDeviceAuthorization(t, ts.URL, "device-client", "read")
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)

	if err := srv.DenyDeviceAuthorization(context.Background(), userCode); err != nil {
		t.Fatalf("deny: %v", err)
	}

	status, errorBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status != http.StatusBadRequest || errorBody["error"] != "access_denied" {
		t.Fatalf("expected access_denied, status = %d, body = %v", status, errorBody)
	}
}

func TestDeviceAuthorizationExpired(t *testing.T) {
	_, ts := newDeviceTestServer(t, func(cfg *server.Config) {
		cfg.DeviceCodeExp = 30 * time.Millisecond
	})

	body := startDeviceAuthorization(t, ts.URL, "device-client", "read")
	deviceCode := body["device_code"].(string)

	time.Sleep(60 * time.Millisecond)

	status, errorBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status != http.StatusBadRequest || errorBody["error"] != "expired_token" {
		t.Fatalf("expected expired_token, status = %d, body = %v", status, errorBody)
	}
}

func TestDeviceAuthorizationClientBinding(t *testing.T) {
	srv, ts := newDeviceTestServer(t, nil)

	body := startDeviceAuthorization(t, ts.URL, "device-client", "read")
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)

	if err := srv.ApproveDeviceAuthorization(context.Background(), userCode, "user-1"); err != nil {
		t.Fatalf("approve: %v", err)
	}

	status, errorBody := pollDeviceToken(t, ts.URL, "conf-client", "secret", deviceCode)
	if status == http.StatusOK || errorBody["error"] != "invalid_grant" {
		t.Fatalf("expected invalid_grant for wrong client, status = %d, body = %v", status, errorBody)
	}
}

func TestDeviceAuthorizationConfidentialClientSecret(t *testing.T) {
	_, ts := newDeviceTestServer(t, nil)

	status, body := postFormJSON(t, ts.URL+"/device_authorization", url.Values{
		"client_id":     {"conf-client"},
		"client_secret": {"wrong"},
		"scope":         {"read"},
	})
	if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("expected invalid_client, status = %d, body = %v", status, body)
	}

	status, body = postFormJSON(t, ts.URL+"/device_authorization", url.Values{
		"client_id":     {"conf-client"},
		"client_secret": {"secret"},
		"scope":         {"read"},
	})
	if status != http.StatusOK {
		t.Fatalf("expected success for confidential client, status = %d, body = %v", status, body)
	}
}

func TestDeviceAuthorizationWrongSecretDoesNotConsumeDeviceCode(t *testing.T) {
	srv, ts := newDeviceTestServer(t, nil)

	status, body := postFormJSON(t, ts.URL+"/device_authorization", url.Values{
		"client_id":     {"conf-client"},
		"client_secret": {"secret"},
		"scope":         {"read"},
	})
	if status != http.StatusOK {
		t.Fatalf("device authorization status = %d, body = %v", status, body)
	}
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)

	if err := srv.ApproveDeviceAuthorization(context.Background(), userCode, "user-1"); err != nil {
		t.Fatalf("approve: %v", err)
	}

	status, errorBody := pollDeviceToken(t, ts.URL, "conf-client", "wrong", deviceCode)
	if status != http.StatusUnauthorized || errorBody["error"] != "invalid_client" {
		t.Fatalf("expected invalid_client, status = %d, body = %v", status, errorBody)
	}

	status, tokenBody := pollDeviceToken(t, ts.URL, "conf-client", "secret", deviceCode)
	if status != http.StatusOK || tokenBody["access_token"] == "" {
		t.Fatalf("wrong secret consumed the device code: status = %d, body = %v", status, tokenBody)
	}
}

func TestDeviceAuthorizationBasicHandlerConfidentialClient(t *testing.T) {
	srv, ts := newDeviceTestServer(t, nil)
	srv.SetClientInfoHandler(server.ClientBasicHandler)

	postBasic := func(endpoint string, values url.Values) (int, map[string]interface{}) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("conf-client", "secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post basic: %v", err)
		}
		defer resp.Body.Close()
		var body map[string]interface{}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp.StatusCode, body
	}

	status, body := postBasic(ts.URL+"/device_authorization", url.Values{"scope": {"read"}})
	if status != http.StatusOK {
		t.Fatalf("device authorization status = %d, body = %v", status, body)
	}
	deviceCode := body["device_code"].(string)

	status, errorBody := postBasic(ts.URL+"/token", url.Values{
		"grant_type":  {oauth2.DeviceCode.String()},
		"device_code": {deviceCode},
	})
	if status != http.StatusBadRequest || errorBody["error"] != "slow_down" {
		t.Fatalf("expected slow_down (authenticated poll), status = %d, body = %v", status, errorBody)
	}
}

func TestDeviceAuthorizationRejectsGetOnTokenEndpoint(t *testing.T) {
	srv, ts := newDeviceTestServer(t, func(cfg *server.Config) {
		cfg.AllowGetAccessRequest = true
	})

	body := startDeviceAuthorization(t, ts.URL, "device-client", "read")
	deviceCode := body["device_code"].(string)
	userCode := body["user_code"].(string)

	if err := srv.ApproveDeviceAuthorization(context.Background(), userCode, "user-1"); err != nil {
		t.Fatalf("approve: %v", err)
	}

	q := url.Values{
		"grant_type":  {oauth2.DeviceCode.String()},
		"device_code": {deviceCode},
		"client_id":   {"device-client"},
	}
	resp, err := http.Get(ts.URL + "/token?" + q.Encode())
	if err != nil {
		t.Fatalf("get token: %v", err)
	}
	defer resp.Body.Close()
	var errorBody map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&errorBody); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest || errorBody["error"] != "invalid_request" {
		t.Fatalf("expected GET device_code to be rejected, status = %d, body = %v", resp.StatusCode, errorBody)
	}

	status, tokenBody := pollDeviceToken(t, ts.URL, "device-client", "", deviceCode)
	if status != http.StatusOK || tokenBody["access_token"] == "" {
		t.Fatalf("expected POST to succeed, status = %d, body = %v", status, tokenBody)
	}
}

func TestDeviceAuthorizationInvalidVerificationURI(t *testing.T) {
	_, ts := newDeviceTestServer(t, func(cfg *server.Config) {
		cfg.DeviceVerificationURI = "/device"
	})

	status, body := postFormJSON(t, ts.URL+"/device_authorization", url.Values{
		"client_id": {"device-client"},
		"scope":     {"read"},
	})
	if status != http.StatusInternalServerError || body["error"] != "server_error" {
		t.Fatalf("expected server_error for relative verification URI, status = %d, body = %v", status, body)
	}
}

func TestDeviceAuthorizationExpiredUserCode(t *testing.T) {
	srv, ts := newDeviceTestServer(t, func(cfg *server.Config) {
		cfg.DeviceCodeExp = 30 * time.Millisecond
	})

	body := startDeviceAuthorization(t, ts.URL, "device-client", "read")
	userCode := body["user_code"].(string)

	time.Sleep(60 * time.Millisecond)

	if _, err := srv.LoadDeviceAuthorization(context.Background(), userCode); err != errors.ErrExpiredToken {
		t.Fatalf("expected expired_token on load, got %v", err)
	}
	if err := srv.ApproveDeviceAuthorization(context.Background(), userCode, "user-1"); err != errors.ErrExpiredToken {
		t.Fatalf("expected expired_token on approve, got %v", err)
	}
}
