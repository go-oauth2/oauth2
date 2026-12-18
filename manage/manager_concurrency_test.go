package manage_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	oauth2errors "github.com/go-oauth2/oauth2/v4/errors"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/store"
)

// legacyTokenStore wraps a TokenStore but intentionally does not expose
// oauth2.AtomicTokenStore, so the Manager falls back to its consumeMu path.
type legacyTokenStore struct {
	oauth2.TokenStore
}

func newConcurrencyManager(t *testing.T, legacy bool) *manage.Manager {
	t.Helper()
	manager := manage.NewDefaultManager()
	ts, err := store.NewMemoryTokenStore()
	if err != nil {
		t.Fatal(err)
	}
	if legacy {
		if _, ok := ts.(oauth2.AtomicTokenStore); !ok {
			t.Fatal("built-in memory store should implement oauth2.AtomicTokenStore")
		}
		ts = legacyTokenStore{ts}
		if _, ok := ts.(oauth2.AtomicTokenStore); ok {
			t.Fatal("legacy wrapper must not implement oauth2.AtomicTokenStore")
		}
	}
	manager.MustTokenStorage(ts, nil)

	clientStore := store.NewClientStore()
	_ = clientStore.Set("1", &models.Client{ID: "1", Secret: "11", Domain: "http://localhost"})
	_ = clientStore.Set("2", &models.Client{ID: "2", Secret: "22", Domain: "http://localhost"})
	manager.MapClientStorage(clientStore)
	return manager
}

func issueCode(t *testing.T, manager *manage.Manager) string {
	t.Helper()
	cti, err := manager.GenerateAuthToken(context.Background(), oauth2.Code, &oauth2.TokenGenerateRequest{
		ClientID:    "1",
		UserID:      "123456",
		RedirectURI: "http://localhost/oauth2",
		Scope:       "all",
	})
	if err != nil {
		t.Fatal(err)
	}
	return cti.GetCode()
}

// runConcurrently starts n goroutines released at the same moment.
func runConcurrently(n int, fn func(i int) error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(n)
	done.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer done.Done()
			ready.Done()
			<-start
			errs[i] = fn(i)
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()
	return errs
}

func testConcurrentCodeExchange(t *testing.T, legacy bool) {
	const goroutines = 10
	for round := 0; round < 20; round++ {
		manager := newConcurrencyManager(t, legacy)
		code := issueCode(t, manager)

		errs := runConcurrently(goroutines, func(i int) error {
			_, err := manager.GenerateAccessToken(context.Background(), oauth2.AuthorizationCode, &oauth2.TokenGenerateRequest{
				ClientID:     "1",
				ClientSecret: "11",
				RedirectURI:  "http://localhost/oauth2",
				Code:         code,
			})
			return err
		})

		success := 0
		for i, err := range errs {
			switch {
			case err == nil:
				success++
			case errors.Is(err, oauth2errors.ErrInvalidAuthorizeCode):
			default:
				t.Fatalf("round %d goroutine %d: unexpected error %v", round, i, err)
			}
		}
		if success != 1 {
			t.Fatalf("round %d: expected exactly 1 successful code exchange, got %d", round, success)
		}
	}
}

func testConcurrentRefresh(t *testing.T, legacy bool) {
	const goroutines = 10
	for round := 0; round < 20; round++ {
		manager := newConcurrencyManager(t, legacy)
		manager.SetRefreshTokenCfg(&manage.RefreshingConfig{
			AccessTokenExp:     time.Hour * 2,
			RefreshTokenExp:    time.Hour * 24,
			IsGenerateRefresh:  true,
			IsResetRefreshTime: false,
			IsRemoveAccess:     false,
			IsRemoveRefreshing: true,
		})
		code := issueCode(t, manager)
		ati, err := manager.GenerateAccessToken(context.Background(), oauth2.AuthorizationCode, &oauth2.TokenGenerateRequest{
			ClientID:     "1",
			ClientSecret: "11",
			RedirectURI:  "http://localhost/oauth2",
			Code:         code,
		})
		if err != nil {
			t.Fatal(err)
		}
		refresh := ati.GetRefresh()

		newRefresh := make([]string, goroutines)
		errs := runConcurrently(goroutines, func(i int) error {
			rti, err := manager.RefreshAccessToken(context.Background(), &oauth2.TokenGenerateRequest{
				ClientID: "1",
				Refresh:  refresh,
			})
			if err == nil {
				newRefresh[i] = rti.GetRefresh()
			}
			return err
		})

		success := 0
		winner := ""
		for i, err := range errs {
			switch {
			case err == nil:
				success++
				winner = newRefresh[i]
			case errors.Is(err, oauth2errors.ErrInvalidRefreshToken):
			default:
				t.Fatalf("round %d goroutine %d: unexpected error %v", round, i, err)
			}
		}
		if success != 1 {
			t.Fatalf("round %d: expected exactly 1 successful refresh, got %d (lineage fork)", round, success)
		}
		if _, err := manager.LoadRefreshToken(context.Background(), refresh); !errors.Is(err, oauth2errors.ErrInvalidRefreshToken) {
			t.Fatalf("round %d: old refresh token still usable, err=%v", round, err)
		}
		if _, err := manager.LoadRefreshToken(context.Background(), winner); err != nil {
			t.Fatalf("round %d: winning refresh token not usable: %v", round, err)
		}
		// the winner can be rotated once more, losers cannot reuse the old token
		if _, err := manager.RefreshAccessToken(context.Background(), &oauth2.TokenGenerateRequest{ClientID: "1", Refresh: winner}); err != nil {
			t.Fatalf("round %d: refreshing the winning token failed: %v", round, err)
		}
	}
}

func TestConcurrentCodeExchangeAtomicStore(t *testing.T) { testConcurrentCodeExchange(t, false) }
func TestConcurrentCodeExchangeLegacyStore(t *testing.T) { testConcurrentCodeExchange(t, true) }
func TestConcurrentRefreshAtomicStore(t *testing.T)      { testConcurrentRefresh(t, false) }
func TestConcurrentRefreshLegacyStore(t *testing.T)      { testConcurrentRefresh(t, true) }

// Non-rotating refresh config must keep the old behaviour: the refresh token stays reusable.
func TestRefreshWithoutRotationKeepsRefreshToken(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		manager := newConcurrencyManager(t, legacy)
		manager.SetRefreshTokenCfg(&manage.RefreshingConfig{IsGenerateRefresh: true, IsRemoveRefreshing: false})
		code := issueCode(t, manager)
		ati, err := manager.GenerateAccessToken(context.Background(), oauth2.AuthorizationCode, &oauth2.TokenGenerateRequest{
			ClientID: "1", ClientSecret: "11", RedirectURI: "http://localhost/oauth2", Code: code,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := manager.RefreshAccessToken(context.Background(), &oauth2.TokenGenerateRequest{Refresh: ati.GetRefresh()}); err != nil {
				t.Fatalf("legacy=%v: refresh #%d failed: %v", legacy, i+1, err)
			}
		}
	}
}

// Documents the behaviour change: a code presented with a mismatching client or
// redirect URI is now consumed (burned) instead of remaining redeemable.
func TestCodeBurnedOnClientOrRedirectMismatch(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		manager := newConcurrencyManager(t, legacy)
		code := issueCode(t, manager)
		_, err := manager.GenerateAccessToken(context.Background(), oauth2.AuthorizationCode, &oauth2.TokenGenerateRequest{
			ClientID: "2", ClientSecret: "22", RedirectURI: "http://localhost/oauth2", Code: code,
		})
		if !errors.Is(err, oauth2errors.ErrInvalidAuthorizeCode) {
			t.Fatalf("legacy=%v: expected invalid authorize code for client mismatch, got %v", legacy, err)
		}
		_, err = manager.GenerateAccessToken(context.Background(), oauth2.AuthorizationCode, &oauth2.TokenGenerateRequest{
			ClientID: "1", ClientSecret: "11", RedirectURI: "http://localhost/oauth2", Code: code,
		})
		if !errors.Is(err, oauth2errors.ErrInvalidAuthorizeCode) {
			t.Fatalf("legacy=%v: code should be burned after client mismatch, got %v", legacy, err)
		}

		code = issueCode(t, manager)
		_, err = manager.GenerateAccessToken(context.Background(), oauth2.AuthorizationCode, &oauth2.TokenGenerateRequest{
			ClientID: "1", ClientSecret: "11", RedirectURI: "http://localhost/other", Code: code,
		})
		if !errors.Is(err, oauth2errors.ErrInvalidAuthorizeCode) {
			t.Fatalf("legacy=%v: expected invalid authorize code for redirect mismatch, got %v", legacy, err)
		}
		_, err = manager.GenerateAccessToken(context.Background(), oauth2.AuthorizationCode, &oauth2.TokenGenerateRequest{
			ClientID: "1", ClientSecret: "11", RedirectURI: "http://localhost/oauth2", Code: code,
		})
		if !errors.Is(err, oauth2errors.ErrInvalidAuthorizeCode) {
			t.Fatalf("legacy=%v: code should be burned after redirect mismatch, got %v", legacy, err)
		}
	}
}
