package manage_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/errors"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/store"
)

func newDeviceManager(t *testing.T) (*manage.Manager, oauth2.DeviceAuthorizationStore) {
	t.Helper()

	m := manage.NewDefaultManager()
	m.MustTokenStorage(store.NewMemoryTokenStore())
	cs := store.NewClientStore()
	cs.Set("device-client", &models.Client{
		ID:     "device-client",
		Public: true,
		Domain: "http://localhost",
	})
	m.MapClientStorage(cs)

	ds := manage.NewMemoryDeviceAuthorizationStore()
	m.MapDeviceAuthorizationStorage(ds)
	return m, ds
}

func newDeviceAuth(t *testing.T, m *manage.Manager, exp time.Duration) *oauth2.DeviceAuthorization {
	t.Helper()

	da, err := m.GenerateDeviceAuthorization(context.Background(), &oauth2.TokenGenerateRequest{
		ClientID:      "device-client",
		Scope:         "read",
		DeviceCodeExp: exp,
	})
	if err != nil {
		t.Fatalf("generate device authorization: %v", err)
	}
	return da
}

func TestDeviceAuthorizationAtomicApproveAndDeny(t *testing.T) {
	m, ds := newDeviceManager(t)
	da := newDeviceAuth(t, m, 0)

	const workers = 20
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		wins    int
		winner  string
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				err = m.ApproveDeviceAuthorization(context.Background(), da.UserCode, fmt.Sprintf("user-%d", i))
			} else {
				err = m.DenyDeviceAuthorization(context.Background(), da.UserCode)
			}
			if err == nil {
				mu.Lock()
				wins++
				if i%2 == 0 {
					winner = fmt.Sprintf("user-%d", i)
				}
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()

	if wins != 1 {
		t.Fatalf("expected exactly one successful state transition, got %d", wins)
	}
	final, err := ds.GetByUserCode(context.Background(), da.UserCode)
	if err != nil {
		t.Fatalf("get by user code: %v", err)
	}
	if final.Status == oauth2.DeviceAuthorizationApproved && final.UserID != winner {
		t.Fatalf("approved user = %q, winner = %q", final.UserID, winner)
	}
}

func TestDeviceAuthorizationConcurrentPollSingleUse(t *testing.T) {
	m, _ := newDeviceManager(t)
	da := newDeviceAuth(t, m, 0)
	if err := m.ApproveDeviceAuthorization(context.Background(), da.UserCode, "user-1"); err != nil {
		t.Fatalf("approve: %v", err)
	}

	const workers = 20
	var (
		wg      sync.WaitGroup
		tokens  atomic.Int32
		badReqs atomic.Int32
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ti, err := m.PollDeviceAuthorization(context.Background(), &oauth2.TokenGenerateRequest{
				ClientID:   "device-client",
				DeviceCode: da.DeviceCode,
			})
			if err == nil && ti != nil {
				tokens.Add(1)
			} else if err == errors.ErrInvalidGrant {
				badReqs.Add(1)
			}
		}()
	}
	wg.Wait()

	if tokens.Load() != 1 || badReqs.Load() != workers-1 {
		t.Fatalf("tokens = %d, invalid_grant = %d, want 1 and %d", tokens.Load(), badReqs.Load(), workers-1)
	}
}

func TestDeviceAuthorizationSlowDownIncrementsCumulatively(t *testing.T) {
	m, ds := newDeviceManager(t)
	da := newDeviceAuth(t, m, 0)

	// Force subsequent polls to be too early without relying on wall-clock sleeps.
	ok, err := ds.CompareAndSwapPollState(context.Background(), da.DeviceCode, da.Version, time.Now().Add(time.Hour), 5*time.Second)
	if err != nil || !ok {
		t.Fatalf("seed poll state: ok=%v, err=%v", ok, err)
	}

	for _, want := range []time.Duration{10 * time.Second, 15 * time.Second} {
		_, err := m.PollDeviceAuthorization(context.Background(), &oauth2.TokenGenerateRequest{
			ClientID:   "device-client",
			DeviceCode: da.DeviceCode,
		})
		if err != errors.ErrSlowDown {
			t.Fatalf("expected slow_down, got %v", err)
		}
		updated, err := ds.GetByDeviceCode(context.Background(), da.DeviceCode)
		if err != nil {
			t.Fatalf("get by device code: %v", err)
		}
		if updated.Interval != want {
			t.Fatalf("interval = %v, want %v", updated.Interval, want)
		}
	}
}

func TestDeviceAuthorizationConcurrentSlowDownIncrements(t *testing.T) {
	m, ds := newDeviceManager(t)
	da := newDeviceAuth(t, m, 0)

	ok, err := ds.CompareAndSwapPollState(context.Background(), da.DeviceCode, da.Version, time.Now().Add(time.Hour), 5*time.Second)
	if err != nil || !ok {
		t.Fatalf("seed poll state: ok=%v, err=%v", ok, err)
	}

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := m.PollDeviceAuthorization(context.Background(), &oauth2.TokenGenerateRequest{
				ClientID:   "device-client",
				DeviceCode: da.DeviceCode,
			})
			if err != errors.ErrSlowDown {
				t.Errorf("expected slow_down, got %v", err)
			}
		}()
	}
	wg.Wait()

	updated, err := ds.GetByDeviceCode(context.Background(), da.DeviceCode)
	if err != nil {
		t.Fatalf("get by device code: %v", err)
	}
	if want := (5 + workers*5) * time.Second; updated.Interval != want {
		t.Fatalf("interval = %v, want %v", updated.Interval, want)
	}
}

type approveOnCASStore struct {
	oauth2.DeviceAuthorizationStore
	userCode string
	once     sync.Once
}

func (s *approveOnCASStore) CompareAndSwapPollState(ctx context.Context, deviceCode string, expectVersion uint64, lastPollAt time.Time, interval time.Duration) (bool, error) {
	s.once.Do(func() {
		_, _ = s.DeviceAuthorizationStore.Approve(ctx, s.userCode, "user-1")
	})
	return s.DeviceAuthorizationStore.CompareAndSwapPollState(ctx, deviceCode, expectVersion, lastPollAt, interval)
}

func TestDeviceAuthorizationPollRetriesAfterConcurrentApprove(t *testing.T) {
	m, ds := newDeviceManager(t)
	da := newDeviceAuth(t, m, 0)
	m.MapDeviceAuthorizationStorage(&approveOnCASStore{
		DeviceAuthorizationStore: ds,
		userCode:                 da.UserCode,
	})

	ti, err := m.PollDeviceAuthorization(context.Background(), &oauth2.TokenGenerateRequest{
		ClientID:   "device-client",
		DeviceCode: da.DeviceCode,
	})
	if err != nil || ti == nil || ti.GetUserID() != "user-1" {
		t.Fatalf("expected token after concurrent approve, got ti=%v, err=%v", ti, err)
	}
}

func TestDeviceAuthorizationPollStateLastPollAtMonotonic(t *testing.T) {
	m, ds := newDeviceManager(t)
	da := newDeviceAuth(t, m, 0)

	future := time.Now().Add(time.Hour)
	ok, err := ds.CompareAndSwapPollState(context.Background(), da.DeviceCode, da.Version, future, 5*time.Second)
	if err != nil || !ok {
		t.Fatalf("seed poll state: ok=%v, err=%v", ok, err)
	}

	// A delayed or clock-skewed poll supplies an earlier LastPollAt; it must
	// not rewind the stored timestamp.
	_, err = m.PollDeviceAuthorization(context.Background(), &oauth2.TokenGenerateRequest{
		ClientID:   "device-client",
		DeviceCode: da.DeviceCode,
	})
	if err != errors.ErrSlowDown {
		t.Fatalf("expected slow_down, got %v", err)
	}

	updated, err := ds.GetByDeviceCode(context.Background(), da.DeviceCode)
	if err != nil {
		t.Fatalf("get by device code: %v", err)
	}
	if !updated.LastPollAt.Equal(future) {
		t.Fatalf("LastPollAt regressed: got %v, want %v", updated.LastPollAt, future)
	}
	if updated.Interval != 10*time.Second {
		t.Fatalf("interval = %v, want 10s", updated.Interval)
	}
}

func TestDeviceAuthorizationExpiredUserCodeReusable(t *testing.T) {
	m, ds := newDeviceManager(t)
	da := newDeviceAuth(t, m, 20*time.Millisecond)
	time.Sleep(40 * time.Millisecond)

	if _, err := m.LoadDeviceAuthorization(context.Background(), da.UserCode); err != errors.ErrExpiredToken {
		t.Fatalf("expected expired_token, got %v", err)
	}

	recreated := *da
	recreated.DeviceCode = "new-device-code"
	recreated.CreatedAt = time.Now()
	recreated.ExpiresAt = time.Now().Add(time.Hour)
	if err := ds.Create(context.Background(), &recreated); err != nil {
		t.Fatalf("reuse expired user code: %v", err)
	}
	loaded, err := m.LoadDeviceAuthorization(context.Background(), da.UserCode)
	if err != nil || loaded.DeviceCode != recreated.DeviceCode {
		t.Fatalf("expected recreated authorization, got %v, %v", loaded, err)
	}
}

type conflictStore struct {
	oauth2.DeviceAuthorizationStore
	failures int32
}

func (s *conflictStore) Create(ctx context.Context, info *oauth2.DeviceAuthorization) error {
	if atomic.AddInt32(&s.failures, -1) >= 0 {
		return oauth2.ErrDeviceAuthorizationConflict
	}
	return s.DeviceAuthorizationStore.Create(ctx, info)
}

func TestDeviceAuthorizationRetriesCreateConflict(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failures int32
		wantErr  error
	}{
		{"retry succeeds", 2, nil},
		{"retries exhausted", 10, errors.ErrServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, ds := newDeviceManager(t)
			cs := &conflictStore{DeviceAuthorizationStore: ds, failures: tc.failures}
			m.MapDeviceAuthorizationStorage(cs)

			_, err := m.GenerateDeviceAuthorization(context.Background(), &oauth2.TokenGenerateRequest{
				ClientID: "device-client",
				Scope:    "read",
			})
			if err != tc.wantErr {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
