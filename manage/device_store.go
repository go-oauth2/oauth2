package manage

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/go-oauth2/oauth2/v4"
)

const deviceStoreCleanupInterval = 10 * time.Second

// NewMemoryDeviceAuthorizationStore creates an in-memory device authorization store.
func NewMemoryDeviceAuthorizationStore() oauth2.DeviceAuthorizationStore {
	return &memoryDeviceAuthorizationStore{
		byDeviceCode: make(map[string]oauth2.DeviceAuthorization),
		byUserCode:   make(map[string]string),
	}
}

type memoryDeviceAuthorizationStore struct {
	mu           sync.Mutex
	byDeviceCode map[string]oauth2.DeviceAuthorization
	byUserCode   map[string]string
	lastCleanup  time.Time
}

func cloneDeviceAuthorization(info *oauth2.DeviceAuthorization) *oauth2.DeviceAuthorization {
	if info == nil {
		return nil
	}
	clone := *info
	return &clone
}

func isDeviceAuthorizationExpired(info *oauth2.DeviceAuthorization, now time.Time) bool {
	return !info.ExpiresAt.IsZero() && now.After(info.ExpiresAt)
}

func (s *memoryDeviceAuthorizationStore) deleteLocked(deviceCode, userCode string) {
	delete(s.byDeviceCode, deviceCode)
	normalized := oauth2.NormalizeDeviceUserCode(userCode)
	if mapped, ok := s.byUserCode[normalized]; ok && mapped == deviceCode {
		delete(s.byUserCode, normalized)
	}
}

// cleanupExpiredLocked removes expired records. It is throttled so that a high
// creation rate does not turn every Create into a full scan.
func (s *memoryDeviceAuthorizationStore) cleanupExpiredLocked(now time.Time) {
	if !s.lastCleanup.IsZero() && now.Sub(s.lastCleanup) < deviceStoreCleanupInterval {
		return
	}
	s.lastCleanup = now
	for deviceCode, info := range s.byDeviceCode {
		if isDeviceAuthorizationExpired(&info, now) {
			s.deleteLocked(deviceCode, info.UserCode)
		}
	}
}

func (s *memoryDeviceAuthorizationStore) Create(ctx context.Context, info *oauth2.DeviceAuthorization) error {
	if info == nil || info.DeviceCode == "" {
		return errors.New("invalid device authorization")
	}
	userCode := oauth2.NormalizeDeviceUserCode(info.UserCode)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.cleanupExpiredLocked(now)

	if existing, ok := s.byDeviceCode[info.DeviceCode]; ok {
		if !isDeviceAuthorizationExpired(&existing, now) {
			return oauth2.ErrDeviceAuthorizationConflict
		}
		s.deleteLocked(info.DeviceCode, existing.UserCode)
	}
	if userCode != "" {
		if deviceCode, ok := s.byUserCode[userCode]; ok {
			if existing, ok := s.byDeviceCode[deviceCode]; ok && !isDeviceAuthorizationExpired(&existing, now) {
				return oauth2.ErrDeviceAuthorizationConflict
			}
			s.deleteLocked(deviceCode, userCode)
		}
	}

	if info.Version == 0 {
		info.Version = 1
	}
	s.byDeviceCode[info.DeviceCode] = *cloneDeviceAuthorization(info)
	if userCode != "" {
		s.byUserCode[userCode] = info.DeviceCode
	}
	return nil
}

func (s *memoryDeviceAuthorizationStore) GetByDeviceCode(ctx context.Context, deviceCode string) (*oauth2.DeviceAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	info, ok := s.byDeviceCode[deviceCode]
	if !ok {
		return nil, nil
	}
	return cloneDeviceAuthorization(&info), nil
}

func (s *memoryDeviceAuthorizationStore) GetByUserCode(ctx context.Context, userCode string) (*oauth2.DeviceAuthorization, error) {
	userCode = oauth2.NormalizeDeviceUserCode(userCode)

	s.mu.Lock()
	defer s.mu.Unlock()

	deviceCode, ok := s.byUserCode[userCode]
	if !ok {
		return nil, nil
	}
	info, ok := s.byDeviceCode[deviceCode]
	if !ok {
		delete(s.byUserCode, userCode)
		return nil, nil
	}
	// Return expired records as well so callers can report expired_token;
	// Create and the throttled sweep reclaim their user codes.
	return cloneDeviceAuthorization(&info), nil
}

func (s *memoryDeviceAuthorizationStore) Approve(ctx context.Context, userCode, userID string) (*oauth2.DeviceAuthorization, error) {
	userCode = oauth2.NormalizeDeviceUserCode(userCode)

	s.mu.Lock()
	defer s.mu.Unlock()

	deviceCode, ok := s.byUserCode[userCode]
	if !ok {
		return nil, nil
	}
	info, ok := s.byDeviceCode[deviceCode]
	if !ok || isDeviceAuthorizationExpired(&info, time.Now()) || info.Status != oauth2.DeviceAuthorizationPending {
		return nil, nil
	}

	info.UserID = userID
	info.Status = oauth2.DeviceAuthorizationApproved
	info.Version++
	s.byDeviceCode[deviceCode] = info
	return cloneDeviceAuthorization(&info), nil
}

func (s *memoryDeviceAuthorizationStore) Deny(ctx context.Context, userCode string) (*oauth2.DeviceAuthorization, error) {
	userCode = oauth2.NormalizeDeviceUserCode(userCode)

	s.mu.Lock()
	defer s.mu.Unlock()

	deviceCode, ok := s.byUserCode[userCode]
	if !ok {
		return nil, nil
	}
	info, ok := s.byDeviceCode[deviceCode]
	if !ok || isDeviceAuthorizationExpired(&info, time.Now()) || info.Status != oauth2.DeviceAuthorizationPending {
		return nil, nil
	}

	info.Status = oauth2.DeviceAuthorizationDenied
	info.Version++
	s.byDeviceCode[deviceCode] = info
	return cloneDeviceAuthorization(&info), nil
}

func (s *memoryDeviceAuthorizationStore) CompareAndSwapPollState(ctx context.Context, deviceCode string, expectVersion uint64, lastPollAt time.Time, interval time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	info, ok := s.byDeviceCode[deviceCode]
	if !ok || info.Version != expectVersion ||
		isDeviceAuthorizationExpired(&info, time.Now()) ||
		info.Status != oauth2.DeviceAuthorizationPending {
		return false, nil
	}

	// Guard against clock skew and out-of-order writes: LastPollAt must never
	// move backwards, otherwise a skewed instance could weaken the throttle.
	if lastPollAt.After(info.LastPollAt) {
		info.LastPollAt = lastPollAt
	}
	info.Interval = interval
	info.Version++
	s.byDeviceCode[deviceCode] = info
	return true, nil
}

func (s *memoryDeviceAuthorizationStore) Consume(ctx context.Context, deviceCode string) (*oauth2.DeviceAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	info, ok := s.byDeviceCode[deviceCode]
	if !ok {
		return nil, nil
	}
	if info.Status != oauth2.DeviceAuthorizationApproved {
		return nil, nil
	}
	if isDeviceAuthorizationExpired(&info, time.Now()) {
		s.deleteLocked(deviceCode, info.UserCode)
		return nil, nil
	}

	s.deleteLocked(deviceCode, info.UserCode)
	info.Status = oauth2.DeviceAuthorizationConsumed
	info.Version++
	return cloneDeviceAuthorization(&info), nil
}
