package store_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/store"
)

func TestAtomicConsume(t *testing.T) {
	ctx := context.Background()
	ts, err := store.NewMemoryTokenStore()
	if err != nil {
		t.Fatal(err)
	}
	ats, ok := ts.(oauth2.AtomicTokenStore)
	if !ok {
		t.Fatal("memory token store should implement oauth2.AtomicTokenStore")
	}

	code := &models.Token{
		ClientID: "1", UserID: "u", Code: "code-1",
		CodeCreateAt: time.Now(), CodeExpiresIn: time.Minute,
	}
	if err := ts.Create(ctx, code); err != nil {
		t.Fatal(err)
	}
	ti, err := ats.ConsumeByCode(ctx, "code-1")
	if err != nil || ti == nil || ti.GetCode() != "code-1" || ti.GetUserID() != "u" {
		t.Fatalf("first ConsumeByCode: ti=%v err=%v", ti, err)
	}
	ti, err = ats.ConsumeByCode(ctx, "code-1")
	if err != nil || ti != nil {
		t.Fatalf("second ConsumeByCode should return (nil, nil), got ti=%v err=%v", ti, err)
	}
	if got, err := ts.GetByCode(ctx, "code-1"); err != nil || got != nil {
		t.Fatalf("code should be removed, got %v err=%v", got, err)
	}
	if ti, err := ats.ConsumeByCode(ctx, "missing"); err != nil || ti != nil {
		t.Fatalf("missing code should return (nil, nil), got ti=%v err=%v", ti, err)
	}

	tok := &models.Token{
		ClientID: "1", UserID: "u",
		Access: "access-1", AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
		Refresh: "refresh-1", RefreshCreateAt: time.Now(), RefreshExpiresIn: time.Hour,
	}
	if err := ts.Create(ctx, tok); err != nil {
		t.Fatal(err)
	}
	ti, err = ats.ConsumeByRefresh(ctx, "refresh-1")
	if err != nil || ti == nil || ti.GetRefresh() != "refresh-1" || ti.GetAccess() != "access-1" {
		t.Fatalf("first ConsumeByRefresh: ti=%v err=%v", ti, err)
	}
	ti, err = ats.ConsumeByRefresh(ctx, "refresh-1")
	if err != nil || ti != nil {
		t.Fatalf("second ConsumeByRefresh should return (nil, nil), got ti=%v err=%v", ti, err)
	}
	if got, err := ts.GetByRefresh(ctx, "refresh-1"); err != nil || got != nil {
		t.Fatalf("refresh mapping should be removed, got %v err=%v", got, err)
	}
	if ti, err := ats.ConsumeByRefresh(ctx, "missing"); err != nil || ti != nil {
		t.Fatalf("missing refresh should return (nil, nil), got ti=%v err=%v", ti, err)
	}
}

func TestAtomicConsumeConcurrent(t *testing.T) {
	ctx := context.Background()
	ts, err := store.NewMemoryTokenStore()
	if err != nil {
		t.Fatal(err)
	}
	ats := ts.(oauth2.AtomicTokenStore)
	if err := ts.Create(ctx, &models.Token{ClientID: "1", Code: "c", CodeCreateAt: time.Now(), CodeExpiresIn: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err := ts.Create(ctx, &models.Token{ClientID: "1", Access: "a", AccessCreateAt: time.Now(), AccessExpiresIn: time.Hour,
		Refresh: "r", RefreshCreateAt: time.Now(), RefreshExpiresIn: time.Hour}); err != nil {
		t.Fatal(err)
	}

	const n = 16
	for _, consume := range []func() (oauth2.TokenInfo, error){
		func() (oauth2.TokenInfo, error) { return ats.ConsumeByCode(ctx, "c") },
		func() (oauth2.TokenInfo, error) { return ats.ConsumeByRefresh(ctx, "r") },
	} {
		var wg sync.WaitGroup
		start := make(chan struct{})
		results := make([]oauth2.TokenInfo, n)
		errs := make([]error, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				results[i], errs[i] = consume()
			}(i)
		}
		close(start)
		wg.Wait()
		won := 0
		for i := 0; i < n; i++ {
			if errs[i] != nil {
				t.Fatal(errs[i])
			}
			if results[i] != nil {
				won++
			}
		}
		if won != 1 {
			t.Fatalf("expected exactly one winner, got %d", won)
		}
	}
}
