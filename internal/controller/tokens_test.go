package controller_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func TestDisableAdminTokenKeepsPersonalTokens(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "tok.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	clk := clock.NewFake(time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC))
	on, err := controller.New(ctx, st, clk, controller.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := on.CreateUser(ctx, "a@example.com", "A", "admin")
	shared, _ := on.IssueAdminToken(ctx)
	personal, _ := on.IssueUserToken(ctx, admin.ID)
	if _, err := on.Authenticate(ctx, admin.Email, shared); err != nil {
		t.Fatalf("shared admin token refused while enabled: %v", err)
	}
	cfg := controller.DefaultConfig()
	cfg.DisableAdminToken = true
	off, err := controller.New(ctx, st, clk, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.Authenticate(ctx, admin.Email, shared); !errors.Is(err, controller.ErrBadToken) {
		t.Fatalf("shared admin token with DisableAdminToken: %v, want ErrBadToken", err)
	}
	if _, err := off.Authenticate(ctx, admin.Email, personal); err != nil {
		t.Fatalf("personal token refused: %v", err)
	}
}
