package demo_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// TestAcceptanceScenarios runs the exact scenarios the CLI demo runs and
// fails if any acceptance check fails.
func TestAcceptanceScenarios(t *testing.T) {
	ctx := context.Background()
	var out bytes.Buffer
	db := filepath.Join(t.TempDir(), "accept.db")
	e, err := demo.Setup(ctx, db, &out)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	results, err := e.RunAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 4 {
		t.Fatalf("want 4 scenarios, got %d", len(results))
	}
	for _, c := range e.Failed() {
		t.Errorf("[%s] %s: want %q got %q", c.Scenario, c.Desc, c.Want, c.Got)
	}
	if len(e.Checks) < 20 {
		t.Fatalf("too few checks ran: %d", len(e.Checks))
	}
	if !strings.Contains(out.String(), "[SIMULATED ENFORCEMENT]") {
		t.Fatal("simulated results must be labelled")
	}
	// The audit trail is persisted and split by source.
	ctrlEv, _ := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{Source: "controller"})
	agentEv, _ := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{Source: "agent"})
	if len(ctrlEv) == 0 || len(agentEv) == 0 {
		t.Fatalf("expected both controller (%d) and agent (%d) audit events", len(ctrlEv), len(agentEv))
	}
}
