//go:build hard

package agent_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

// fuzzCP answers with the fuzzed snapshot, signed by the controller key for
// this request (so the fuzzer reaches apply, not only the signature check).
type fuzzCP struct {
	snap policy.Snapshot
	priv ed25519.PrivateKey
}

func (c *fuzzCP) Sync(_ context.Context, _, nonce string, _ []policy.Report) (policy.Snapshot, error) {
	s := c.snap
	s.Nonce = nonce
	if err := policy.SignSnapshot(c.priv, &s); err != nil {
		return s, err
	}
	return s, nil
}

// FuzzAgentApply feeds arbitrary JSON snapshots to a running agent. Oracle:
// no panic; every rule installed in the backend is one of the grants the
// harness signed (fields identical, TTL within the signed lifetime); a
// snapshot never extends access past the signed lifetime; Check never panics.
func FuzzAgentApply(f *testing.F) {
	seed := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	t0 := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	dk, _ := wgtypes.NewKey(bytes.Repeat([]byte{7}, 32)) // fixed: every fuzz worker must see the same seed key
	dev := dk.PublicKey()
	spec := policy.GrantSpec{GrantID: "grt_1", DeviceID: "dev_1", DevicePubKey: dev.String(), DeviceTunnelIP: "100.64.0.2", ServiceID: "svc_1", ServiceAddr: "10.0.0.1:443",
		MaxOffline: 30 * time.Second, IssuedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}
	sg, err := policy.Sign(priv, spec)
	if err != nil {
		f.Fatal(err)
	}
	valid := policy.Snapshot{AgentID: "a", ControllerTime: t0, Grants: []policy.SignedGrant{sg}, Revoked: []string{}, LastReportSeq: 3}
	b, _ := json.Marshal(valid)
	f.Add(b)
	rev := valid
	rev.Revoked = []string{"grt_1"}
	rev.RevokedGrants = []policy.SignedGrant{sg}
	b, _ = json.Marshal(rev)
	f.Add(b)
	end := valid
	end.Grants = nil
	end.Ended = []policy.SignedGrant{sg}
	b, _ = json.Marshal(end)
	f.Add(b)
	f.Add([]byte(`{"controller_time":"2026-12-14T08:00:00Z","grants":[{"spec":{"grant_id":"x"},"signature":"AA=="}]}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var snap policy.Snapshot
		if json.Unmarshal(data, &snap) != nil {
			return
		}
		clk := clock.NewFake(t0)
		be := enforce.NewSimulated()
		a := agent.New(agent.Config{ID: "a", ControllerKey: pub, SkewTolerance: time.Minute}, clk, be, &fuzzCP{snap: snap, priv: priv})
		ctx := context.Background()
		if err := a.Sync(ctx); err != nil {
			if errors.Is(err, agent.ErrBadSnapshot) {
				return // e.g. a fuzzed agent_id: refused, nothing applied
			}
			t.Fatalf("sync: %v", err)
		}
		check := func(when string) {
			for _, r := range be.Rules() {
				if r.GrantID != spec.GrantID || r.DeviceKey != dev || r.ServiceID != spec.ServiceID || r.ServiceAddr != spec.ServiceAddr || r.TunnelIP.String() != spec.DeviceTunnelIP {
					t.Fatalf("%s: UNSIGNED/ALTERED RULE installed: %+v", when, r)
				}
				if r.TTL > spec.ExpiresAt.Sub(spec.IssuedAt) {
					t.Fatalf("%s: rule TTL %s exceeds signed lifetime", when, r.TTL)
				}
			}
			for _, g := range a.Status().Grants {
				if g.Remaining > spec.ExpiresAt.Sub(spec.IssuedAt) {
					t.Fatalf("%s: remaining %s exceeds signed lifetime", when, g.Remaining)
				}
			}
		}
		check("after sync")
		a.Check(ctx, dev, "svc_1")
		// past the signed lifetime nothing may be allowed
		clk.Advance(10*time.Minute + time.Second)
		if d := a.Check(ctx, dev, "svc_1"); d.Allowed {
			t.Fatalf("access allowed after signed expiry: %+v", d)
		}
		if len(be.Rules()) != 0 {
			t.Fatalf("rules left after signed expiry: %+v", be.Rules())
		}
		// second sync of the same data must not panic or install anything new that is unsigned
		_ = a.Sync(ctx)
		a.Tick(ctx)
		check("after second sync")
	})
}
