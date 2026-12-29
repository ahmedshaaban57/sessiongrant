package policy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// Everything in a snapshot is covered by its signature: adding, dropping or
// changing any part makes the agent refuse it.
func TestSnapshotSignatureCoversEveryField(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	cairo := time.FixedZone("EET", 2*3600)
	at := time.Date(2026, 12, 28, 10, 0, 0, 0, cairo)
	grant := func(id string) SignedGrant {
		g, err := Sign(priv, GrantSpec{GrantID: id, IssuedAt: at, ExpiresAt: at.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	build := func() Snapshot {
		s := Snapshot{AgentID: "agt", Nonce: "n", ControllerTime: at, Grants: []SignedGrant{grant("a"), grant("b")}, Revoked: []string{"c"},
			RevokedGrants: []SignedGrant{grant("c")}, Ended: []SignedGrant{grant("d")}, FrontedServices: []string{"10.0.0.1:443"}, LastReportSeq: 5, RestoreID: "r"}
		if err := SignSnapshot(priv, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := build()
	b, _ := json.Marshal(s) // as it goes over the network
	var got Snapshot
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if err := VerifySnapshot(pub, got, "agt", "n"); err != nil {
		t.Fatalf("untouched: %v", err)
	}
	// Really signed, but for somebody else, or an answer to nothing.
	if err := VerifySnapshot(pub, got, "agt2", "n"); !errors.Is(err, ErrBadSnapshot) {
		t.Errorf("another agent's snapshot: %v", err)
	}
	if err := VerifySnapshot(pub, got, "agt", "m"); !errors.Is(err, ErrBadSnapshot) {
		t.Errorf("an old answer: %v", err)
	}
	none := build()
	none.Nonce = ""
	if err := SignSnapshot(priv, &none); err != nil {
		t.Fatal(err)
	}
	if err := VerifySnapshot(pub, none, "agt", ""); !errors.Is(err, ErrBadSnapshot) {
		t.Errorf("no request: %v", err)
	}
	for name, edit := range map[string]func(*Snapshot){
		"drop a grant":         func(s *Snapshot) { s.Grants = s.Grants[:1] },
		"drop all grants":      func(s *Snapshot) { s.Grants = nil },
		"repeat a grant":       func(s *Snapshot) { s.Grants = append(s.Grants, s.Grants[0]) },
		"drop a revocation":    func(s *Snapshot) { s.Revoked = []string{} },
		"add a revocation":     func(s *Snapshot) { s.Revoked = append(s.Revoked, "a") },
		"drop a revoked grant": func(s *Snapshot) { s.RevokedGrants = nil },
		"drop an ended grant":  func(s *Snapshot) { s.Ended = nil },
		"drop a guarded one":   func(s *Snapshot) { s.FrontedServices = nil },
		"change the time":      func(s *Snapshot) { s.ControllerTime = s.ControllerTime.Add(-time.Hour) },
		"change the numbering": func(s *Snapshot) { s.LastReportSeq = 0 },
		"change the restore":   func(s *Snapshot) { s.RestoreID = "x" },
		"another agent":        func(s *Snapshot) { s.AgentID = "other" },
		"another request":      func(s *Snapshot) { s.Nonce = "m" },
		"no signature":         func(s *Snapshot) { s.Signature = "" },
	} {
		s := build()
		edit(&s)
		if err := VerifySnapshot(pub, s, "agt", "n"); !errors.Is(err, ErrBadSnapshot) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
