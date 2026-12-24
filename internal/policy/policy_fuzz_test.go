//go:build hard

package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"
)

// FuzzVerify feeds arbitrary bytes as a SignedGrant to Verify. Oracle: no
// panic, and Verify may only accept a grant whose canonical encoding equals
// one of the specs the harness actually signed (the key never leaves the
// harness), i.e. no forgery by mutation.
func FuzzVerify(f *testing.F) {
	seed := make([]byte, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	t0 := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	specs := []GrantSpec{
		{GrantID: "grt_1", DeviceID: "dev_1", DevicePubKey: "k", DeviceTunnelIP: "100.64.0.2", ServiceID: "svc_1", ServiceAddr: "10.0.0.1:443", IssuedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		{GrantID: "grt_2", DevicePubKey: "k2", ServiceID: "svc_2", ServiceAddr: "10.0.0.2:22", MaxOffline: 6 * time.Second, IssuedAt: t0, ExpiresAt: t0.Add(8 * time.Hour)},
	}
	var signed [][]byte
	for _, s := range specs {
		sg, err := Sign(priv, s)
		if err != nil {
			f.Fatal(err)
		}
		b, _ := json.Marshal(sg)
		f.Add(b)
		signed = append(signed, mustCanon(f, s))
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"spec":{"issued_at":"0000-01-01T00:00:00Z"},"signature":""}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var g SignedGrant
		if json.Unmarshal(data, &g) != nil {
			return
		}
		if err := Verify(pub, g); err != nil {
			return
		}
		got, err := g.Spec.canonical()
		if err != nil {
			t.Fatalf("Verify accepted a spec whose canonical form fails: %v", err)
		}
		for _, s := range signed {
			if bytes.Equal(got, s) {
				return
			}
		}
		t.Fatalf("FORGERY: Verify accepted %s which was never signed", got)
	})
}

func mustCanon(f *testing.F, s GrantSpec) []byte {
	b, err := s.canonical()
	if err != nil {
		f.Fatal(err)
	}
	return b
}
