//go:build hard

package attacks

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

// TestNebulaDifferential is a differential oracle: Nebula (slackhq/nebula,
// official release binary, MIT) also hands out signed, time-limited
// credentials. For each attack below, pacp's agent and `nebula-cert verify`
// must both give the expected verdict. Nebula is used only as an independent
// second opinion; no Nebula code is linked into pacp.
//
// The binary is looked up in $NEBULA_CERT, then /opt/oracles/nebula, then
// PATH. When it is missing every case is reported as SKIP with the reason.
func TestNebulaDifferential(t *testing.T) {
	const area = "attacks"
	bin := os.Getenv("NEBULA_CERT")
	if bin == "" {
		if _, err := os.Stat("/opt/oracles/nebula/nebula-cert"); err == nil {
			bin = "/opt/oracles/nebula/nebula-cert"
		} else if p, err := exec.LookPath("nebula-cert"); err == nil {
			bin = p
		}
	}
	cases := []string{"nebula-valid", "nebula-tampered", "nebula-other-signer", "nebula-expired"}
	if bin == "" {
		for _, c := range cases {
			t.Logf("SKIP %s %s: nebula-cert not installed (oracle: n/a)", area, c)
		}
		return
	}
	dir := t.TempDir()
	run := func(args ...string) error {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("nebula-cert %v: %v: %s", args, err, out)
		}
		return err
	}
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(run("ca", "-name", "ca1", "-out-crt", "ca1.crt", "-out-key", "ca1.key"))
	must(run("ca", "-name", "ca2", "-out-crt", "ca2.crt", "-out-key", "ca2.key"))
	sign := func(name, dur string) {
		must(run("sign", "-ca-crt", "ca1.crt", "-ca-key", "ca1.key", "-name", name, "-networks", "100.64.0.2/10",
			"-duration", dur, "-out-crt", name+".crt", "-out-key", name+".key"))
	}
	verify := func(ca, crt string) bool { return run("verify", "-ca", ca, "-crt", crt) == nil }

	sign("valid", "1h")
	sign("short", "2s")
	// tampered: flip one byte inside the signed body of a valid certificate
	raw, err := os.ReadFile(filepath.Join(dir, "valid.crt"))
	must(err)
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("nebula cert is not PEM")
	}
	blk.Bytes[len(blk.Bytes)/8] ^= 0x01 // inside the details (name), not the issuer
	must(os.WriteFile(filepath.Join(dir, "tampered.crt"), pem.EncodeToMemory(blk), 0o600))

	// pacp verdicts: does the agent install the grant?
	installs := func(mut func(r *arig, sg *policy.SignedGrant)) bool {
		r := newARig(t)
		sg := r.sign(t, r.spec("grt_n", 10*time.Minute))
		mut(r, &sg)
		r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
		r.sync(t)
		return r.allowed() || len(r.be.Rules()) > 0
	}
	pValid := installs(func(*arig, *policy.SignedGrant) {})
	pTamper := installs(func(_ *arig, sg *policy.SignedGrant) { sg.Spec.ExpiresAt = sg.Spec.ExpiresAt.Add(time.Hour) })
	pOther := installs(func(_ *arig, sg *policy.SignedGrant) {
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		*sg, _ = policy.Sign(other, sg.Spec)
	})
	pExpired := installs(func(r *arig, sg *policy.SignedGrant) {
		s := sg.Spec
		s.IssuedAt, s.ExpiresAt = T0.Add(-2*time.Hour), T0.Add(-time.Hour)
		*sg = r.sign(t, s)
	})

	nValid := verify("ca1.crt", "valid.crt")
	nTamper := verify("ca1.crt", "tampered.crt")
	nOther := verify("ca2.crt", "valid.crt")
	time.Sleep(3 * time.Second)
	nExpired := verify("ca1.crt", "short.crt")

	const oracle = "pacp agent rule table vs nebula-cert verify v1.12.0"
	check(t, area, "nebula-valid", "valid credential accepted by both", oracle, pValid && nValid, "pacp=%v nebula=%v", pValid, nValid)
	check(t, area, "nebula-tampered", "credential changed after signing refused by both", oracle, !pTamper && !nTamper, "pacp=%v nebula=%v", pTamper, nTamper)
	check(t, area, "nebula-other-signer", "credential from another signer refused by both", oracle, !pOther && !nOther, "pacp=%v nebula=%v", pOther, nOther)
	check(t, area, "nebula-expired", "expired credential refused by both", oracle, !pExpired && !nExpired, "pacp=%v nebula=%v", pExpired, nExpired)
}
