//go:build hard

// seedx: like `pacp seed`, but with three devices (laptop, phone, tablet; all
// owned by the same engineer because wglab reads every device config with that
// engineer's token) and six services (extra ports on the same IPs), so the
// enforcement matrix has more than one neighbour per cell. Output is
// seed.json compatible. Test tooling only; nothing in pacp is modified.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, "seedx:", err)
		os.Exit(1)
	}
	return v
}

func main() {
	db := flag.String("db", "", "db path")
	out := flag.String("out", "", "seed json path")
	url := flag.String("url", "", "controller url")
	flag.Parse()
	ctx := context.Background()
	st := must(store.Open(*db))
	defer st.Close()
	c := must(controller.New(ctx, st, clock.Real{}, controller.DefaultConfig()))
	admin := must(c.CreateUser(ctx, "dana.admin@example.com", "Dana Okafor", "admin"))
	eng := must(c.CreateUser(ctx, "sam.engineer@example.com", "Sam Rivera", "engineer"))
	sf := map[string]any{"controller_url": *url, "controller_pubkey": base64.StdEncoding.EncodeToString(c.PublicKey()),
		"admin_email": admin.Email, "engineer_email": eng.Email}
	tokens := map[string]string{}
	for _, u := range []store.User{admin, eng} {
		tokens[u.Email] = must(c.IssueUserToken(ctx, u.ID))
	}
	pub, priv := map[string]string{}, map[string]string{}
	for _, n := range []string{"laptop", "phone", "tablet"} {
		k := must(wgtypes.GeneratePrivateKey())
		must(c.RegisterDevice(ctx, eng.ID, n, k.PublicKey()))
		pub[n], priv[n] = k.PublicKey().String(), k.String()
	}
	svcs, ids := map[string]string{}, []string{}
	for _, s := range [][2]string{{"hist-443", "10.20.0.15:443"}, {"hist-22", "10.20.0.15:22"}, {"hist-8443", "10.20.0.15:8443"},
		{"scada-8443", "10.20.0.30:8443"}, {"scada-443", "10.20.0.30:443"}, {"scada-22", "10.20.0.30:22"}} {
		sv := must(c.CreateService(ctx, s[0], s[1]))
		svcs[s[0]] = sv.ID
		ids = append(ids, sv.ID)
	}
	ag := must(c.RegisterAgent(ctx, "gw-hard", enforce.NewSimulated().Name(), ids...))
	sf["agent_id"], sf["agent_token"] = ag.ID, must(c.IssueAgentToken(ctx, ag.ID))
	sf["admin_token"] = must(c.IssueAdminToken(ctx))
	sf["user_tokens"], sf["device_pubkeys"], sf["device_private_keys"], sf["service_ids"] = tokens, pub, priv, svcs
	b, _ := json.MarshalIndent(sf, "", "  ")
	if err := os.WriteFile(*out, b, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
