package httpapi_test

import (
	"context"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const dana = "dana.admin@example.com"

func newKey(t *testing.T) string {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().String()
}

// A new person, device and service, added over HTTP, can be used for a grant
// that the running agent confirms without a restart; offboarding ends it all.
func TestAddPersonDeviceServiceThenOffboard(t *testing.T) {
	r := newRig(t)
	code, u := r.do(t, "POST", "/api/users", r.admin, dana, map[string]string{"email": "nour@example.com", "name": "Nour Adel"})
	if code != 201 {
		t.Fatalf("create user: %d %v", code, u)
	}
	uid, tok := u["user"].(map[string]any)["ID"].(string), u["token"].(string)
	if code, me := r.do(t, "GET", "/api/me", tok, "nour@example.com", nil); code != 200 || me["role"] != "engineer" {
		t.Fatalf("new person signs in: %d %v", code, me)
	}
	if code, d := r.do(t, "POST", "/api/devices", r.admin, dana, map[string]string{"user_id": uid, "name": "nour-laptop", "wg_public_key": newKey(t)}); code != 201 || d["TunnelIP"] == "" {
		t.Fatalf("create device: %d %v", code, d)
	}
	if code, s := r.do(t, "POST", "/api/services", r.admin, dana, map[string]string{"name": "wiki", "address": "10.20.0.40:443", "agent_id": r.e.AgentRecord.ID, "max_offline": "10m"}); code != 201 {
		t.Fatalf("create service: %d %v", code, s)
	}
	code, g := r.do(t, "POST", "/api/grants", r.admin, dana, map[string]string{"user_email": "nour@example.com", "device": "nour-laptop", "service": "wiki", "duration": "1h", "reason": "WO-9"})
	if code != 201 || g["max_offline"] != "10m0s" {
		t.Fatalf("grant: %d %v", code, g)
	}
	id := g["id"].(string)
	sync := func(want string) {
		t.Helper()
		for i := 0; i < 2; i++ { // one sync fetches, the next delivers the report
			if err := r.ag.Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		if _, g := r.do(t, "GET", "/api/grants/"+id, r.admin, dana, nil); !strings.HasPrefix(g["status"].(string), want) {
			t.Fatalf("status %v, want %s", g["status"], want)
		}
	}
	sync("ACTIVE")

	if code, _ := r.do(t, "POST", "/api/users/"+uid+"/offboard", r.admin, dana, map[string]string{"reason": ""}); code != 400 {
		t.Fatalf("offboard without a reason: %d", code)
	}
	code, o := r.do(t, "POST", "/api/users/"+uid+"/offboard", r.admin, dana, map[string]string{"reason": "left the company"})
	if code != 200 || len(o["revoked_grants"].([]any)) != 1 {
		t.Fatalf("offboard: %d %v", code, o)
	}
	if code, _ := r.do(t, "GET", "/api/me", tok, "nour@example.com", nil); code != 401 {
		t.Fatalf("old token after offboarding: %d", code)
	}
	if _, g := r.do(t, "GET", "/api/grants/"+id, r.admin, dana, nil); g["status"] != "REVOCATION PENDING" {
		t.Fatalf("before the gateway confirms: %v", g["status"])
	}
	sync("REVOKED")
}

func TestReplaceTokenEndsTheOldOne(t *testing.T) {
	r := newRig(t)
	code, b := r.do(t, "POST", "/api/users/"+r.e.Engineer.ID+"/token", r.admin, dana, nil)
	if code != 200 {
		t.Fatalf("%d %v", code, b)
	}
	if code, _ := r.do(t, "GET", "/api/me", r.engTok, r.e.Engineer.Email, nil); code != 401 {
		t.Fatalf("old token: %d", code)
	}
	if code, _ := r.do(t, "GET", "/api/me", b["token"].(string), r.e.Engineer.Email, nil); code != 200 {
		t.Fatalf("new token: %d", code)
	}
}

// An administrator must not get a second administrator identity: that would
// let them approve their own requests.
func TestAdministratorsAreNotManagedHere(t *testing.T) {
	r := newRig(t)
	for _, u := range []string{r.e.Admin.ID} {
		if code, b := r.do(t, "POST", "/api/users/"+u+"/token", r.admin, dana, nil); code != 403 || b["token"] != nil {
			t.Errorf("token for an administrator: %d %v", code, b)
		}
		if code, _ := r.do(t, "POST", "/api/users/"+u+"/offboard", r.admin, dana, map[string]string{"reason": "x"}); code != 403 {
			t.Errorf("offboard an administrator: %d", code)
		}
	}
	code, b := r.do(t, "POST", "/api/users", r.admin, dana, map[string]string{"email": "x@example.com", "name": "X", "role": "admin"})
	if code != 201 || b["user"].(map[string]any)["Role"] != "engineer" {
		t.Errorf("role in the request must be ignored: %d %v", code, b)
	}
}

func TestDirectoryRefusesBadInputAndEngineers(t *testing.T) {
	r := newRig(t)
	ag, key := r.e.AgentRecord.ID, newKey(t)
	user := func(e, n string) map[string]string { return map[string]string{"email": e, "name": n} }
	dev := func(n, k string) map[string]string {
		return map[string]string{"user_id": r.e.Engineer.ID, "name": n, "wg_public_key": k}
	}
	svc := func(n, a string) map[string]string { return map[string]string{"name": n, "address": a, "agent_id": ag} }
	_, dir := r.do(t, "GET", "/api/directory", r.admin, dana, nil)
	first := dir["devices"].([]any)[0].(map[string]any)
	firstSvc := dir["services"].([]any)[0].(map[string]any)
	for _, c := range []struct {
		what, path string
		body       map[string]string
		want       int
	}{
		{"no email", "/api/users", user("", "A"), 400},
		{"email with a display name", "/api/users", user("A <a@example.com>", "A"), 400},
		{"no name", "/api/users", user("a@example.com", " "), 400},
		{"control character", "/api/users", user("a@example.com", "A\nB"), 400},
		{"taken email, other case", "/api/users", user("SAM.engineer@example.com", "Sam"), 409},
		{"device name with a space", "/api/devices", dev("my laptop", key), 400},
		{"device name with markup", "/api/devices", dev("<b>", key), 400},
		{"bad key", "/api/devices", dev("d1", "abc"), 400},
		{"all-zero key", "/api/devices", dev("d1", strings.Repeat("A", 43)+"="), 400},
		{"key in use", "/api/devices", dev("d1", first["WGPublicKey"].(string)), 409},
		{"device name in use", "/api/devices", dev(strings.ToUpper(first["Name"].(string)), key), 409},
		{"unknown owner", "/api/devices", map[string]string{"user_id": "usr_x", "name": "d1", "wg_public_key": key}, 404},
		{"no port", "/api/services", svc("s1", "10.20.0.9"), 400},
		{"port zero", "/api/services", svc("s1", "10.20.0.9:0"), 400},
		{"host name", "/api/services", svc("s1", "wiki.local:443"), 400},
		{"IPv6 of one cable only", "/api/services", svc("s1", "[fe80::1]:443"), 400},
		{"unknown protocol", "/api/services", svc("s1", "10.20.0.9:443/icmp"), 400},
		{"any address", "/api/services", svc("s1", "0.0.0.0:443"), 400},
		{"tunnel range", "/api/services", svc("s1", "100.64.0.1:443"), 400},
		{"address in use", "/api/services", svc("s1", firstSvc["Address"].(string)), 409},
		{"service name in use", "/api/services", svc(firstSvc["Name"].(string), "10.20.0.99:443"), 409},
		{"unknown gateway", "/api/services", map[string]string{"name": "s1", "address": "10.20.0.9:443", "agent_id": "agt_x"}, 404},
		{"strict limit too long", "/api/services", map[string]string{"name": "s1", "address": "10.20.0.9:443", "agent_id": ag, "max_offline": "1000h"}, 400},
	} {
		if code, b := r.do(t, "POST", c.path, r.admin, dana, c.body); code != c.want {
			t.Errorf("%s: %d %v, want %d", c.what, code, b, c.want)
		}
	}
	// The same calls, well formed, from an engineer.
	for path, body := range map[string]any{"/api/users": user("b@example.com", "B"), "/api/devices": dev("d2", key), "/api/services": svc("s2", "10.20.0.8:443"),
		"/api/users/" + r.e.Engineer.ID + "/token": nil, "/api/users/" + r.e.Engineer.ID + "/offboard": map[string]string{"reason": "x"}} {
		if code, b := r.do(t, "POST", path, r.engTok, r.e.Engineer.Email, body); code != 403 || b["token"] != nil {
			t.Errorf("engineer POST %s: %d %v", path, code, b)
		}
	}
	if _, after := r.do(t, "GET", "/api/directory", r.admin, dana, nil); len(after["users"].([]any)) != len(dir["users"].([]any)) ||
		len(after["devices"].([]any)) != len(dir["devices"].([]any)) || len(after["services"].([]any)) != len(dir["services"].([]any)) {
		t.Error("a refused call changed the directory")
	}
}

// The server writes a complete WireGuard file apart from the private key, only
// for the device's owner or an administrator.
func TestDeviceWireGuardFile(t *testing.T) {
	r := newRig(t)
	const sam = "sam.engineer@example.com"
	file := "/api/devices/sam-maint-laptop/wireguard"
	if code, out := r.do(t, "GET", file, r.engTok, sam, nil); code != 409 {
		t.Fatalf("before the gateway address is set: %d %v, want 409", code, out)
	}
	gw, gwURL := newKey(t), "/api/agents/"+r.e.AgentRecord.ID+"/wireguard"
	good := map[string]string{"public_key": gw, "endpoint": "vpn.example.com:51820"}
	if code, _ := r.do(t, "POST", gwURL, r.engTok, sam, good); code != 403 {
		t.Fatalf("an engineer set the gateway address: %d, want 403", code)
	}
	_, dir := r.do(t, "GET", "/api/directory", r.admin, dana, nil)
	devKey := dir["devices"].([]any)[0].(map[string]any)["WGPublicKey"].(string)
	for _, c := range []struct {
		key, endpoint string
		want          int
	}{{"short", "gw:1", 400}, {gw, "gw:1\nPostUp = id", 400}, {devKey, "gw:1", 409}} {
		if code, _ := r.do(t, "POST", gwURL, r.admin, dana, map[string]string{"public_key": c.key, "endpoint": c.endpoint}); code != c.want {
			t.Errorf("gateway %q at %q: %d, want %d", c.key, c.endpoint, code, c.want)
		}
	}
	if code, out := r.do(t, "POST", gwURL, r.admin, dana, good); code != 200 {
		t.Fatalf("set gateway address: %d %v", code, out)
	}
	code, out := r.do(t, "GET", file, r.engTok, sam, nil)
	if code != 200 || out["filename"] != "sam-maint-lapto.conf" {
		t.Fatalf("owner reads the file: %d %v", code, out)
	}
	want := "# WireGuard settings for sam-maint-laptop\n[Interface]\nPrivateKey = PASTE_THIS_DEVICES_PRIVATE_KEY_HERE\nAddress = 100.64.0.2/32\n\n" +
		"[Peer]\nPublicKey = " + gw + "\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.20.0.15/32, 10.20.0.30/32\nPersistentKeepalive = 25\n"
	if out["config"] != want {
		t.Errorf("file:\n%s\nwant:\n%s", out["config"], want)
	}
	// Another engineer must not read it, and a retired device has none.
	_, u := r.do(t, "POST", "/api/users", r.admin, dana, map[string]string{"email": "nour@example.com", "name": "Nour Adel"})
	if code, _ := r.do(t, "GET", file, u["token"].(string), "nour@example.com", nil); code != 403 && code != 404 {
		t.Errorf("another engineer read the file: %d", code)
	}
	if code, _ := r.do(t, "POST", "/api/devices/sam-maint-laptop/retire", r.admin, dana, map[string]string{"reason": "lost"}); code != 200 {
		t.Fatalf("retire: %d", code)
	}
	if code, _ := r.do(t, "GET", file, r.admin, dana, nil); code != 400 {
		t.Errorf("file of a retired device: %d, want 400", code)
	}
}
