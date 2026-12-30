//go:build linux

// pacp-lab is the test side of the real-traffic tests: a WireGuard gateway
// interface, two services and one client per seeded device, inside the current
// (throwaway) network namespace. It is not part of the shipped program.
//
//	pacp-lab lo-up            set lo up in a fresh namespace (no iproute2 needed)
//	pacp-lab run [options]    the test network, with a probe API that makes real connections
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/wglab"
)

// main runs one of the two commands above.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := fmt.Errorf("usage: pacp-lab lo-up | run [options]")
	switch {
	case len(os.Args) == 2 && os.Args[1] == "lo-up":
		err = wglab.LoopbackUp()
	case len(os.Args) > 1 && os.Args[1] == "run":
		err = run(ctx, os.Args[2:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// seedFile is the part of the file from `pacp seed` that the lab needs.
type seedFile struct {
	ControllerURL string            `json:"controller_url"`
	EngineerEmail string            `json:"engineer_email"`
	DevicePrivate map[string]string `json:"device_private_keys"`
	UserTokens    map[string]string `json:"user_tokens"`
}

// run starts the WireGuard test network (gateway interface, services,
// one client per seeded device) in the current network namespace and serves
// a probe API that makes real TCP connections through the tunnel. Run it
// only inside a throwaway namespace (scripts/live-wg-demo.sh does that).
func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	seed := fs.String("seed", "var/seed.json", "seed file (device private keys)")
	iface := fs.String("iface", "pacpwg0", "gateway WireGuard interface to create")
	ctrlURL := fs.String("controller", "", "controller URL (default from seed file); device tunnel addresses are read from it")
	listen := fs.String("listen", "127.0.0.1:8082", "probe API address")
	fs.Parse(args)
	b, err := os.ReadFile(*seed)
	if err != nil {
		return err
	}
	var sf seedFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return err
	}
	names := make([]string, 0, len(sf.DevicePrivate))
	for n := range sf.DevicePrivate {
		names = append(names, n)
	}
	sort.Strings(names)
	if *ctrlURL == "" {
		*ctrlURL = sf.ControllerURL
	}
	// Each client's tunnel address is whatever the controller assigned to
	// that device; the lab invents none. The engineer reads their own
	// device's config with their own token, as a real client would.
	type devConf struct {
		TunnelIP     string `json:"tunnel_ip"`
		TunnelPrefix string `json:"tunnel_prefix"`
		GatewayIP    string `json:"gateway_tunnel_ip"`
	}
	fetch := func(device string) (devConf, error) {
		var dc devConf
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, *ctrlURL+"/api/devices/"+device+"/config", nil)
		req.Header.Set("Authorization", "Bearer "+sf.UserTokens[sf.EngineerEmail])
		req.Header.Set("X-PACP-Actor", sf.EngineerEmail)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			return dc, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return dc, fmt.Errorf("controller answered %s for device %s config", resp.Status, device)
		}
		return dc, json.NewDecoder(resp.Body).Decode(&dc)
	}
	var cfg wglab.Config
	for _, n := range names {
		k, err := wgtypes.ParseKey(sf.DevicePrivate[n])
		if err != nil {
			return fmt.Errorf("device %s: %w", n, err)
		}
		dc, err := fetch(n)
		if err != nil {
			return err
		}
		addr, err := netip.ParseAddr(dc.TunnelIP)
		if err != nil {
			return fmt.Errorf("device %s: controller-assigned address %q: %w", n, dc.TunnelIP, err)
		}
		pfx, err := netip.ParsePrefix(dc.TunnelPrefix)
		if err != nil {
			return err
		}
		gw, err := netip.ParseAddr(dc.GatewayIP)
		if err != nil {
			return err
		}
		cfg.GatewayAddr = netip.PrefixFrom(gw, pfx.Bits())
		cfg.Routed = []netip.Prefix{pfx, netip.MustParsePrefix("10.20.0.0/24")}
		cfg.Clients = append(cfg.Clients, wglab.ClientSpec{Name: n, Private: k, Addr: addr})
	}
	cfg.Iface, cfg.ListenPort, cfg.Services = *iface, 51820, []string{"10.20.0.15:443", "10.20.0.30:8443"}
	lab, err := wglab.Start(cfg)
	if err != nil {
		return err
	}
	defer lab.Close()
	var addrs []string
	for _, c := range cfg.Clients {
		addrs = append(addrs, c.Name+"="+c.Addr.String())
	}
	log.Printf("wglab: gateway %s %s (userspace WireGuard on a kernel TUN), services %v, clients (controller-assigned addresses) %v; probe API http://%s",
		*iface, cfg.GatewayAddr, cfg.Services, addrs, *listen)

	type req struct {
		Device    string `json:"device"`
		Addr      string `json:"addr"`
		Conn      string `json:"conn"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	decode := func(r *http.Request) (req, time.Duration, error) {
		var q req
		err := json.NewDecoder(r.Body).Decode(&q)
		to := time.Duration(q.TimeoutMS) * time.Millisecond
		if to <= 0 {
			to = 3 * time.Second
		}
		return q, to, err
	}
	out := func(w http.ResponseWriter, res wglab.Result, extra map[string]any) {
		m := map[string]any{"label": "REAL TRAFFIC (WireGuard tunnel + kernel nftables, network namespace)",
			"result": res.Verdict(), "reply": res.Reply, "error": res.Error, "took_ms": res.Took.Milliseconds()}
		for k, v := range extra {
			m[k] = v
		}
		writeJSON(w, m)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /try", func(w http.ResponseWriter, r *http.Request) {
		q, to, err := decode(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		c, ok := lab.Client(q.Device)
		if !ok {
			http.Error(w, "unknown device", 404)
			return
		}
		out(w, c.Try(r.Context(), q.Addr, to), nil)
	})
	mux.HandleFunc("POST /open", func(w http.ResponseWriter, r *http.Request) {
		q, to, err := decode(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		id, res := lab.Open(r.Context(), q.Device, q.Addr, to)
		out(w, res, map[string]any{"conn": id})
	})
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		q, to, err := decode(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		out(w, lab.Echo(q.Conn, to), nil)
	})
	// For testing the WireGuard files that the controller writes: the gateway's
	// key, a key pair for a new device, and a client made from such a file.
	mux.HandleFunc("GET /gateway", func(w http.ResponseWriter, r *http.Request) {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		writeJSON(w, map[string]string{"public_key": lab.GatewayKey.String(), "endpoint": fmt.Sprintf("127.0.0.1:%d", cfg.ListenPort),
			"new_private_key": k.String(), "new_public_key": k.PublicKey().String()})
	})
	mux.HandleFunc("POST /client", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Device, Config string }
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := lab.AddClientFile(q.Device, q.Config); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, map[string]string{"device": q.Device})
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}

// writeJSON sends v as JSON.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
