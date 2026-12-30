package main

// pacp up: server and gateway together, and the browser opened.

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/brand"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
	"github.com/ahmedshaaban57/sessiongrant/internal/tlsutil"
)

// runUp is the one-command start: on first run it creates a database, demo
// identities and an HTTPS certificate; then it runs the controller (HTTPS)
// and an enforcement agent (simulated by default) in this one process and
// opens the console in the browser, already signed in as the admin.
func runUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "where the database, seed file and certificate live (created on first run)")
	addr := fs.String("addr", "127.0.0.1:8443", "controller HTTPS address")
	agentAddr := fs.String("agent-addr", "127.0.0.1:8081", "agent probe API address")
	backendKind := fs.String("backend", "simulated", "agent data plane: simulated | wireguard (Linux, needs -wg-iface)")
	wgIface := fs.String("wg-iface", "wg0", "WireGuard interface (backend wireguard)")
	noBrowser := fs.Bool("no-browser", false, "do not open the browser")
	fs.Parse(args)
	ctx, stop := signalContext(ctx)
	defer stop()
	u, err := startUp(ctx, upConfig{Dir: *dir, Addr: *addr, AgentAddr: *agentAddr, Backend: *backendKind, WGIface: *wgIface, Out: os.Stdout})
	if err != nil {
		return err
	}
	if !*noBrowser {
		if err := openBrowser(u.LoginURL); err != nil {
			fmt.Printf("Could not open a browser (%v). Open the link above yourself.\n", err)
		}
	}
	return u.Wait()
}

type upConfig struct {
	Dir, Addr, AgentAddr, Backend, WGIface string
	Out                                    interface{ Write([]byte) (int, error) }
}

type upRunning struct {
	URL, LoginURL string
	Seed          SeedFile
	done          chan error
}

// Wait returns when the servers have stopped.
func (u *upRunning) Wait() error { return <-u.done }

// startUp prepares the data directory and starts both servers; it returns
// once the controller answers. They stop when ctx ends.
func startUp(ctx context.Context, cfg upConfig) (*upRunning, error) {
	db := filepath.Join(cfg.Dir, "pacp.db")
	seedPath := filepath.Join(cfg.Dir, "seed.json")
	tlsDir := filepath.Join(cfg.Dir, "tls")
	certPEM, err := tlsutil.Ensure(tlsDir, hostOf(cfg.Addr))
	if err != nil {
		return nil, err
	}
	base := "https://" + openableAddr(cfg.Addr)
	var sf SeedFile
	if _, err := os.Stat(db); err != nil {
		if sf, err = seedDB(ctx, db, seedPath, base, certPEM); err != nil {
			return nil, err
		}
		fmt.Fprintf(cfg.Out, "First run: created %s (database, demo users, devices, services, keys, HTTPS certificate).\n", cfg.Dir)
	} else if sf, err = readSeed(seedPath); err != nil {
		return nil, err
	}
	if sf.ControllerCertPEM != string(certPEM) && tlsutil.SameKey([]byte(sf.ControllerCertPEM), certPEM) {
		// The certificate was renewed. Gateways pin its key, which is the same.
		sf.ControllerCertPEM = string(certPEM)
		if err := writeSeed(seedPath, sf); err != nil {
			return nil, err
		}
	}
	if sf.ControllerCertPEM != string(certPEM) {
		return nil, fmt.Errorf("%s does not match the certificate in %s; delete %s to start fresh", seedPath, tlsDir, cfg.Dir)
	}
	st, err := store.Open(db)
	if err != nil {
		return nil, err
	}
	opts := serverOptions{RequestTTL: controller.DefaultConfig().RequestTTL}
	if !isUnspecified(cfg.Addr) {
		opts.PublicURL = base
	}
	ctrl, err := controllerServer(ctx, st, cfg.Addr, tlsDir, opts)
	if err != nil {
		st.Close()
		return nil, err
	}
	backend, err := newBackend(cfg.Backend, cfg.WGIface, filepath.Join(cfg.Dir, "pacp-fronted.json"), sf.Fronted)
	if err != nil {
		st.Close()
		return nil, err
	}
	u := &upRunning{URL: base + "/", Seed: sf, done: make(chan error, 1)}
	u.LoginURL = u.URL + "#" + url.Values{"actor": {sf.AdminEmail}, "tok": {sf.UserTokens[sf.AdminEmail]}}.Encode()
	ctx, cancel := context.WithCancel(ctx)
	ctrlDone := make(chan error, 1)
	go func() {
		err := serveAll(ctx, ctrl)
		cancel() // controller stopped: stop the agent too
		ctrlDone <- err
	}()
	fail := func(err error) (*upRunning, error) {
		cancel()
		<-ctrlDone
		st.Close()
		return nil, err
	}
	hc, _ := tlsutil.PinnedClient(certPEM, time.Second)
	for i := 0; ; i++ {
		resp, err := hc.Get(u.URL)
		if err == nil {
			resp.Body.Close()
			break
		}
		if i == 50 {
			return fail(fmt.Errorf("controller did not start on %s: %v", base, err))
		}
		select {
		case err := <-ctrlDone:
			ctrlDone <- err
			return fail(fmt.Errorf("controller stopped: %v", err))
		case <-time.After(100 * time.Millisecond):
		}
	}
	// The agent starts once the controller answers, so its first sync succeeds.
	agentSrv, err := agentServer(ctx, sf, base, cfg.AgentAddr, backend, 2*time.Second, false)
	if err != nil {
		return fail(err)
	}
	go func() {
		err := serveAll(ctx, agentSrv)
		cancel() // agent stopped (or ctx ended): stop the controller too
		if cerr := <-ctrlDone; err == nil {
			err = cerr
		}
		st.Close()
		u.done <- err
	}()
	label := "SIMULATED: no traffic is blocked on this computer.\n                    Real blocking needs Linux (or WSL2) with WireGuard and nftables."
	if !backend.Simulated() {
		label = "REAL: " + backend.Name()
	}
	fmt.Fprintf(cfg.Out, `
%s (pacp) is running.
  Console (HTTPS):  %s
  Sign in as:       %s  (token in %s, "user_tokens")
  Enforcement:      %s
  Certificate:      self-signed, SHA-256 %s
                    Your browser will warn once; this is expected for a local certificate.
  Stop:             press Ctrl+C

Opening the console signed in as the admin:
  %s
`, brand.Name, u.URL, sf.AdminEmail, seedPath, label, tlsutil.Fingerprint(certPEM), u.LoginURL)
	log.SetPrefix("[pacp] ")
	return u, nil
}

// hostOf returns the host part of a host:port address.
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// openableAddr is where this computer reaches a server that listens on addr:
// "all addresses" (0.0.0.0, [::] or nothing) is not one a browser can open.
func openableAddr(addr string) string {
	if !isUnspecified(addr) {
		return addr
	}
	_, port, _ := net.SplitHostPort(addr)
	return net.JoinHostPort("127.0.0.1", port)
}

// openBrowser opens url in the user's browser, including from WSL.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		if b, _ := os.ReadFile("/proc/version"); strings.Contains(strings.ToLower(string(b)), "microsoft") {
			if p, err := exec.LookPath("wslview"); err == nil {
				cmd = exec.Command(p, url)
			} else {
				cmd = exec.Command("cmd.exe", "/c", "start", "", strings.ReplaceAll(url, "&", "^&"))
			}
		} else {
			cmd = exec.Command("xdg-open", url)
		}
	}
	return cmd.Start()
}
