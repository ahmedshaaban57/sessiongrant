package main

// The server and the gateway as separate programs: pacp seed, pacp serve
// and pacp agent.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
	"github.com/ahmedshaaban57/sessiongrant/internal/tlsutil"
)

// SeedFile is written by `pacp seed`. It contains secrets (tokens, device
// private keys) for the local demo only.
type SeedFile struct {
	ControllerURL    string            `json:"controller_url"`
	ControllerPubKey string            `json:"controller_pubkey"`
	AdminToken       string            `json:"admin_token"`
	AdminEmail       string            `json:"admin_email"`
	EngineerEmail    string            `json:"engineer_email"`
	AgentID          string            `json:"agent_id"`
	AgentName        string            `json:"agent_name,omitempty"`
	AgentToken       string            `json:"agent_token"`
	Devices          map[string]string `json:"device_pubkeys"`
	DevicePrivate    map[string]string `json:"device_private_keys"`
	Services         map[string]string `json:"service_ids"`
	UserTokens       map[string]string `json:"user_tokens"`
	// ControllerCertPEM is the controller's self-signed HTTPS certificate.
	// Agents pin it (they trust nothing else) when the URL is https.
	ControllerCertPEM string `json:"controller_cert_pem,omitempty"`
	// Fronted are the service addresses this gateway protects. Only gateway
	// files have it (controller.GatewayFile).
	Fronted []string `json:"services,omitempty"`
}

// runSeed reads the options of `pacp seed`, which makes a database with
// sample people, devices and services.
func runSeed(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	db := fs.String("db", "var/pacp.db", "SQLite database path (must not exist)")
	out := fs.String("out", "var/seed.json", "where to write tokens and keys")
	url := fs.String("url", "", "controller URL to record in the seed file (default http://127.0.0.1:8080, or https://127.0.0.1:8443 with -tls-dir)")
	tlsDir := fs.String("tls-dir", "", "create (or reuse) a self-signed HTTPS certificate here and record it in the seed file for agents to pin")
	hosts := fs.String("tls-hosts", "", "extra comma-separated host names / IPs for the certificate (localhost and 127.0.0.1 are always in it)")
	fs.Parse(args)
	var certPEM []byte
	if *tlsDir != "" {
		var err error
		if certPEM, err = tlsutil.Ensure(*tlsDir, strings.Split(*hosts, ",")...); err != nil {
			return err
		}
		if *url == "" {
			*url = "https://127.0.0.1:8443"
		}
	}
	if *url == "" {
		*url = "http://127.0.0.1:8080"
	}
	sf, err := seedDB(ctx, *db, *out, *url, certPEM)
	if err != nil {
		return err
	}
	fmt.Printf("seeded %s; tokens and device keys written to %s (local demo secrets)\n", *db, *out)
	fmt.Printf("admin: %s  engineer: %s  agent: %s\n", sf.AdminEmail, sf.EngineerEmail, sf.AgentID)
	if certPEM != nil {
		fmt.Printf("HTTPS certificate %s (SHA-256 %s)\n", *tlsDir, tlsutil.Fingerprint(certPEM))
	}
	return nil
}

// seedDB creates a new database with demo identities and writes the seed
// file. certPEM, if set, is recorded for agents to pin.
func seedDB(ctx context.Context, db, out, url string, certPEM []byte) (SeedFile, error) {
	var sf SeedFile
	if _, err := os.Stat(db); err == nil {
		return sf, fmt.Errorf("%s already exists; remove it to reseed", db)
	}
	if err := os.MkdirAll(filepath.Dir(db), 0o755); err != nil {
		return sf, err
	}
	st, err := store.Open(db)
	if err != nil {
		return sf, err
	}
	defer st.Close()
	c, err := controller.New(ctx, st, clock.Real{}, controllerConfig())
	if err != nil {
		return sf, err
	}
	admin, err := c.CreateUser(ctx, "dana.admin@example.com", "Dana Okafor", "admin")
	if err != nil {
		return sf, err
	}
	eng, err := c.CreateUser(ctx, "sam.engineer@example.com", "Sam Rivera", "engineer")
	if err != nil {
		return sf, err
	}
	sf = SeedFile{ControllerURL: url, ControllerCertPEM: string(certPEM), ControllerPubKey: base64.StdEncoding.EncodeToString(c.PublicKey()), AdminEmail: admin.Email,
		EngineerEmail: eng.Email, Devices: map[string]string{}, DevicePrivate: map[string]string{}, Services: map[string]string{},
		UserTokens: map[string]string{}}
	lee, err := c.CreateUser(ctx, "lee.secops@example.com", "Lee Chen", "admin")
	if err != nil {
		return sf, err
	}
	for _, u := range []store.User{admin, eng, lee} {
		tok, err := c.IssueUserToken(ctx, u.ID)
		if err != nil {
			return sf, err
		}
		sf.UserTokens[u.Email] = tok
	}
	for _, name := range []string{"sam-maint-laptop", "sam-phone"} {
		priv, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return sf, err
		}
		if _, err := c.RegisterDevice(ctx, eng.ID, name, priv.PublicKey()); err != nil {
			return sf, err
		}
		sf.Devices[name] = priv.PublicKey().String()
		sf.DevicePrivate[name] = priv.String()
	}
	var ids []string
	for _, s := range [][2]string{{"plant-historian", "10.20.0.15:443"}, {"scada-hmi", "10.20.0.30:8443"}} {
		svc, err := c.CreateService(ctx, s[0], s[1])
		if err != nil {
			return sf, err
		}
		sf.Services[s[0]] = svc.ID
		ids = append(ids, svc.ID)
	}
	ag, err := c.RegisterAgent(ctx, "gw-plant-1", enforce.NewSimulated().Name(), ids...)
	if err != nil {
		return sf, err
	}
	sf.AgentID = ag.ID
	if sf.AgentToken, err = c.IssueAgentToken(ctx, ag.ID); err != nil {
		return sf, err
	}
	if sf.AdminToken, err = c.IssueAdminToken(ctx); err != nil {
		return sf, err
	}
	return sf, writeSeed(out, sf)
}

// writeSeed writes the seed file, readable only by its owner: it holds tokens.
func writeSeed(path string, sf SeedFile) error {
	b, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// runServe reads the options of `pacp serve` and runs the server until it
// is stopped.
func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	db := fs.String("db", "var/pacp.db", "SQLite database path (create with `pacp seed`)")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address")
	tlsDir := fs.String("tls-dir", "", "serve HTTPS with the certificate in this directory (made by `pacp seed -tls-dir`)")
	var o serverOptions
	fs.StringVar(&o.OIDC.Issuer, "oidc-issuer", "", "enable console sign-in through this OpenID Connect issuer (e.g. http://127.0.0.1:5556/dex); needs -tls-dir")
	fs.StringVar(&o.OIDC.ClientID, "oidc-client-id", "pacp", "OIDC client ID")
	secretFile := fs.String("oidc-client-secret-file", "", "file holding the OIDC client secret")
	fs.StringVar(&o.OIDC.RedirectURL, "oidc-redirect-url", "", "OIDC redirect URL (default https://<addr>/auth/callback)")
	admins := fs.String("oidc-admin-groups", "pacp-admins", "comma-separated provider groups that sign in as admin")
	engineers := fs.String("oidc-engineer-groups", "pacp-engineers", "comma-separated provider groups that sign in as engineer")
	fs.DurationVar(&o.AdminFreshness, "oidc-admin-freshness", 15*time.Minute, "admin actions from a console session need a sign-in no older than this")
	fs.DurationVar(&o.SessionTTL, "session-ttl", 0, "console session absolute lifetime (0: default 8h)")
	fs.DurationVar(&o.SessionIdle, "session-idle", 0, "console session idle timeout (0: default 1h)")
	fs.StringVar(&o.PublicURL, "url", "", "address gateways use to reach this server, written into new gateway files (default: the address in the administrator's browser)")
	fs.DurationVar(&o.RequestTTL, "request-ttl", controller.DefaultConfig().RequestTTL, "how long an access request waits for a decision before it expires (0: forever)")
	fs.BoolVar(&o.DisableAdminToken, "disable-admin-token", false, "refuse the shared break-glass admin token")
	fs.Parse(args)
	if o.OIDC.Issuer != "" {
		if *tlsDir == "" {
			return errors.New("-oidc-issuer needs -tls-dir: session cookies are Secure and only travel over HTTPS")
		}
		if *secretFile != "" {
			b, err := os.ReadFile(*secretFile)
			if err != nil {
				return err
			}
			o.OIDC.ClientSecret = strings.TrimSpace(string(b))
		}
		if o.OIDC.RedirectURL == "" {
			o.OIDC.RedirectURL = "https://" + *addr + "/auth/callback"
		}
		o.OIDC.AdminGroups, o.OIDC.EngineerGroups = splitList(*admins), splitList(*engineers)
	}
	if h, err := netip.ParseAddr(hostOf(*addr)); *tlsDir == "" && *addr != "localhost" && (err != nil && hostOf(*addr) != "localhost" || err == nil && !h.IsLoopback()) {
		log.Printf("WARNING: %s is open to other computers without HTTPS: anybody on the way can read the tokens. Add -tls-dir.", *addr)
	}
	st, err := openExisting(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	srv, err := controllerServer(ctx, st, *addr, *tlsDir, o)
	if err != nil {
		return err
	}
	log.Printf("controller listening on %s (db %s). Each agent acknowledgement is labelled simulated or real by the agent backend that produced it.", serverURL(srv), *db)
	return serveUntilSignal(ctx, srv)
}

// controllerConfig is the default configuration, with the signing key at
// $PACP_SIGNING_KEY_FILE if that is set (another disk, a mounted secret). Every
// command that opens the database needs the same value.
func controllerConfig() controller.Config {
	cfg := controller.DefaultConfig()
	cfg.SigningKeyFile = os.Getenv("PACP_SIGNING_KEY_FILE")
	return cfg
}

// serverOptions are optional controller server settings.
type serverOptions struct {
	OIDC              oidcauth.Config // enabled when Issuer is set
	DisableAdminToken bool
	AdminFreshness    time.Duration // see httpapi.SessionConfig.AdminFreshness
	SessionTTL        time.Duration // httpapi.SessionConfig.TTL (0: default)
	SessionIdle       time.Duration // httpapi.SessionConfig.Idle (0: default)
	PublicURL         string        // httpapi.Server.PublicURL
	RequestTTL        time.Duration // controller.Config.RequestTTL
}

// splitList turns "a, b" into its parts, without empty ones.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// controllerServer builds the controller's HTTP(S) server. With tlsDir it
// serves HTTPS only.
func controllerServer(ctx context.Context, st *store.Store, addr, tlsDir string, o serverOptions) (*http.Server, error) {
	cfg := controllerConfig()
	cfg.DisableAdminToken, cfg.RequestTTL = o.DisableAdminToken, o.RequestTTL
	c, err := controller.New(ctx, st, clock.Real{}, cfg)
	if err != nil {
		return nil, err
	}
	api := &httpapi.Server{C: c, Sessions: httpapi.SessionConfig{AdminFreshness: o.AdminFreshness, TTL: o.SessionTTL, Idle: o.SessionIdle}, PublicURL: strings.TrimSuffix(o.PublicURL, "/")}
	if tlsDir != "" {
		api.CertPEM = func() ([]byte, error) { return os.ReadFile(filepath.Join(tlsDir, tlsutil.CertFile)) }
	}
	if o.OIDC.Issuer != "" {
		if api.Auth, err = oidcauth.New(ctx, o.OIDC, st, c.Now); err != nil {
			return nil, err
		}
		log.Printf("console sign-in through OIDC issuer %s (admins: %v, engineers: %v)", o.OIDC.Issuer, o.OIDC.AdminGroups, o.OIDC.EngineerGroups)
	}
	srv := httpServer(addr, logRequests(api.Handler()))
	if tlsDir != "" {
		if srv.TLSConfig, err = tlsutil.ServerConfig(tlsDir); err != nil {
			return nil, err
		}
	}
	return srv, nil
}

// httpServer bounds how long one connection can hold a request open, so slow or
// stuck clients cannot use up the server.
func httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute}
}

// serverURL is the address to type for this server.
func serverURL(srv *http.Server) string {
	if srv.TLSConfig != nil {
		return "https://" + srv.Addr
	}
	return "http://" + srv.Addr
}

// logRequests prints one line for each request.
func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/sync" {
			log.Printf("%s %s actor=%q", r.Method, r.URL.Path, r.Header.Get("X-PACP-Actor"))
		}
		h.ServeHTTP(w, r)
	})
}

// serveUntilSignal runs the servers until Ctrl+C or a stop from the system.
func serveUntilSignal(ctx context.Context, srvs ...*http.Server) error {
	ctx, stop := signalContext(ctx)
	defer stop()
	return serveAll(ctx, srvs...)
}

// signalContext ends when the person presses Ctrl+C or the system asks the
// program to stop.
func signalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}

// serveAll runs every server until ctx ends or one of them fails, then
// shuts them all down. Servers with a TLSConfig serve HTTPS.
func serveAll(ctx context.Context, srvs ...*http.Server) error {
	errc := make(chan error, len(srvs))
	for _, srv := range srvs {
		go func() {
			if srv.TLSConfig != nil {
				errc <- srv.ListenAndServeTLS("", "")
			} else {
				errc <- srv.ListenAndServe()
			}
		}()
	}
	var err error
	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, srv := range srvs {
		srv.Shutdown(sctx)
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// agentProcess wraps an agent with a local control/probe API used by the
// live demo to simulate access attempts and network partitions.
type agentProcess struct {
	ag     *agent.Agent
	client *httpapi.AgentClient
	mu     sync.Mutex
	last   string
}

// agentStateFile is where the agent keeps the guard's fronted-services list, so
// that a full reboot (which loses the kernel nftables table) does not leave
// services open to plain routing until the first sync. Under systemd it is in
// the unit's StateDirectory, because the seed may be in read-only /etc;
// otherwise it is next to the seed file.
func agentStateFile(seed string) string {
	dir, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":")
	if dir == "" {
		dir = filepath.Dir(seed)
	}
	return filepath.Join(dir, "pacp-fronted.json")
}

// runAgent reads the options of `pacp agent` and runs the gateway until it
// is stopped.
func runAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	seed := gatewayFlag(fs)
	url := fs.String("controller", "", "controller URL (default from seed file)")
	listen := fs.String("listen", "127.0.0.1:8081", "local probe API address")
	every := fs.Duration("sync", 2*time.Second, "sync interval")
	backendKind := fs.String("backend", "simulated", "data plane: simulated | wireguard")
	wgIface := fs.String("wg-iface", "wg0", "WireGuard interface (backend wireguard)")
	testAPI := fs.Bool("test-api", false, "with -backend wireguard, also allow /partition on the local API (it cuts the agent off from the controller; for tests)")
	fs.Parse(args)
	sf, err := readSeed(*seed)
	if err != nil {
		return err
	}
	if *url == "" {
		*url = sf.ControllerURL
	}
	backend, err := newBackend(*backendKind, *wgIface, agentStateFile(*seed), sf.Fronted)
	if err != nil {
		return err
	}
	srv, err := agentServer(ctx, sf, *url, *listen, backend, *every, *testAPI)
	if err != nil {
		return err
	}
	return serveUntilSignal(ctx, srv)
}

// gatewayFlag adds -gateway, and its older name -seed, to fs.
func gatewayFlag(fs *flag.FlagSet) *string {
	p := fs.String("gateway", "var/seed.json", "this gateway's file, from the console or pacp add-gateway")
	fs.StringVar(p, "seed", *p, "older name of -gateway; the server's own seed.json works too")
	return p
}

// readSeed reads a gateway's file, or the file that `pacp seed` wrote.
func readSeed(path string) (SeedFile, error) {
	var sf SeedFile
	b, err := os.ReadFile(path)
	if err != nil {
		return sf, err
	}
	if err := json.Unmarshal(b, &sf); err != nil {
		return sf, fmt.Errorf("%s: %w", path, err)
	}
	return sf, nil
}

// agentServer starts an agent's sync loop (until ctx ends) and returns its
// local probe API server. An https controller URL requires the pinned
// certificate from the seed file.
func agentServer(ctx context.Context, sf SeedFile, url, listen string, backend enforce.Backend, every time.Duration, testAPI bool) (*http.Server, error) {
	pub, err := base64.StdEncoding.DecodeString(sf.ControllerPubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("bad controller public key in seed file")
	}
	client := &httpapi.AgentClient{BaseURL: url, Token: sf.AgentToken}
	if strings.HasPrefix(url, "https://") {
		if sf.ControllerCertPEM == "" {
			return nil, fmt.Errorf("controller URL is https but the seed file has no controller_cert_pem to pin")
		}
		if client.HTTP, err = tlsutil.PinnedClient([]byte(sf.ControllerCertPEM), 10*time.Second); err != nil {
			return nil, err
		}
	}
	ag := agent.New(agent.Config{ID: sf.AgentID, Name: sf.AgentName, ControllerKey: ed25519.PublicKey(pub), SkewTolerance: time.Minute},
		clock.NewRealMonotonic(), backend, client)
	p := &agentProcess{ag: ag, client: client}

	// Local expiry and strict mode run on their own short timer, so they
	// never wait behind a sync that hangs until its HTTP timeout.
	go func() {
		t := time.NewTicker(tickEvery)
		defer t.Stop()
		for {
			p.ag.Tick(ctx) // local expiry + backend clean-up, even while the controller is unreachable
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			p.syncOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", p.status)
	mux.HandleFunc("POST /check", p.check)
	if backend.Simulated() || testAPI {
		mux.HandleFunc("POST /partition", p.partition)
	}
	mux.HandleFunc("POST /sync", func(w http.ResponseWriter, r *http.Request) {
		p.syncOnce(r.Context())
		p.status(w, r)
	})
	srv := httpServer(listen, localOnly(mux))
	if h, err := netip.ParseAddr(hostOf(listen)); !backend.Simulated() && hostOf(listen) != "localhost" && (err != nil || !h.IsLoopback()) {
		log.Printf("WARNING: the probe API on %s has no password and is open to other computers. Use -listen 127.0.0.1:8081.", listen)
	}
	label := "[SIMULATED ENFORCEMENT]"
	if !backend.Simulated() {
		label = "[REAL ENFORCEMENT: " + backend.Name() + "]"
	}
	log.Printf("%s agent %s syncing with %s every %s; probe API on http://%s", label, sf.AgentID, url, every, listen)
	return srv, nil
}

// localOnly refuses requests that a web page sent. The API has no password: it
// listens on this machine only, but so does a browser, and any page open in it
// could otherwise reach the agent. Programs send none of these headers. A name
// in Host other than localhost is a page whose name was pointed here.
func localOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if hp, _, err := net.SplitHostPort(host); err == nil {
			host = hp
		}
		_, err := netip.ParseAddr(strings.Trim(host, "[]"))
		site := r.Header.Get("Sec-Fetch-Site")
		if r.Header.Get("Origin") != "" || site != "" && site != "none" || err != nil && host != "localhost" {
			http.Error(w, "this API is for programs on this machine, not for web pages", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// tickEvery is how often the agent checks local deadlines and strict mode.
const tickEvery = 200 * time.Millisecond

// syncOnce asks the server once, and prints the result only when it is not
// the same as last time.
func (p *agentProcess) syncOnce(ctx context.Context) {
	err := p.ag.Sync(ctx)
	msg := "ok"
	if err != nil {
		msg = err.Error()
	}
	p.mu.Lock()
	if msg != p.last {
		log.Printf("sync: %s", msg)
		p.last = msg
	}
	p.mu.Unlock()
	if err != nil && !errors.Is(err, agent.ErrUnreachable) {
		log.Printf("sync error (not a connectivity problem): %v", err)
	}
}

// status answers GET /status: what this gateway holds, and what the kernel
// really has.
func (p *agentProcess) status(w http.ResponseWriter, _ *http.Request) {
	st := p.ag.Status()
	var kernel any
	if kr, ok := p.ag.Backend().(enforce.KernelReader); ok {
		if inst, err := kr.Installed(); err != nil {
			kernel = "error: " + err.Error()
		} else {
			kernel = inst
		}
	}
	var parked any
	if pp, ok := p.ag.Backend().(interface{ Parked() []enforce.ParkedPeer }); ok {
		parked = pp.Parked()
	}
	writeJSONResp(w, map[string]any{"kernel": kernel, "parked_peers": parked, "simulated": st.Simulated, "backend": st.BackendNm, "last_sync_ok": st.Reachable,
		"last_sync": st.LastSync, "queued_reports": st.Queued, "partitioned": p.client.Partitioned.Load(), "grants": st.Grants,
		"agent_wall_clock": st.WallClock})
}

// check answers POST /check: would this device reach this service now, and
// why?
func (p *agentProcess) check(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceKey string `json:"device_key"`
		ServiceID string `json:"service_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	key, err := wgtypes.ParseKey(body.DeviceKey)
	if err != nil {
		http.Error(w, "bad device key: "+err.Error(), 400)
		return
	}
	d := p.ag.Check(r.Context(), key, body.ServiceID)
	verdict := "DENY"
	if d.Allowed {
		verdict = "ALLOW"
	}
	label := "SIMULATED ENFORCEMENT"
	if !d.Simulated {
		label = "AGENT VIEW, read back from kernel (" + p.ag.Backend().Name() + ")"
	}
	writeJSONResp(w, map[string]any{"label": label, "decision": verdict, "grant_id": d.GrantID, "reason": d.Reason,
		"agent_time": d.AgentTime, "last_sync_ok": d.LastSyncOK})
}

// partition answers POST /partition: it pretends that the cable to the
// server is cut. For trying things out.
func (p *agentProcess) partition(w http.ResponseWriter, r *http.Request) {
	var body struct {
		On bool `json:"on"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	p.client.Partitioned.Store(body.On)
	log.Printf("simulated network partition: %v", body.On)
	writeJSONResp(w, map[string]any{"partitioned": body.On})
}

// writeJSONResp sends v as JSON with line breaks, for people who read it in
// a terminal.
func writeJSONResp(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}
