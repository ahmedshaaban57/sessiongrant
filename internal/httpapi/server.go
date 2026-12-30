// Package httpapi exposes the controller over HTTP: a JSON admin API, the
// agent sync endpoint, and a single-page web console.
package httpapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/brand"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

//go:embed console
var consoleFS embed.FS

// Server serves the API for one controller.
type Server struct {
	C *controller.Controller
	// Auth, if set, enables console sign-in through OIDC (/auth/*).
	Auth *oidcauth.Authenticator
	// Sessions bounds OIDC console sessions.
	Sessions SessionConfig
	// PublicURL is the address gateways use to reach this server. Empty: the
	// address the administrator's browser used.
	PublicURL string
	// CertPEM returns the HTTPS certificate gateways must pin; nil over HTTP.
	CertPEM func() ([]byte, error)
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.console)
	mux.HandleFunc("GET /assets/{file}", s.asset)
	mux.HandleFunc("GET /api/auth/config", s.authConfig)
	mux.HandleFunc("GET /api/me", s.admin(s.me))
	if s.Auth != nil {
		mux.HandleFunc("GET /auth/login", s.authLogin)
		mux.HandleFunc("GET /auth/callback", s.authCallback)
		mux.HandleFunc("POST /auth/logout", s.admin(s.authLogout))
	}
	mux.HandleFunc("GET /api/info", s.admin(s.info))
	mux.HandleFunc("GET /api/directory", s.admin(s.directory))
	mux.HandleFunc("POST /api/users", s.admin(s.fresh(s.createUser)))
	mux.HandleFunc("POST /api/users/{id}/token", s.admin(s.fresh(s.replaceToken)))
	mux.HandleFunc("POST /api/users/{id}/offboard", s.admin(s.fresh(s.offboard)))
	mux.HandleFunc("POST /api/devices", s.admin(s.fresh(s.createDevice)))
	mux.HandleFunc("POST /api/services", s.admin(s.fresh(s.createService)))
	mux.HandleFunc("GET /api/grants", s.admin(s.listGrants))
	mux.HandleFunc("POST /api/grants", s.admin(s.fresh(s.issueGrant)))
	mux.HandleFunc("GET /api/grants/{id}", s.admin(s.getGrant))
	mux.HandleFunc("POST /api/grants/{id}/revoke", s.admin(s.fresh(s.revokeGrant)))
	mux.HandleFunc("GET /api/audit", s.admin(s.audit))
	mux.HandleFunc("GET /api/audit.csv", s.admin(s.auditCSV))
	mux.HandleFunc("POST /api/agents", s.admin(s.fresh(s.createGateway)))
	mux.HandleFunc("POST /api/agents/{id}/file", s.admin(s.fresh(s.replaceGatewayFile)))
	mux.HandleFunc("POST /api/services/{id}/mode", s.admin(s.fresh(s.serviceMode)))
	mux.HandleFunc("POST /api/services/{id}/remove", s.admin(s.fresh(s.removeService)))
	mux.HandleFunc("POST /api/agents/{id}/remove", s.admin(s.fresh(s.removeGateway)))
	mux.HandleFunc("GET /api/requests", s.admin(s.listRequests))
	mux.HandleFunc("POST /api/requests", s.admin(s.createRequest))
	mux.HandleFunc("POST /api/requests/{id}/approve", s.admin(s.fresh(s.approveRequest)))
	mux.HandleFunc("POST /api/requests/{id}/deny", s.admin(s.fresh(s.denyRequest)))
	mux.HandleFunc("POST /api/agent/sync", s.agentSync)
	mux.HandleFunc("GET /api/devices/{id}/config", s.admin(s.deviceConfig))
	mux.HandleFunc("GET /api/devices/{id}/wireguard", s.admin(s.deviceWireGuard))
	mux.HandleFunc("POST /api/agents/{id}/wireguard", s.admin(s.fresh(s.gatewayWireGuard)))
	mux.HandleFunc("POST /api/devices/{id}/retire", s.admin(s.fresh(s.retireDevice)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// `pacp replace-key` was run while this server was up: it still signs
		// with the old key, so it must not decide anything any more.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if err := s.C.CheckSigningKey(r.Context()); err != nil {
				fail(w, err)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// consolePage and refusedPage have the product name filled in.
var (
	consolePage = page("console/index.html")
	refusedPage = page("console/refused.html") // still holds {{REASON}}
)

// page returns one of the built-in pages with the product's name in it.
func page(name string) []byte {
	b := must(consoleFS.ReadFile(name))
	return []byte(strings.NewReplacer("{{BRAND}}", html.EscapeString(brand.Name), "{{TAGLINE}}", html.EscapeString(brand.Tagline)).Replace(string(b)))
}

// consoleHeaders: the console loads only its own files. Scripts and styles are
// separate files, so no inline code is allowed to run.
func consoleHeaders(w http.ResponseWriter, contentType string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-cache") // a new version must not run old scripts
}

// console answers GET / with the page. The page then asks for its data.
func (s *Server) console(w http.ResponseWriter, r *http.Request) {
	consoleHeaders(w, "text/html; charset=utf-8")
	w.Write(consolePage)
}

// assetTypes lists the files served under /assets/ with their types. Types are
// fixed here because Windows takes them from the registry, where .js can be wrong.
var assetTypes = map[string]string{
	"app.css":  "text/css; charset=utf-8",
	"app.js":   "text/javascript; charset=utf-8",
	"theme.js": "text/javascript; charset=utf-8",
	"icon.svg": "image/svg+xml",
}

type assetFile struct {
	etag          string
	plain, packed []byte
}

// assets reads and compresses the console's files once, at the first request.
var assets = sync.OnceValue(func() map[string]assetFile {
	out := map[string]assetFile{}
	for name := range assetTypes {
		b := must(consoleFS.ReadFile("console/" + name))
		var z bytes.Buffer
		w := must(gzip.NewWriterLevel(&z, gzip.BestCompression))
		w.Write(b)
		w.Close()
		sum := sha256.Sum256(b)
		out[name] = assetFile{etag: hex.EncodeToString(sum[:8]), plain: b, packed: z.Bytes()}
	}
	return out
})

// must is for errors that cannot happen in a program that was built.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err) // the files are built into the program
	}
	return v
}

// asset sends one of the console's files, compressed if the browser takes it,
// or 304 if the browser already has this version. Only these fixed files are
// compressed: answers with people's data never are, because the size of a
// compressed answer can give away a secret in it.
func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	f, ok := assets()[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	consoleHeaders(w, assetTypes[name])
	w.Header().Set("Vary", "Accept-Encoding")
	body, etag := f.plain, f.etag
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		body, etag = f.packed, f.etag+"-gz"
	}
	w.Header().Set("ETag", `"`+etag+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
}

type apiError struct {
	Error string `json:"error"`
}

// writeJSON sends v as JSON.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store") // names, access and the CSRF value
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// Request body limits (hard-test bug B3): no request may make the server
// read or store more than this.
const (
	maxJSONBody = 64 << 10 // console/API requests
	maxSyncBody = 1 << 20  // agent sync: up to a few thousand queued reports
)

var errTooLarge = errors.New("request body too large")

// badBody says what is wrong with a request's body in words a person can
// use.
func badBody(err error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return fmt.Errorf("%w (limit %d bytes)", errTooLarge, mbe.Limit)
	}
	return fmt.Errorf("%w: %v", errBadRequest, err)
}

// decodeBody reads a JSON body of at most maxJSONBody bytes.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody)).Decode(v); err != nil {
		return badBody(err)
	}
	return nil
}

// fail turns an error into the right HTTP status and a message.
func fail(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, store.ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, controller.ErrBadToken):
		code = http.StatusUnauthorized
	case errors.Is(err, controller.ErrNotAdmin):
		code = http.StatusForbidden
	case errors.Is(err, errTooLarge):
		code = http.StatusRequestEntityTooLarge
	case errors.Is(err, controller.ErrDeviceNotOwned), errors.Is(err, controller.ErrBadDuration), errors.Is(err, controller.ErrNoReason), errors.Is(err, controller.ErrReasonTooLong),
		errors.Is(err, controller.ErrNoAgent), errors.Is(err, errBadRequest), errors.Is(err, controller.ErrDeviceRetired), errors.Is(err, controller.ErrBadInput):
		code = http.StatusBadRequest
	case errors.Is(err, controller.ErrEngineersOnly), errors.Is(err, controller.ErrSelfApproval), errors.Is(err, controller.ErrSelfGrant):
		code = http.StatusForbidden
	case errors.Is(err, controller.ErrExists), errors.Is(err, controller.ErrServiceRemoved), errors.Is(err, controller.ErrGatewayInUse), errors.Is(err, controller.ErrGatewayNotSilent), errors.Is(err, controller.ErrNoGatewayAddress), errors.Is(err, controller.ErrAlreadyRevoked), errors.Is(err, controller.ErrAlreadyExpired), errors.Is(err, controller.ErrRequestDecided), errors.Is(err, controller.ErrTooManyRequests), errors.Is(err, controller.ErrRequestExpired):
		code = http.StatusConflict
	}
	writeJSON(w, code, apiError{Error: err.Error()})
}

var errBadRequest = errors.New("bad request")

// bearer returns the token from the Authorization header.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return t
	}
	return ""
}

// admin wraps a handler with authentication. A console session cookie (OIDC
// sign-in) authenticates its user. Otherwise X-PACP-Actor names the user
// (email) and the bearer token must be that user's personal token, or the
// shared admin token for an administrator. Role checks happen in the
// controller.
func (s *Server) admin(h func(http.ResponseWriter, *http.Request, store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// A console session cookie wins over headers; a bad or expired
		// cookie is refused rather than falling back to them.
		if u, se, ok, err := s.fromSession(r); ok {
			if err != nil {
				fail(w, err)
				return
			}
			h(w, r.WithContext(withSession(r.Context(), se)), u)
			return
		}
		actor, err := s.C.Authenticate(r.Context(), r.Header.Get("X-PACP-Actor"), bearer(r))
		if err != nil {
			fail(w, fmt.Errorf("%w: send X-PACP-Actor and that user's token (or the admin token for an admin)", err))
			return
		}
		h(w, r, actor)
	}
}

// info answers GET /api/info: the server's clock, its limits, its public
// key.
func (s *Server) info(w http.ResponseWriter, r *http.Request, actor store.User) {
	writeJSON(w, 200, map[string]any{
		"controller_time":    s.C.Now(),
		"actor":              actor,
		"controller_pubkey":  base64.StdEncoding.EncodeToString(s.C.PublicKey()),
		"expiry_grace":       s.C.Config().ExpiryGrace.String(),
		"max_grant_duration": s.C.Config().MaxGrantDuration.String(),
		// Agents may run the simulated backend or the WireGuard one; each
		// acknowledgement carries its own "simulated" flag.
		"enforcement_simulated": "per acknowledgement (see each ack's simulated flag)",
		"tunnel_prefix":         s.C.Config().TunnelPrefix.String(),
		"gateway_tunnel_ip":     s.C.GatewayTunnelIP().String(),
	})
}

// findDevice resolves a device by ID, or by name when the name is unique.
func (s *Server) findDevice(r *http.Request, ref string) (store.Device, error) {
	if d, err := s.C.Store().GetDevice(r.Context(), ref); err == nil {
		return d, nil
	}
	_, devs, _, _, err := s.C.Store().Directory(r.Context())
	if err != nil {
		return store.Device{}, err
	}
	var found []store.Device
	for _, d := range devs {
		if d.Name == ref {
			found = append(found, d)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return store.Device{}, fmt.Errorf("device %q: %w", ref, store.ErrNotFound)
	}
	return store.Device{}, fmt.Errorf("%w: device name %q is ambiguous; use its ID", errBadRequest, ref)
}

// deviceConfig returns what a device needs to join the tunnel network: its
// controller-assigned address. Only the device's owner or an admin may read it.
func (s *Server) deviceConfig(w http.ResponseWriter, r *http.Request, actor store.User) {
	d, err := s.findDevice(r, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	if actor.Role != "admin" && actor.ID != d.UserID {
		fail(w, controller.ErrNotAdmin)
		return
	}
	bits := s.C.Config().TunnelPrefix.Bits()
	writeJSON(w, 200, map[string]any{"device_id": d.ID, "device": d.Name, "wg_public_key": d.WGPublicKey,
		"address": fmt.Sprintf("%s/%d", d.TunnelIP, bits), "tunnel_ip": d.TunnelIP, "tunnel_prefix": s.C.Config().TunnelPrefix.String(),
		"gateway_tunnel_ip": s.C.GatewayTunnelIP().String(), "retired": d.RetiredAt != nil, "retired_at": d.RetiredAt})
}

// retireDevice answers POST /api/devices/{id}/retire.
func (s *Server) retireDevice(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	d, err := s.findDevice(r, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	revoked, err := s.C.RetireDevice(r.Context(), actor.ID, d.ID, b.Reason)
	if err != nil {
		fail(w, err)
		return
	}
	if revoked == nil {
		revoked = []string{}
	}
	writeJSON(w, 200, map[string]any{"device_id": d.ID, "device": d.Name, "tunnel_ip": d.TunnelIP, "retired": true,
		"revoked_grants": revoked, "note": "grants revoked; each stays REVOCATION PENDING until its agent confirms removal; the tunnel address is never reused"})
}

// directory answers GET /api/directory. An engineer sees less than an
// administrator.
func (s *Server) directory(w http.ResponseWriter, r *http.Request, actor store.User) {
	u, d, sv, a, err := s.C.Store().Directory(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	if actor.Role != "admin" {
		// An engineer sees the services and gateways (to ask for access) and
		// only their own user and devices: not other people, their devices or
		// their WireGuard keys (hard-test bug B2).
		u = []store.User{actor}
		own := []store.Device{}
		for _, x := range d {
			if x.UserID == actor.ID {
				own = append(own, x)
			}
		}
		d = own
	}
	type agentView struct {
		store.Agent
		Health string `json:"health"`
		// LastReportSimulated is what the agent itself last said about its
		// data plane; null until it reports something.
		LastReportSimulated *bool `json:"last_report_simulated"`
		// Problem is the last thing that went wrong on the gateway in the past
		// day, by its own account.
		Problem *store.Problem `json:"problem"`
	}
	type userView struct {
		store.User
		HasToken   bool `json:"has_token"`
		Offboarded bool `json:"offboarded"`
	}
	uv := []userView{}
	for _, x := range u {
		ok, err := s.C.HasToken(r.Context(), x.ID)
		if err != nil {
			fail(w, err)
			return
		}
		off, err := s.C.Store().Offboarded(r.Context(), x.ID)
		if err != nil {
			fail(w, err)
			return
		}
		uv = append(uv, userView{x, ok, off})
	}
	av := []agentView{}
	for _, x := range a {
		sim, err := s.C.Store().LastReportSimulated(r.Context(), x.ID)
		if err != nil {
			fail(w, err)
			return
		}
		var pr *store.Problem
		if actor.Role == "admin" {
			if pr, err = s.C.Store().LastProblem(r.Context(), x.ID, s.C.Now().Add(-24*time.Hour)); err != nil {
				fail(w, err)
				return
			}
		}
		av = append(av, agentView{x, s.C.AgentHealth(x), sim, pr})
	}
	// A new setup has no devices or services yet: send [], never null.
	writeJSON(w, 200, map[string]any{"users": uv, "devices": append([]store.Device{}, d...), "services": append([]store.Service{}, sv...), "agents": av})
}

// GrantView is the JSON shape of a grant status, with recorded and
// confirmed state in separate objects.
type GrantView struct {
	ID          string        `json:"id"`
	Status      string        `json:"status"`
	Explanation string        `json:"explanation"`
	User        string        `json:"user"`
	UserEmail   string        `json:"user_email"`
	Device      string        `json:"device"`
	Service     string        `json:"service"`
	ServiceAddr string        `json:"service_addr"`
	Agent       string        `json:"agent"`
	MaxOffline  string        `json:"max_offline"` // "" = best effort
	EnforcedBy  *time.Time    `json:"worst_case_enforced_by,omitempty"`
	Recorded    RecordedView  `json:"recorded"`
	Confirmed   ConfirmedView `json:"agent_confirmed"`
}

type RecordedView struct {
	State            string     `json:"state"`
	GrantedBy        string     `json:"granted_by"`
	Reason           string     `json:"reason"`
	IssuedAt         time.Time  `json:"issued_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RevokedBy        string     `json:"revoked_by,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevokeReason     string     `json:"revoke_reason,omitempty"`
	GrantSentAt      *time.Time `json:"grant_sent_at"`
	RevocationSentAt *time.Time `json:"revocation_sent_at,omitempty"`
}

type AckView struct {
	Kind       string    `json:"kind"`
	AgentTime  time.Time `json:"agent_time"`
	ReceivedAt time.Time `json:"received_at"`
	Detail     string    `json:"detail,omitempty"`
	Simulated  bool      `json:"simulated"`
}

type ConfirmedView struct {
	Installed     *AckView   `json:"installed"`
	RevocationAck *AckView   `json:"revocation_ack"`
	LocalExpiry   *AckView   `json:"local_expiry"`
	Rejected      *AckView   `json:"rejected,omitempty"`
	LastDecision  *AckView   `json:"last_decision,omitempty"`
	AgentLastSeen *time.Time `json:"agent_last_seen"`
	AgentHealth   string     `json:"agent_health"`
}

// ack is one confirmation for the page; nil if there is none.
func ack(r *store.EnforcementReport) *AckView {
	if r == nil {
		return nil
	}
	kind := r.Kind
	if r.Allowed != nil {
		if *r.Allowed {
			kind += ":allow"
		} else {
			kind += ":deny"
		}
	}
	return &AckView{Kind: kind, AgentTime: r.AgentTime, ReceivedAt: r.ReceivedAt, Detail: r.Detail, Simulated: r.Simulated}
}

// view is the grant for the page, with the gateway's health now.
func (srv *Server) view(s controller.GrantStatus) GrantView {
	v := view(s)
	v.Confirmed.AgentHealth = srv.C.AgentHealth(s.Agent)
	return v
}

// view splits a grant's status into its two halves: recorded and confirmed.
func view(s controller.GrantStatus) GrantView {
	g := s.Grant
	v := GrantView{ID: g.ID, Status: string(s.Status), Explanation: s.Explanation, User: s.User.Name, UserEmail: s.User.Email,
		Device: s.Device.Name, Service: s.Service.Name, ServiceAddr: s.Service.Address, Agent: s.Agent.Name,
		Recorded: RecordedView{State: s.Recorded, GrantedBy: s.GrantedBy.Email, Reason: g.Reason, IssuedAt: g.IssuedAt, ExpiresAt: g.ExpiresAt,
			GrantSentAt: s.GrantSentAt, RevocationSentAt: s.RevocationSentAt},
		Confirmed: ConfirmedView{Installed: ack(s.InstalledAck), RevocationAck: ack(s.RemovedAck), LocalExpiry: ack(s.ExpiredAck),
			Rejected: ack(s.RejectedAck), LastDecision: ack(s.LastDecision), AgentLastSeen: s.Agent.LastSeenAt}, EnforcedBy: s.EnforcedBy}
	if g.MaxOffline > 0 {
		v.MaxOffline = g.MaxOffline.String()
	}
	if g.Revocation != nil {
		v.Recorded.RevokedBy = s.RevokedBy.Email
		v.Recorded.RevokedAt = &g.Revocation.RevokedAt
		v.Recorded.RevokeReason = g.Revocation.Reason
	}
	return v
}

// listGrants answers GET /api/grants. An engineer sees only their own.
func (s *Server) listGrants(w http.ResponseWriter, r *http.Request, actor store.User) {
	// ?recent=N: every open grant and the newest N others.
	n, err := limit(r, "recent")
	if err != nil {
		fail(w, err)
		return
	}
	var ss []controller.GrantStatus
	total := 0
	if n > 0 {
		ss, total, err = s.C.RecentGrantStatus(r.Context(), n)
	} else {
		ss, err = s.C.ListGrantStatus(r.Context())
		total = len(ss)
	}
	if err != nil {
		fail(w, err)
		return
	}
	out := make([]GrantView, 0, len(ss))
	for i := len(ss) - 1; i >= 0; i-- { // newest first
		if !canSeeGrant(actor, ss[i].Grant) {
			continue
		}
		out = append(out, s.view(ss[i]))
	}
	res := map[string]any{"controller_time": s.C.Now(), "grants": out}
	if actor.Role == "admin" {
		res["total"] = total
	}
	writeJSON(w, 200, res)
}

// canSeeGrant: administrators see every grant, anyone else only their own.
func canSeeGrant(actor store.User, g store.Grant) bool {
	return actor.Role == "admin" || g.UserID == actor.ID
}

// getGrant answers GET /api/grants/{id}.
func (s *Server) getGrant(w http.ResponseWriter, r *http.Request, actor store.User) {
	st, err := s.C.GrantStatus(r.Context(), r.PathValue("id"))
	if err == nil && !canSeeGrant(actor, st.Grant) {
		err = store.ErrNotFound // do not reveal that another user's grant exists
	}
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, s.view(st))
}

// IssueBody is the POST /api/grants request.
type IssueBody struct {
	UserEmail string `json:"user_email"`
	Device    string `json:"device"`  // device name or ID
	Service   string `json:"service"` // service name or ID
	Duration  string `json:"duration"`
	Reason    string `json:"reason"`
}

// resolve finds the person, device and service that a request names.
func (s *Server) resolve(ctx context.Context, b IssueBody) (controller.IssueRequest, error) {
	var req controller.IssueRequest
	u, err := s.C.Store().UserByEmail(ctx, b.UserEmail)
	if err != nil {
		return req, err
	}
	_, devs, svcs, _, err := s.C.Store().Directory(ctx)
	if err != nil {
		return req, err
	}
	for _, d := range devs {
		if (d.Name == b.Device || d.ID == b.Device) && d.UserID == u.ID {
			req.DeviceID = d.ID
		}
	}
	if req.DeviceID == "" {
		return req, fmt.Errorf("%w: device %q not registered to %s", errBadRequest, b.Device, b.UserEmail)
	}
	for _, sv := range svcs {
		if sv.Name == b.Service || sv.ID == b.Service {
			req.ServiceID = sv.ID
		}
	}
	if req.ServiceID == "" {
		return req, fmt.Errorf("%w: unknown service %q", errBadRequest, b.Service)
	}
	d, err := time.ParseDuration(b.Duration)
	if err != nil {
		return req, fmt.Errorf("%w: duration: %v", errBadRequest, err)
	}
	req.UserID, req.Duration, req.Reason = u.ID, d, b.Reason
	return req, nil
}

// issueGrant answers POST /api/grants.
func (s *Server) issueGrant(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b IssueBody
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	req, err := s.resolve(r.Context(), b)
	if err != nil {
		fail(w, err)
		return
	}
	req.ActorID = actor.ID
	g, err := s.C.IssueGrant(r.Context(), req)
	if err != nil {
		fail(w, err)
		return
	}
	st, err := s.C.GrantStatus(r.Context(), g.ID)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.view(st))
}

// revokeGrant answers POST /api/grants/{id}/revoke.
func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	id := r.PathValue("id")
	if err := s.C.RevokeGrant(r.Context(), actor.ID, id, b.Reason); err != nil {
		fail(w, err)
		return
	}
	st, err := s.C.GrantStatus(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, s.view(st))
}

// audit answers GET /api/audit.
func (s *Server) audit(w http.ResponseWriter, r *http.Request, actor store.User) {
	f, err := auditFilter(r)
	if err != nil {
		fail(w, err)
		return
	}
	g := r.URL.Query().Get("grant")
	if actor.Role != "admin" {
		// The full audit log is for administrators. An engineer may read the
		// history of one of their own grants.
		gr, err := s.C.Store().GetGrant(r.Context(), g)
		if g == "" || err != nil || gr.UserID != actor.ID {
			fail(w, fmt.Errorf("%w: the audit log is for administrators; engineers can read the history of their own grants (?grant=ID)", controller.ErrNotAdmin))
			return
		}
	}
	evs, err := s.C.Store().ListAudit(r.Context(), f)
	if err != nil {
		fail(w, err)
		return
	}
	if evs == nil {
		evs = []store.AuditEvent{}
	}
	writeJSON(w, 200, map[string]any{"events": evs})
}

// SyncBody is the agent sync request.
type SyncBody struct {
	AgentID string          `json:"agent_id"`
	Nonce   string          `json:"nonce"` // echoed, signed, in the snapshot
	Reports []policy.Report `json:"reports"`
}

// agentSync answers POST /api/agent/sync, the only address that gateways
// use.
func (s *Server) agentSync(w http.ResponseWriter, r *http.Request) {
	// Authenticate before reading the body: the token alone names the agent.
	agentID, err := s.C.AgentByToken(r.Context(), bearer(r))
	if err != nil {
		fail(w, err)
		return
	}
	var b SyncBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSyncBody)).Decode(&b); err != nil {
		fail(w, badBody(err))
		return
	}
	if b.AgentID != agentID {
		fail(w, fmt.Errorf("%w: token belongs to another agent", controller.ErrBadToken))
		return
	}
	snap, err := s.C.Sync(r.Context(), b.AgentID, b.Nonce, b.Reports)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, snap)
}

// RequestView is the JSON shape of an access request.
type RequestView struct {
	ID             string     `json:"id"`
	Status         string     `json:"status"`
	Requester      string     `json:"requester"`
	Device         string     `json:"device"`
	Service        string     `json:"service"`
	Duration       string     `json:"duration"`
	Reason         string     `json:"reason"`
	CreatedAt      time.Time  `json:"created_at"`
	DecidedBy      string     `json:"decided_by,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	DecisionReason string     `json:"decision_reason,omitempty"`
	GrantID        string     `json:"grant_id,omitempty"`
}

// requestView is an access request with names in place of IDs.
func (s *Server) requestView(ctx context.Context, r store.AccessRequest) RequestView {
	v := RequestView{ID: r.ID, Status: s.C.RequestStatus(r), Duration: r.Duration.String(), Reason: r.Reason, CreatedAt: r.CreatedAt,
		DecidedAt: r.DecidedAt, DecisionReason: r.DecisionReason, GrantID: r.GrantID}
	if u, err := s.C.Store().GetUser(ctx, r.RequesterID); err == nil {
		v.Requester = u.Email
	}
	if d, err := s.C.Store().GetDevice(ctx, r.DeviceID); err == nil {
		v.Device = d.Name
	}
	if sv, err := s.C.Store().GetService(ctx, r.ServiceID); err == nil {
		v.Service = sv.Name
	}
	if r.DecidedBy != "" {
		if u, err := s.C.Store().GetUser(ctx, r.DecidedBy); err == nil {
			v.DecidedBy = u.Email
		}
	}
	return v
}

// listRequests answers GET /api/requests. An engineer sees only their own.
func (s *Server) listRequests(w http.ResponseWriter, r *http.Request, actor store.User) {
	rs, err := s.C.Store().ListRequests(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	out := []RequestView{}
	for _, x := range rs {
		if actor.Role != "admin" && x.RequesterID != actor.ID {
			continue // engineers see only their own requests
		}
		out = append(out, s.requestView(r.Context(), x))
	}
	writeJSON(w, 200, map[string]any{"requests": out})
}

// createRequest answers POST /api/requests.
func (s *Server) createRequest(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b IssueBody
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	b.UserEmail = actor.Email // a request is always for the caller
	req, err := s.resolve(r.Context(), b)
	if err != nil {
		fail(w, err)
		return
	}
	ar, err := s.C.RequestAccess(r.Context(), actor.ID, req.DeviceID, req.ServiceID, req.Duration, req.Reason)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.requestView(r.Context(), ar))
}

// decide approves or denies a request.
func (s *Server) decide(w http.ResponseWriter, r *http.Request, actor store.User, approve bool) {
	var b struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decodeBody(w, r, &b); err != nil {
			fail(w, err)
			return
		}
	}
	id := r.PathValue("id")
	var err error
	if approve {
		_, err = s.C.ApproveRequest(r.Context(), actor.ID, id, b.Reason)
	} else {
		err = s.C.DenyRequest(r.Context(), actor.ID, id, b.Reason)
	}
	if err != nil {
		fail(w, err)
		return
	}
	ar, err := s.C.Store().GetRequest(r.Context(), id)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, s.requestView(r.Context(), ar))
}

// approveRequest answers POST /api/requests/{id}/approve.
func (s *Server) approveRequest(w http.ResponseWriter, r *http.Request, actor store.User) {
	s.decide(w, r, actor, true)
}

// denyRequest answers POST /api/requests/{id}/deny.
func (s *Server) denyRequest(w http.ResponseWriter, r *http.Request, actor store.User) {
	s.decide(w, r, actor, false)
}

// serviceMode switches strict mode on or off for a service.
func (s *Server) serviceMode(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		MaxOffline string `json:"max_offline"` // "0" or "" = best effort
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	d, err := parseMaxOffline(b.MaxOffline)
	if err != nil {
		fail(w, err)
		return
	}
	if err := s.C.SetServiceMaxOffline(r.Context(), actor.ID, r.PathValue("id"), d); err != nil {
		fail(w, err)
		return
	}
	sv, err := s.C.Store().GetService(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, 200, sv)
}
