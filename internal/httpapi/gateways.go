package httpapi

// Addresses for gateways, and the log as a file.

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// controllerURL is the address a new gateway will use. Without a configured
// one it is the address the administrator's own browser just reached.
func (s *Server) controllerURL(r *http.Request) string {
	if s.PublicURL != "" {
		return s.PublicURL
	}
	if r.TLS != nil {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

// onlyThisComputer reports whether other machines cannot use the URL.
func onlyThisComputer(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Hostname() == "localhost" || err == nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// writeGateway sends a gateway's file to the browser, once: it holds a
// token.
func (s *Server) writeGateway(w http.ResponseWriter, code int, f controller.GatewayFile) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, map[string]any{"filename": "gateway-" + f.AgentName + ".json", "file": f, "only_this_computer": onlyThisComputer(f.ControllerURL)})
}

// certPEM is the certificate gateways must trust; empty without HTTPS.
func (s *Server) certPEM() (string, error) {
	if s.CertPEM == nil {
		return "", nil
	}
	b, err := s.CertPEM()
	return string(b), err
}

// createGateway answers POST /api/agents.
func (s *Server) createGateway(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Name string `json:"name"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	cert, err := s.certPEM()
	if err != nil {
		fail(w, err)
		return
	}
	f, err := s.C.AddGateway(r.Context(), actor.ID, b.Name, s.controllerURL(r), cert)
	if err != nil {
		fail(w, err)
		return
	}
	s.writeGateway(w, http.StatusCreated, f)
}

// replaceGatewayFile answers POST /api/agents/{id}/file.
func (s *Server) replaceGatewayFile(w http.ResponseWriter, r *http.Request, actor store.User) {
	cert, err := s.certPEM()
	if err != nil {
		fail(w, err)
		return
	}
	f, err := s.C.ReplaceGatewayFile(r.Context(), actor.ID, r.PathValue("id"), s.controllerURL(r), cert)
	if err != nil {
		fail(w, err)
		return
	}
	s.writeGateway(w, http.StatusOK, f)
}

// auditFilter reads ?source=, ?grant=, ?q= and ?limit=.
func auditFilter(r *http.Request) (store.AuditFilter, error) {
	q := r.URL.Query()
	f := store.AuditFilter{Source: q.Get("source"), Text: strings.TrimSpace(q.Get("q"))}
	if g := q.Get("grant"); g != "" {
		f.GrantIDs = []string{g}
	}
	var err error
	f.Newest, err = limit(r, "limit")
	return f, err
}

// limit reads a count from the query; absent means 0, no limit.
func limit(r *http.Request, name string) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%w: %s must be a whole number above 0", errBadRequest, name)
	}
	return n, nil
}

// auditCSV answers GET /api/audit.csv: the whole log, for a spreadsheet.
func (s *Server) auditCSV(w http.ResponseWriter, r *http.Request, actor store.User) {
	if actor.Role != "admin" {
		fail(w, controller.ErrNotAdmin)
		return
	}
	f, err := auditFilter(r)
	if err != nil {
		fail(w, err)
		return
	}
	evs, err := s.C.Store().ListAudit(r.Context(), f)
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="activity-`+s.C.Now().Format("2006-01-02")+`.csv"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	WriteAuditCSV(w, evs)
}

// WriteAuditCSV writes the audit log for a spreadsheet, oldest first, with
// times in UTC.
func WriteAuditCSV(w interface{ Write([]byte) (int, error) }, evs []store.AuditEvent) error {
	// Excel reads a file without this mark in the computer's old code page and
	// shows Arabic names as garbage.
	if _, err := w.Write([]byte("\ufeff")); err != nil {
		return err
	}
	c := csv.NewWriter(w)
	c.Write([]string{"id", "recorded_at", "source", "actor", "kind", "grant_id", "agent_id", "agent_time", "simulated", "message"})
	for _, e := range evs {
		at := ""
		if e.AgentTime != nil {
			at = e.AgentTime.UTC().Format(time.RFC3339)
		}
		c.Write([]string{strconv.FormatInt(e.ID, 10), e.RecordedAt.UTC().Format(time.RFC3339), e.Source, cell(e.Actor), cell(e.Kind), cell(e.GrantID), cell(e.AgentID), at,
			strconv.FormatBool(e.Simulated), cell(e.Message)})
	}
	c.Flush()
	return c.Error()
}

// cell stops a spreadsheet from running text somebody typed (a reason, a name)
// as a formula: such text gets a ' in front, which spreadsheets do not show.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r\n", rune(s[0])) {
		return "'" + s
	}
	return s
}
