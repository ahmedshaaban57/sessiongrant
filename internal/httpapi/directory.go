package httpapi

// Addresses for people, devices, services and WireGuard settings.

import (
	"fmt"
	"net/http"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Endpoints for managing people, devices and services. The controller checks
// that the caller is an administrator and validates every field.

// writeSecret answers with a personal token that is shown once.
func writeSecret(w http.ResponseWriter, code int, u store.User, token string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, map[string]any{"user": u, "token": token})
}

// createUser answers POST /api/users.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	u, tok, err := s.C.AddEngineer(r.Context(), actor.ID, b.Email, b.Name)
	if err != nil {
		fail(w, err)
		return
	}
	writeSecret(w, http.StatusCreated, u, tok)
}

// replaceToken gives a person a new token; the old one stops working.
func (s *Server) replaceToken(w http.ResponseWriter, r *http.Request, actor store.User) {
	tok, err := s.C.ReplaceToken(r.Context(), actor.ID, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	u, err := s.C.Store().GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	writeSecret(w, http.StatusOK, u, tok)
}

// offboard ends everything of a person who leaves.
func (s *Server) offboard(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	revoked, err := s.C.Offboard(r.Context(), actor.ID, r.PathValue("id"), b.Reason)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked_grants": revoked, "note": "each revoked grant stays REVOCATION PENDING until its agent confirms removal"})
}

// createDevice answers POST /api/devices.
func (s *Server) createDevice(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		UserID      string `json:"user_id"`
		Name        string `json:"name"`
		WGPublicKey string `json:"wg_public_key"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	d, err := s.C.AddDevice(r.Context(), actor.ID, b.UserID, b.Name, b.WGPublicKey)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

// createService answers POST /api/services.
func (s *Server) createService(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Name       string `json:"name"`
		Address    string `json:"address"`
		AgentID    string `json:"agent_id"`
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
	sv, err := s.C.AddService(r.Context(), actor.ID, b.Name, b.Address, b.AgentID, d)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, sv)
}

// parseMaxOffline reads the strict-mode time; empty means not strict.
func parseMaxOffline(v string) (time.Duration, error) {
	if v == "" || v == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errBadRequest, err)
	}
	return d, nil
}

// gatewayWireGuard stores a gateway's WireGuard key and address.
func (s *Server) gatewayWireGuard(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		PublicKey string `json:"public_key"`
		Endpoint  string `json:"endpoint"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	a, err := s.C.SetGatewayWireGuard(r.Context(), actor.ID, r.PathValue("id"), b.PublicKey, b.Endpoint)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// deviceWireGuard returns the device's WireGuard file without its private key,
// which this server never has. Only the device's owner or an admin may read it.
func (s *Server) deviceWireGuard(w http.ResponseWriter, r *http.Request, actor store.User) {
	d, err := s.findDevice(r, r.PathValue("id"))
	if err != nil {
		fail(w, err)
		return
	}
	if actor.Role != "admin" && actor.ID != d.UserID {
		fail(w, controller.ErrNotAdmin)
		return
	}
	conf, err := s.C.DeviceWireGuard(r.Context(), d)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d.Name, "filename": controller.WireGuardFileName(d.Name), "config": conf,
		"private_key_placeholder": controller.PrivateKeyPlaceholder})
}

// removeService answers POST /api/services/{id}/remove.
func (s *Server) removeService(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	revoked, err := s.C.RemoveService(r.Context(), actor.ID, r.PathValue("id"), b.Reason)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked_grants": revoked, "note": "each revoked grant stays REVOCATION PENDING until its agent confirms removal"})
}

// removeGateway answers POST /api/agents/{id}/remove.
func (s *Server) removeGateway(w http.ResponseWriter, r *http.Request, actor store.User) {
	var b struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &b); err != nil {
		fail(w, err)
		return
	}
	if err := s.C.RemoveGateway(r.Context(), actor.ID, r.PathValue("id"), b.Reason); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": true})
}
