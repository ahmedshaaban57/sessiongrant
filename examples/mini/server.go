package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// record is what the server knows about one grant. Decided and confirmed are
// kept apart: that is the whole idea of the project.
type record struct {
	Grant
	Revoked bool // decided by a person
	Opened  bool // confirmed by the gateway
	Closed  bool // confirmed by the gateway
}

type Server struct {
	key  ed25519.PrivateKey
	mu   sync.Mutex
	all  map[string]*record
	next int
}

// Ask is what the gateway sends: a one-time number, and what it has done.
type Ask struct {
	Nonce          string
	Opened, Closed []string
}

// Answer is what the server signs: everything that should be open now.
type Answer struct {
	Nonce string
	Now   time.Time
	Open  []Grant
	Close []string
}

func (s *Server) status(r *record, now time.Time) string {
	switch {
	case r.Closed:
		return "CLOSED (gateway confirmed)"
	case r.Revoked:
		return "REVOKE PENDING (gateway has not confirmed yet)"
	case !now.Before(r.Ends):
		return "TIME IS UP (gateway has not confirmed yet)"
	case r.Opened:
		return "OPEN (gateway confirmed)"
	}
	return "PENDING (gateway has not confirmed yet)"
}

func (s *Server) give(w http.ResponseWriter, r *http.Request) {
	d, err := time.ParseDuration(r.FormValue("for"))
	if err != nil || d <= 0 {
		http.Error(w, "for must be a time such as 30s or 2h", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	g := Grant{ID: fmt.Sprintf("g%d", s.next), Device: r.FormValue("device"), Service: r.FormValue("service"), Ends: time.Now().Add(d)}
	s.all[g.ID] = &record{Grant: g}
	fmt.Fprintln(w, g.ID)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.all[r.FormValue("id")]
	if rec == nil {
		http.Error(w, "no such grant", http.StatusNotFound)
		return
	}
	rec.Revoked = true
	fmt.Fprintln(w, s.status(rec, time.Now()))
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 1; i <= s.next; i++ {
		rec := s.all[fmt.Sprintf("g%d", i)]
		fmt.Fprintf(w, "%s  %s -> %s  %s\n", rec.ID, rec.Device, rec.Service, s.status(rec, time.Now()))
	}
}

func (s *Server) sync(w http.ResponseWriter, r *http.Request) {
	var ask Ask
	if err := json.NewDecoder(r.Body).Decode(&ask); err != nil {
		http.Error(w, "bad question", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ask.Opened {
		if rec := s.all[id]; rec != nil {
			rec.Opened = true
		}
	}
	for _, id := range ask.Closed {
		if rec := s.all[id]; rec != nil {
			rec.Closed = true
		}
	}
	a := Answer{Nonce: ask.Nonce, Now: time.Now()}
	for _, rec := range s.all {
		switch {
		case rec.Closed:
		case rec.Revoked || !a.Now.Before(rec.Ends):
			a.Close = append(a.Close, rec.ID)
		default:
			a.Open = append(a.Open, rec.Grant)
		}
	}
	l, err := seal(s.key, a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(l)
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /give", s.give)
	mux.HandleFunc("POST /revoke", s.revoke)
	mux.HandleFunc("GET /list", s.list)
	mux.HandleFunc("POST /sync", s.sync)
	return mux
}
