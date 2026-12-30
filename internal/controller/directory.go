package controller

// People, devices and services: adding them, and what happens when someone
// leaves.

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
	"github.com/ahmedshaaban57/sessiongrant/internal/svcaddr"
)

// Managing people, devices and services from the console.
//
// An administrator can add engineers, but not other administrators, and cannot
// get a sign-in token for one: with a second administrator account under their
// control they could approve their own requests. Administrators are added on the
// server (`pacp add-admin`) or through the identity provider's groups.

// ErrBadInput: a field is missing or malformed. ErrExists: the name is taken.
var (
	ErrBadInput      = errors.New("controller: invalid input")
	ErrExists        = errors.New("controller: already exists")
	ErrEngineersOnly = errors.New("controller: only engineers can be managed here; administrators are managed on the server or by the identity provider")
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// checkName refuses empty names, very long ones, and characters that cannot
// be seen.
func checkName(what, s string) error {
	if !nameRE.MatchString(s) {
		return fmt.Errorf("%w: %s name must be 1 to 63 letters, digits, dots, dashes or underscores, starting with a letter or digit", ErrBadInput, what)
	}
	return nil
}

// requireAdmin returns the person if they are an administrator.
func (c *Controller) requireAdmin(ctx context.Context, actorID string) (store.User, error) {
	u, err := c.st.GetUser(ctx, actorID)
	if err != nil {
		return u, err
	}
	if u.Role != "admin" {
		return u, ErrNotAdmin
	}
	return u, nil
}

// engineer loads a user that an administrator may manage.
func (c *Controller) engineer(ctx context.Context, userID string) (store.User, error) {
	u, err := c.st.GetUser(ctx, userID)
	if err == nil && u.Role != "engineer" {
		err = ErrEngineersOnly
	}
	return u, err
}

// newUser validates and creates a user, on behalf of actor (an email, or
// "system" on the server), and returns the personal token. The token is shown
// once; only its digest is stored.
func (c *Controller) newUser(ctx context.Context, actor, email, name, role string) (store.User, string, error) {
	email, name = strings.TrimSpace(email), strings.TrimSpace(name)
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || len(email) > 254 {
		return store.User{}, "", fmt.Errorf("%w: %q is not an email address", ErrBadInput, email)
	}
	if name == "" || len(name) > 100 || strings.ContainsFunc(name, unicode.IsControl) {
		return store.User{}, "", fmt.Errorf("%w: a name of at most 100 bytes is required", ErrBadInput)
	}
	users, _, _, _, err := c.st.Directory(ctx)
	if err != nil {
		return store.User{}, "", err
	}
	for _, u := range users {
		if strings.EqualFold(u.Email, email) {
			return store.User{}, "", fmt.Errorf("%w: a person with the email %s", ErrExists, email)
		}
	}
	u := store.User{ID: store.NewID("usr"), Email: email, Name: name, Role: role, CreatedAt: c.Now()}
	if err := c.st.InsertUser(ctx, u); err != nil {
		return u, "", err
	}
	tok, err := c.IssueUserToken(ctx, u.ID)
	if err != nil {
		return u, "", err
	}
	return u, tok, c.audit(ctx, actor, "user_created", "", "", fmt.Sprintf("user %s <%s> created with role %s", name, email, role))
}

// AddEngineer creates an engineer and their personal token.
func (c *Controller) AddEngineer(ctx context.Context, actorID, email, name string) (store.User, string, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return store.User{}, "", err
	}
	return c.newUser(ctx, actor.Email, email, name, "engineer")
}

// AddAdmin creates an administrator. It has no HTTP endpoint: only someone who
// can already write the database on the server may call it.
func (c *Controller) AddAdmin(ctx context.Context, email, name string) (store.User, string, error) {
	return c.newUser(ctx, "system", email, name, "admin")
}

// ReplaceToken gives an engineer a new personal token; the old one stops working.
func (c *Controller) ReplaceToken(ctx context.Context, actorID, userID string) (string, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return "", err
	}
	u, err := c.engineer(ctx, userID)
	if err != nil {
		return "", err
	}
	tok, err := c.IssueUserToken(ctx, u.ID)
	if err != nil {
		return "", err
	}
	return tok, c.audit(ctx, actor.Email, "token_replaced", "", "", fmt.Sprintf("%s replaced the personal token of %s; the old token no longer works", actor.Name, u.Name))
}

// Offboard removes everything an engineer can use: their personal token and
// console sessions stop working, and every device is retired, which revokes its
// grants. The history stays. It returns the revoked grants, each of which is
// still pending until its gateway confirms.
func (c *Controller) Offboard(ctx context.Context, actorID, userID, reason string) ([]string, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return nil, err
	}
	u, err := c.engineer(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := checkReason(reason); err != nil {
		return nil, err
	}
	// Sign-in goes first, so nothing new can be requested meanwhile.
	if err := c.st.PutSetting(ctx, store.OffboardedSetting(u.ID), []byte(c.Now().Format(time.RFC3339))); err != nil {
		return nil, err
	}
	if err := c.st.DeleteSetting(ctx, "user_token_sha256:"+u.ID); err != nil {
		return nil, err
	}
	if _, err := c.st.RevokeUserSessions(ctx, u.ID, c.Now()); err != nil {
		return nil, err
	}
	_, devs, _, _, err := c.st.Directory(ctx)
	if err != nil {
		return nil, err
	}
	revoked := []string{}
	n := 0
	for _, d := range devs {
		if d.UserID != u.ID || d.RetiredAt != nil {
			continue
		}
		ids, err := c.RetireDevice(ctx, actor.ID, d.ID, reason)
		if err != nil {
			return revoked, err
		}
		revoked, n = append(revoked, ids...), n+1
	}
	return revoked, c.audit(ctx, actor.Email, "user_offboarded", "", "", fmt.Sprintf("%s offboarded %s: token and sessions ended, %d device(s) retired, %d grant(s) revoked. Reason: %s", actor.Name, u.Name, n, len(revoked), reason))
}

// HasToken reports whether the user can sign in with a personal token.
func (c *Controller) HasToken(ctx context.Context, userID string) (bool, error) {
	_, err := c.st.GetSetting(ctx, "user_token_sha256:"+userID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// AddDevice registers a device by its WireGuard public key. The private key
// stays on the device and is never sent here.
func (c *Controller) AddDevice(ctx context.Context, actorID, userID, name, publicKey string) (store.Device, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return store.Device{}, err
	}
	if err := checkName("device", name); err != nil {
		return store.Device{}, err
	}
	key, err := wgtypes.ParseKey(strings.TrimSpace(publicKey))
	if err != nil || key == (wgtypes.Key{}) {
		return store.Device{}, fmt.Errorf("%w: that is not a WireGuard public key (44 characters ending in =)", ErrBadInput)
	}
	_, devs, _, _, err := c.st.Directory(ctx)
	if err != nil {
		return store.Device{}, err
	}
	for _, d := range devs {
		if d.WGPublicKey == key.String() {
			return store.Device{}, fmt.Errorf("%w: this key belongs to device %q", ErrExists, d.Name)
		}
		// Names stay unique across everyone, retired devices included, so the
		// audit log never has two devices it could mean.
		if strings.EqualFold(d.Name, name) {
			return store.Device{}, fmt.Errorf("%w: a device named %q", ErrExists, d.Name)
		}
	}
	return c.registerDevice(ctx, actor.Email, userID, name, key)
}

// AddService registers a service behind a gateway. See svcaddr for addresses.
func (c *Controller) AddService(ctx context.Context, actorID, name, addr, agentID string, maxOffline time.Duration) (store.Service, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return store.Service{}, err
	}
	if err := checkName("service", name); err != nil {
		return store.Service{}, err
	}
	ap, err := svcaddr.Parse(strings.TrimSpace(addr))
	if err != nil || ap.Usable() != nil {
		return store.Service{}, fmt.Errorf("%w: the address must be one machine's IP address and a port, like 10.20.0.15:443, 10.20.0.15:53/udp or [fd00:20::15]:443", ErrBadInput)
	}
	// Addresses in the tunnel range are the gateway and other people's devices.
	for _, p := range []netip.Prefix{c.cfg.TunnelPrefix, svcaddr.Tunnel6Prefix} {
		if p.Contains(ap.Addr()) {
			return store.Service{}, fmt.Errorf("%w: %s is inside the tunnel range %s, which belongs to devices", ErrBadInput, ap.Addr(), p)
		}
	}
	if maxOffline < 0 || maxOffline > c.cfg.MaxGrantDuration {
		return store.Service{}, fmt.Errorf("%w: max offline must be between 0 (best effort) and %s", ErrBadDuration, c.cfg.MaxGrantDuration)
	}
	ag, err := c.st.GetAgent(ctx, agentID)
	if err != nil {
		return store.Service{}, err
	}
	if ag.RemovedAt != nil {
		return store.Service{}, fmt.Errorf("%w: this gateway was removed", ErrBadInput)
	}
	_, _, svcs, _, err := c.st.Directory(ctx)
	if err != nil {
		return store.Service{}, err
	}
	for _, s := range svcs {
		if strings.EqualFold(s.Name, name) {
			return store.Service{}, fmt.Errorf("%w: a service named %q", ErrExists, s.Name)
		}
		// Two names for one address would let a grant for one open the other.
		if s.Address == ap.String() {
			return store.Service{}, fmt.Errorf("%w: %s is service %q", ErrExists, ap, s.Name)
		}
	}
	s := store.Service{ID: store.NewID("svc"), Name: name, Address: ap.String(), MaxOffline: maxOffline, CreatedAt: c.Now()}
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.InsertServiceFor(ctx, s, ag.ID); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: s.CreatedAt, Source: "controller", Actor: actor.Email, Kind: "service_created",
			Message: fmt.Sprintf("service %q at %s created behind gateway %q", name, s.Address, ag.Name)})
	})
	return s, err
}
