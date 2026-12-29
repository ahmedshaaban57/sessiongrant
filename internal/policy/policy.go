// Package policy defines the wire contract between the control plane and an
// enforcement agent: signed grant specifications, policy snapshots, and the
// reports an agent sends back. Nothing here is persisted directly; the
// controller and the agent each own their own state.
package policy

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// GrantSpec is the part of a grant that an enforcement agent needs. The
// controller signs it with its Ed25519 key so an agent (or anything between
// the agent and the controller) cannot forge or extend a grant.
type GrantSpec struct {
	GrantID      string `json:"grant_id"`
	DeviceID     string `json:"device_id"`
	DevicePubKey string `json:"device_pubkey"` // WireGuard (Curve25519) public key, base64
	// DeviceTunnelIP is the device's controller-assigned address inside the
	// WireGuard network. The data plane identifies the device by this
	// source address, so it is signed together with the key: an agent
	// cannot be talked into filtering on a different address.
	DeviceTunnelIP string `json:"device_tunnel_ip,omitempty"`
	ServiceID      string `json:"service_id"`
	ServiceAddr    string `json:"service_addr"` // host:port the device may reach
	// MaxOffline > 0: strict mode. The agent must stop allowing this grant
	// once it has had no successful controller contact for this long.
	// Signed, so it cannot be stripped in transit.
	MaxOffline time.Duration `json:"max_offline_ns,omitempty"`
	IssuedAt   time.Time     `json:"issued_at"`  // controller clock
	ExpiresAt  time.Time     `json:"expires_at"` // controller clock, absolute
}

// SignedGrant is a GrantSpec plus the controller's signature over its
// canonical JSON encoding.
type SignedGrant struct {
	Spec      GrantSpec `json:"spec"`
	Signature string    `json:"signature"` // base64 Ed25519 signature
}

// canonical returns the bytes that are signed. encoding/json emits struct
// fields in declaration order and times in RFC 3339, so this is stable.
func (g GrantSpec) canonical() ([]byte, error) {
	g.IssuedAt = g.IssuedAt.UTC()
	g.ExpiresAt = g.ExpiresAt.UTC()
	return json.Marshal(g)
}

// Sign signs spec with the controller's private key.
func Sign(priv ed25519.PrivateKey, spec GrantSpec) (SignedGrant, error) {
	msg, err := spec.canonical()
	if err != nil {
		return SignedGrant{}, err
	}
	return SignedGrant{Spec: spec, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}, nil
}

// ErrBadSignature is returned when a grant's signature does not verify.
var ErrBadSignature = errors.New("policy: grant signature does not verify")

// Verify checks the signature on g against the controller's public key.
func Verify(pub ed25519.PublicKey, g SignedGrant) error {
	sig, err := base64.StdEncoding.DecodeString(g.Signature)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	msg, err := g.Spec.canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrBadSignature
	}
	return nil
}

// Snapshot is the desired state the controller hands an agent on each sync.
type Snapshot struct {
	AgentID string `json:"agent_id"`
	// ControllerTime is the controller's clock when the snapshot was built.
	// The agent uses ExpiresAt - ControllerTime as the remaining lifetime of
	// each grant, and counts that down on its own monotonic clock.
	ControllerTime time.Time `json:"controller_time"`
	// Grants that should be enforced right now.
	Grants []SignedGrant `json:"grants"`
	// Revoked lists grants the administrator revoked that have not yet been
	// confirmed removed by this agent. The agent must acknowledge each one.
	Revoked []string `json:"revoked"`
	// RevokedGrants carries the signed spec of every entry in Revoked. An
	// agent process that does not hold a revoked grant (it restarted, was
	// down, or was never sent it) uses the device and service to check its
	// data plane before it confirms; it never confirms on "never installed"
	// alone.
	RevokedGrants []SignedGrant `json:"revoked_grants,omitempty"`
	// Ended lists grants that have expired on the controller clock, were
	// sent to this agent, and whose end the agent has not confirmed. That
	// happens when the agent process was down (or restarted) when the grant
	// expired: the new process never held it, so it never reports a local
	// expiry. The agent checks its data plane and answers ReportEndVerified.
	Ended []SignedGrant `json:"ended,omitempty"`
	// FrontedServices lists every service address (host:port) this agent is
	// responsible for, whether or not a grant is active for it right now. The
	// agent keeps the data plane so these addresses are reachable ONLY through
	// the tunnel: traffic to them that did not arrive on the WireGuard
	// interface is dropped, so landing on one host cannot be used to reach
	// another fronted service by routing around the gateway.
	FrontedServices []string `json:"fronted_services,omitempty"`
	// LastReportSeq is the highest report sequence number the controller has
	// stored for this agent. A restarted agent numbers its reports after it,
	// so they are not mistaken for re-deliveries and dropped.
	LastReportSeq int64 `json:"last_report_seq"`
	// RestoreID changes when the controller's data was restored from a backup;
	// it is empty until the first restore. The restored controller may not
	// know every grant the agent holds, so on a change the agent drops them
	// all and starts again from this snapshot.
	RestoreID string `json:"restore_id,omitempty"`
	// Nonce echoes the random value the agent sent with this sync request,
	// and Signature is the controller's Ed25519 signature over the whole
	// snapshot (Signature itself empty). Together they let the agent trust
	// controller_time and the revoked list, and refuse a replayed or forged
	// snapshot (hard-test bugs B6 and B7).
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

// canonical returns the signed bytes of a snapshot: the snapshot with an
// empty Signature and every time in UTC, so the same snapshot gives the same
// bytes in the controller and, after a JSON round trip, in the agent.
func (s Snapshot) canonical() ([]byte, error) {
	s.Signature = ""
	s.ControllerTime = s.ControllerTime.UTC()
	utc := func(in []SignedGrant) []SignedGrant {
		if in == nil {
			return nil
		}
		out := make([]SignedGrant, len(in))
		for i, g := range in {
			g.Spec.IssuedAt, g.Spec.ExpiresAt = g.Spec.IssuedAt.UTC(), g.Spec.ExpiresAt.UTC()
			out[i] = g
		}
		return out
	}
	s.Grants, s.RevokedGrants, s.Ended = utc(s.Grants), utc(s.RevokedGrants), utc(s.Ended)
	return json.Marshal(s)
}

// SignSnapshot signs a snapshot in place.
func SignSnapshot(priv ed25519.PrivateKey, s *Snapshot) error {
	msg, err := s.canonical()
	if err != nil {
		return err
	}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return nil
}

// ErrBadSnapshot is returned when a snapshot is unsigned, wrongly signed, or
// answers another request.
var ErrBadSnapshot = errors.New("policy: snapshot signature or nonce does not verify")

// VerifySnapshot checks a snapshot's signature and that it answers this
// agent's request (agent ID and nonce).
func VerifySnapshot(pub ed25519.PublicKey, s Snapshot, agentID, nonce string) error {
	if s.AgentID != agentID || nonce == "" || s.Nonce != nonce {
		return fmt.Errorf("%w: not an answer to this agent's request", ErrBadSnapshot)
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSnapshot, err)
	}
	msg, err := s.canonical()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrBadSnapshot
	}
	return nil
}

// ReportKind enumerates what an agent can tell the controller.
type ReportKind string

const (
	// ReportInstalled: the grant was verified and applied to the backend.
	ReportInstalled ReportKind = "installed"
	// ReportRemoved: a revoked grant was removed from the backend.
	ReportRemoved ReportKind = "removed"
	// ReportNotPresent: a revoked grant was not installed on this agent
	// (never received, or already expired locally). Nothing to remove.
	ReportNotPresent ReportKind = "revocation_not_present"
	// ReportExpiredLocally: the agent's own deadline passed and it removed
	// the grant without being told to.
	ReportExpiredLocally ReportKind = "expired_locally"
	// ReportRejected: the grant failed verification and was not applied.
	ReportRejected ReportKind = "rejected"
	// ReportProblem: something on the gateway failed and is retried, or was
	// changed by other software and put back. It does not say that a grant is
	// not installed; ReportRejected does.
	ReportProblem ReportKind = "problem"
	// ReportDecision: an access check the agent evaluated (allow or deny).
	ReportDecision ReportKind = "access_decision"
	// ReportClockSkew: the agent's wall clock disagrees with the controller's
	// by more than the configured tolerance.
	ReportClockSkew ReportKind = "clock_skew_warning"
	// ReportEndVerified: a grant in Snapshot.Ended or Snapshot.RevokedGrants
	// (expired or revoked while this agent process did not hold it) was
	// checked against the data plane, which
	// does not allow it. Detail says what the data plane showed, including
	// whether the kernel had already dropped it before the agent restarted.
	ReportEndVerified ReportKind = "end_verified"
)

// Report is one fact the agent observed, timestamped by the agent's clock.
// Reports are queued while the controller is unreachable and delivered in
// order on the next successful sync. Seq makes delivery idempotent.
type Report struct {
	Seq       int64      `json:"seq"`
	Kind      ReportKind `json:"kind"`
	GrantID   string     `json:"grant_id,omitempty"`
	DeviceKey string     `json:"device_key,omitempty"` // WireGuard public key presented
	ServiceID string     `json:"service_id,omitempty"`
	Allowed   *bool      `json:"allowed,omitempty"`
	AgentTime time.Time  `json:"agent_time"`
	// AgentMonotonic is the agent's monotonic reading, so elapsed time
	// between reports can be trusted even if the agent's wall clock is wrong.
	AgentMonotonic time.Duration `json:"agent_monotonic"`
	Detail         string        `json:"detail,omitempty"`
	Simulated      bool          `json:"simulated"`
}
