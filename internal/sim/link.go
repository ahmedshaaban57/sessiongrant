// Package sim provides the in-process network link between a simulated agent
// and the controller, with a switch to cut it. It stands in for the real
// transport (mutually authenticated HTTPS or gRPC) in the demo and tests.
package sim

import (
	"context"
	"sync"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

// Link connects an agent to a controller. A nil controller models the
// controller process being down; Down models a network partition.
type Link struct {
	mu   sync.Mutex
	ctrl *controller.Controller
	down bool
}

// NewLink returns a connected link.
func NewLink(c *controller.Controller) *Link { return &Link{ctrl: c} }

// Sync implements agent.ControlPlane.
func (l *Link) Sync(ctx context.Context, agentID, nonce string, reports []policy.Report) (policy.Snapshot, error) {
	l.mu.Lock()
	c, down := l.ctrl, l.down
	l.mu.Unlock()
	if down || c == nil {
		return policy.Snapshot{}, agent.ErrUnreachable
	}
	return c.Sync(ctx, agentID, nonce, reports)
}

// SetDown cuts (true) or restores (false) the network path.
func (l *Link) SetDown(down bool) {
	l.mu.Lock()
	l.down = down
	l.mu.Unlock()
}

// SetController swaps the controller behind the link (nil = controller offline).
func (l *Link) SetController(c *controller.Controller) {
	l.mu.Lock()
	l.ctrl = c
	l.mu.Unlock()
}
