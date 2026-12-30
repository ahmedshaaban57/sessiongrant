package httpapi

// The agent's side of the conversation.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

// AgentClient implements agent.ControlPlane over HTTP. Partitioned can be
// set to simulate a network cut without stopping either process.
type AgentClient struct {
	BaseURL     string
	Token       string
	HTTP        *http.Client
	Partitioned atomic.Bool
}

// Sync posts queued reports and returns the controller's snapshot. Any
// transport failure is reported as agent.ErrUnreachable so the agent keeps
// enforcing from local state.
func (c *AgentClient) Sync(ctx context.Context, agentID, nonce string, reports []policy.Report) (policy.Snapshot, error) {
	var snap policy.Snapshot
	if c.Partitioned.Load() {
		return snap, fmt.Errorf("%w: simulated partition", agent.ErrUnreachable)
	}
	body, err := json.Marshal(SyncBody{AgentID: agentID, Nonce: nonce, Reports: reports})
	if err != nil {
		return snap, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/agent/sync", bytes.NewReader(body))
	if err != nil {
		return snap, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return snap, fmt.Errorf("%w: %v", agent.ErrUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode >= 500 {
			return snap, fmt.Errorf("%w: controller %d: %s", agent.ErrUnreachable, resp.StatusCode, b)
		}
		return snap, fmt.Errorf("controller rejected sync (%d): %s", resp.StatusCode, b)
	}
	return snap, json.NewDecoder(resp.Body).Decode(&snap)
}
