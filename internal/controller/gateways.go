package controller

// New gateways, and the one file that each of them starts with.

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Adding gateways.
//
// A gateway needs one file: where the controller is, what to trust, and its own
// token. The file never holds anything about people or devices, so a stolen
// gateway file gives no access to the console and speaks only for that gateway.

// GatewayFile is the file `pacp agent -gateway FILE` reads.
type GatewayFile struct {
	ControllerURL    string `json:"controller_url"`
	ControllerPubKey string `json:"controller_pubkey"`
	// ControllerCertPEM is the controller's own HTTPS certificate, which the
	// gateway pins.
	ControllerCertPEM string `json:"controller_cert_pem,omitempty"`
	AgentID           string `json:"agent_id"`
	AgentName         string `json:"agent_name"`
	AgentToken        string `json:"agent_token"`
	// Services are the addresses this gateway protects, so it can guard them
	// from its very first start, before it has reached the controller.
	Services []string `json:"services"`
}

// AddGateway registers a gateway on behalf of actor and returns its file. The
// token in it is not stored anywhere else.
func (c *Controller) AddGateway(ctx context.Context, actorID, name, url, certPEM string) (GatewayFile, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return GatewayFile{}, err
	}
	return c.newGateway(ctx, actor.Email, name, url, certPEM)
}

// AddGatewayLocal is AddGateway for the command line on the server, where
// nobody is signed in.
func (c *Controller) AddGatewayLocal(ctx context.Context, name, url, certPEM string) (GatewayFile, error) {
	return c.newGateway(ctx, "system", name, url, certPEM)
}

// newGateway stores a gateway with a new token, and returns its file.
func (c *Controller) newGateway(ctx context.Context, actor, name, url, certPEM string) (GatewayFile, error) {
	if err := checkName("gateway", name); err != nil {
		return GatewayFile{}, err
	}
	a := store.Agent{ID: store.NewID("agt"), Name: name, Backend: "not reported yet", CreatedAt: c.Now()}
	tok, sum, err := newToken()
	if err != nil {
		return GatewayFile{}, err
	}
	_, _, _, agents, err := c.st.Directory(ctx)
	if err != nil {
		return GatewayFile{}, err
	}
	for _, x := range agents {
		if strings.EqualFold(x.Name, name) {
			return GatewayFile{}, fmt.Errorf("%w: a gateway named %q", ErrExists, x.Name)
		}
	}
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.InsertAgent(ctx, a); err != nil {
			return err
		}
		if err := tx.PutSetting(ctx, agentTokenKey(a.ID), sum); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: a.CreatedAt, Source: "controller", Actor: actor, Kind: "gateway_added", AgentID: a.ID,
			Message: fmt.Sprintf("gateway %q added", name)})
	})
	if err != nil {
		return GatewayFile{}, err
	}
	return c.gatewayFile(ctx, a, tok, url, certPEM)
}

// ReplaceGatewayFile gives a gateway a new token and returns its new file. The
// old file stops working at once.
func (c *Controller) ReplaceGatewayFile(ctx context.Context, actorID, agentID, url, certPEM string) (GatewayFile, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return GatewayFile{}, err
	}
	return c.replaceGatewayFile(ctx, actor.Email, agentID, url, certPEM)
}

// ReplaceGatewayFileLocal is ReplaceGatewayFile for the command line on the
// server.
func (c *Controller) ReplaceGatewayFileLocal(ctx context.Context, agentID, url, certPEM string) (GatewayFile, error) {
	return c.replaceGatewayFile(ctx, "system", agentID, url, certPEM)
}

// replaceGatewayFile gives a gateway a new token. The old file stops
// working at the same moment.
func (c *Controller) replaceGatewayFile(ctx context.Context, actor, agentID, url, certPEM string) (GatewayFile, error) {
	a, err := c.st.GetAgent(ctx, agentID)
	if err != nil {
		return GatewayFile{}, err
	}
	if a.RemovedAt != nil {
		return GatewayFile{}, fmt.Errorf("%w: this gateway was removed", ErrBadInput)
	}
	tok, sum, err := newToken()
	if err != nil {
		return GatewayFile{}, err
	}
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.PutSetting(ctx, agentTokenKey(a.ID), sum); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: c.Now(), Source: "controller", Actor: actor, Kind: "gateway_file_replaced", AgentID: a.ID,
			Message: fmt.Sprintf("new file made for gateway %q; its old file no longer works", a.Name)})
	})
	if err != nil {
		return GatewayFile{}, err
	}
	return c.gatewayFile(ctx, a, tok, url, certPEM)
}

// gatewayFile puts together everything a gateway needs to start.
func (c *Controller) gatewayFile(ctx context.Context, a store.Agent, token, url, certPEM string) (GatewayFile, error) {
	f := GatewayFile{ControllerURL: url, ControllerPubKey: base64.StdEncoding.EncodeToString(c.PublicKey()), ControllerCertPEM: certPEM,
		AgentID: a.ID, AgentName: a.Name, AgentToken: token, Services: []string{}}
	for _, id := range a.ServiceIDs {
		s, err := c.st.GetService(ctx, id)
		if err != nil {
			return f, err
		}
		if s.RemovedAt == nil {
			f.Services = append(f.Services, s.Address)
		}
	}
	return f, nil
}
