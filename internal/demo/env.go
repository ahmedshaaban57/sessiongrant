// Package demo builds the acceptance-scenario environment shared by the CLI
// demo and the acceptance tests: one controller with SQLite persistence, one
// simulated enforcement agent, and fake clocks for both.
package demo

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/sim"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Start is true time at the beginning of the demo.
var Start = time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)

// AgentWallOffset is how wrong the agent host's wall clock is. The demo uses
// a slow clock on purpose: if the agent trusted its wall clock alone, the
// grant would stay usable 7 minutes too long.
const AgentWallOffset = -7 * time.Minute

// Env is a running demo world.
type Env struct {
	DBPath     string
	CtrlClock  *clock.Fake
	AgentClock *clock.Fake
	Clocks     clock.Group
	Ctrl       *controller.Controller // nil while the controller is offline
	Link       *sim.Link
	Agent      *agent.Agent
	Backend    *enforce.Simulated

	Admin, Engineer     store.User
	Laptop, Phone       store.Device
	LaptopKey, PhoneKey wgtypes.Key
	Historian, SCADA    store.Service
	AgentRecord         store.Agent

	cfg    controller.Config
	out    io.Writer
	Checks []Check
}

// Check is one acceptance assertion.
type Check struct {
	Scenario, Desc, Want, Got string
	OK                        bool
}

// Setup creates a fresh database at dbPath (removing any existing one) and
// seeds the directory: an administrator, a maintenance engineer with two
// devices, two services, and one agent fronting both services.
func Setup(ctx context.Context, dbPath string, out io.Writer) (*Env, error) {
	for _, suffix := range []string{"", "-wal", "-shm", ".signing-key"} {
		if err := os.Remove(dbPath + suffix); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	e := &Env{DBPath: dbPath, out: out, cfg: controller.DefaultConfig()}
	e.CtrlClock = clock.NewFake(Start)
	e.AgentClock = clock.NewFake(Start)
	e.AgentClock.SetOffset(AgentWallOffset)
	e.Clocks = clock.Group{e.CtrlClock, e.AgentClock}
	if err := e.StartController(ctx); err != nil {
		return nil, err
	}
	c := e.Ctrl
	var err error
	if e.Admin, err = c.CreateUser(ctx, "dana.admin@example.com", "Dana Okafor", "admin"); err != nil {
		return nil, err
	}
	if e.Engineer, err = c.CreateUser(ctx, "sam.engineer@example.com", "Sam Rivera", "engineer"); err != nil {
		return nil, err
	}
	// Device identities are real Curve25519 key pairs (WireGuard keys),
	// generated with wgtypes. Only the public half reaches the controller.
	lp, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	pp, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	e.LaptopKey, e.PhoneKey = lp.PublicKey(), pp.PublicKey()
	if e.Laptop, err = c.RegisterDevice(ctx, e.Engineer.ID, "sam-maint-laptop", e.LaptopKey); err != nil {
		return nil, err
	}
	if e.Phone, err = c.RegisterDevice(ctx, e.Engineer.ID, "sam-phone", e.PhoneKey); err != nil {
		return nil, err
	}
	if e.Historian, err = c.CreateService(ctx, "plant-historian", "10.20.0.15:443"); err != nil {
		return nil, err
	}
	if e.SCADA, err = c.CreateService(ctx, "scada-hmi", "10.20.0.30:8443"); err != nil {
		return nil, err
	}
	e.Backend = enforce.NewSimulated()
	if e.AgentRecord, err = c.RegisterAgent(ctx, "gw-plant-1", e.Backend.Name(), e.Historian.ID, e.SCADA.ID); err != nil {
		return nil, err
	}
	e.Link = sim.NewLink(c)
	e.Agent = agent.New(agent.Config{ID: e.AgentRecord.ID, Name: e.AgentRecord.Name, ControllerKey: c.PublicKey(), SkewTolerance: time.Minute},
		e.AgentClock, e.Backend, e.Link)
	return e, nil
}

// StartController opens the database and constructs a controller. Used at
// setup and to bring the controller back after StopController.
func (e *Env) StartController(ctx context.Context) error {
	st, err := store.Open(e.DBPath)
	if err != nil {
		return err
	}
	c, err := controller.New(ctx, st, e.CtrlClock, e.cfg)
	if err != nil {
		st.Close()
		return err
	}
	e.Ctrl = c
	if e.Link != nil {
		e.Link.SetController(c)
	}
	return nil
}

// StopController closes the controller's database and makes it unreachable,
// modelling the control-plane process being down. All state survives only in
// the SQLite file.
func (e *Env) StopController() error {
	e.Link.SetController(nil)
	err := e.Ctrl.Store().Close()
	e.Ctrl = nil
	return err
}

// Close releases resources.
func (e *Env) Close() error {
	if e.Ctrl != nil {
		return e.Ctrl.Store().Close()
	}
	return nil
}

// Advance moves true time forward on both hosts.
func (e *Env) Advance(d time.Duration) { e.Clocks.Advance(d) }

// ---- output helpers ----------------------------------------------------------

// stamp shows both clocks and the time since the start, in front of each
// line.
func (e *Env) stamp() string {
	return fmt.Sprintf("[true %s | controller %s | agent wall %s]",
		e.CtrlClock.Now().Sub(Start).String(), hm(e.CtrlClock.Now()), hm(e.AgentClock.Now()))
}

// hm is the time of day in UTC.
func hm(t time.Time) string { return t.UTC().Format("15:04:05") }

// logf prints one line with both clocks.
func (e *Env) logf(format string, args ...any) {
	fmt.Fprintf(e.out, "  %s %s\n", e.stamp(), fmt.Sprintf(format, args...))
}

// heading prints a title.
func (e *Env) heading(s string) {
	fmt.Fprintf(e.out, "\n%s\n%s\n", s, strings.Repeat("=", len(s)))
}

// expect notes one check and prints whether it passed.
func (e *Env) expect(scenario, desc, want, got string) {
	ok := want == got
	e.Checks = append(e.Checks, Check{Scenario: scenario, Desc: desc, Want: want, Got: got, OK: ok})
	mark := "PASS"
	if !ok {
		mark = "FAIL"
	}
	fmt.Fprintf(e.out, "      %s  %s: want %q, got %q\n", mark, desc, want, got)
}

// Failed returns the failed checks.
func (e *Env) Failed() []Check {
	var out []Check
	for _, c := range e.Checks {
		if !c.OK {
			out = append(out, c)
		}
	}
	return out
}
