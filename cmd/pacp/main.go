// Command pacp is the private-access control plane demo CLI.
//
//	pacp demo   [-db path]            run the acceptance scenarios (simulated enforcement)
//	pacp status [-db path]            show every grant: recorded vs agent-confirmed state
//	pacp audit  [-db path] [-grant id] [-source controller|agent]
//	pacp seed | serve | agent         live mode with real clocks over HTTP
//	pacp wglab                        WireGuard + nftables test network (throwaway netns only)
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx := context.Background()
	var err error
	switch os.Args[1] {
	case "up":
		err = runUp(ctx, os.Args[2:])
	case "version":
		fmt.Println("pacp", version)
	case "demo":
		err = runDemo(ctx, os.Args[2:])
	case "status":
		err = runStatus(ctx, os.Args[2:])
	case "audit":
		err = runAudit(ctx, os.Args[2:])
	case "seed":
		err = runSeed(ctx, os.Args[2:])
	case "init":
		err = runInit(ctx, os.Args[2:])
	case "add-admin":
		err = runAddAdmin(ctx, os.Args[2:])
	case "new-token":
		err = runNewToken(ctx, os.Args[2:])
	case "backup":
		err = runBackup(ctx, os.Args[2:])
	case "restore":
		err = runRestore(ctx, os.Args[2:])
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "agent":
		err = runAgent(ctx, os.Args[2:])
	case "wglab":
		err = runWGLab(ctx, os.Args[2:])
	case "netns-lo-up": // used by scripts/live-wg-demo.sh inside its throwaway namespace (no iproute2 needed)
		err = netnsLoopbackUp()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// version is set at release build time (-ldflags "-X main.version=...").
var version = "dev"

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  pacp up     [-dir pacp-data] [-no-browser]           ONE COMMAND: HTTPS controller + agent, opens the console signed in
  pacp init   -admin-email you@example.com -admin-name "Your Name" [-dir pacp-data]   your own empty setup, no sample data; then: pacp up
  pacp add-admin -email a@example.com -name "Name" [-dir pacp-data]                   add another administrator (only on the server)
  pacp new-token -email a@example.com [-dir pacp-data]                                replace a person's personal token (only on the server)
  pacp backup  -out FILE.zip [-dir pacp-data]          copy everything into one file; works while pacp is running
  pacp restore -from FILE.zip -dir NEW-FOLDER          make a new data folder from a backup; closes all access that was open
  pacp demo   [-db var/demo.db]
  pacp status [-db var/demo.db] [-at RFC3339]
  pacp audit  [-db var/demo.db] [-grant ID] [-source controller|agent]
  pacp seed   [-db var/pacp.db] [-out var/seed.json]      create a live database + demo identities
  pacp serve  [-db var/pacp.db] [-addr 127.0.0.1:8080]    controller: HTTP API + web console
  pacp agent  [-seed var/seed.json] [-listen 127.0.0.1:8081] [-backend simulated|wireguard -wg-iface IF]  (device tunnel addresses come signed in each grant)
                                                          enforcement agent over HTTP (simulated by default)
  pacp wglab  [-seed var/seed.json] [-iface pacpwg0]      WireGuard test network; client addresses come from the controller; run only in a throwaway netns`)
}

const banner = `
############################################################################
#  ENFORCEMENT IS SIMULATED. The agent uses the "simulated-local" backend:  #
#  ALLOW/DENY results are computed in memory, no packets are filtered.      #
#  Time is simulated with fake clocks (see docs/CLOCKS.md).                 #
############################################################################`

func runDemo(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	db := fs.String("db", "var/demo.db", "SQLite database path (recreated on each run)")
	fs.Parse(args)
	if err := os.MkdirAll(dirOf(*db), 0o755); err != nil {
		return err
	}
	fmt.Println(banner)
	env, err := demo.Setup(ctx, *db, os.Stdout)
	if err != nil {
		return err
	}
	defer env.Close()
	if _, err := env.RunAll(ctx); err != nil {
		return err
	}
	fmt.Printf("\nAll grants (controller clock %s):\n", env.Ctrl.Now().Format(time.RFC3339))
	ss, err := env.Ctrl.ListGrantStatus(ctx)
	if err != nil {
		return err
	}
	demo.PrintStatusTable(os.Stdout, ss)
	failed := env.Failed()
	fmt.Printf("\nAcceptance checks: %d passed, %d failed\n", len(env.Checks)-len(failed), len(failed))
	for _, c := range failed {
		fmt.Printf("  FAIL [%s] %s: want %q got %q\n", c.Scenario, c.Desc, c.Want, c.Got)
	}
	fmt.Printf("Database kept at %s (try: pacp status -db %s -at %s)\n", *db, *db, env.Ctrl.Now().Format(time.RFC3339))
	if len(failed) > 0 {
		return fmt.Errorf("%d acceptance check(s) failed", len(failed))
	}
	return nil
}

func runStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	db := fs.String("db", "var/demo.db", "SQLite database path")
	at := fs.String("at", "", "evaluate status at this controller time (RFC3339); default: now")
	fs.Parse(args)
	st, err := openExisting(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	var clk clock.Clock = clock.Real{}
	if *at != "" {
		t, err := time.Parse(time.RFC3339, *at)
		if err != nil {
			return err
		}
		clk = clock.NewFake(t)
	}
	c, err := controller.New(ctx, st, clk, controllerConfig())
	if err != nil {
		return err
	}
	ss, err := c.ListGrantStatus(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("Status at controller time %s. Agent-confirmed results come from a SIMULATED backend.\n\n", c.Now().Format(time.RFC3339))
	for _, s := range ss {
		demo.PrintGrantStatus(os.Stdout, s)
		fmt.Println()
	}
	return nil
}

func runAudit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	db := fs.String("db", "var/demo.db", "SQLite database path")
	grant := fs.String("grant", "", "only events for this grant")
	source := fs.String("source", "", "controller or agent")
	fs.Parse(args)
	st, err := openExisting(*db)
	if err != nil {
		return err
	}
	defer st.Close()
	f := store.AuditFilter{Source: *source}
	if *grant != "" {
		f.GrantIDs = []string{*grant}
	}
	return demo.PrintAudit(ctx, os.Stdout, st, f)
}

func openExisting(path string) (*store.Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("%s: %w (run `pacp demo` first)", path, err)
	}
	return store.Open(path)
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}
