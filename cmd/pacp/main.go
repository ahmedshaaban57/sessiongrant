// Command pacp is the private-access control plane demo CLI.
//
//	pacp up      server and gateway on one computer, and the console
//	pacp         without a command lists them all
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

// main runs the command named by the first word after "pacp".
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
	case "add-gateway":
		err = runAddGateway(ctx, os.Args[2:])
	case "replace-key":
		err = runReplaceKey(ctx, os.Args[2:])
	case "audit-verify":
		err = runAuditVerify(ctx, os.Args[2:])
	case "audit-export":
		err = runAuditExport(ctx, os.Args[2:])
	case "guard":
		err = runGuard(ctx, os.Args[2:])
	case "backup":
		err = runBackup(ctx, os.Args[2:])
	case "restore":
		err = runRestore(ctx, os.Args[2:])
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "agent":
		err = runAgent(ctx, os.Args[2:])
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

// usage prints the help.
func usage() {
	fmt.Fprintln(os.Stderr, `usage: pacp COMMAND [options]          (pacp COMMAND -h lists the options)

Start here
  up            ONE COMMAND: server + gateway on this computer, opens the console signed in
                [-dir pacp-data] [-no-browser]
  init          your own empty setup, no sample data; then: pacp up
                -admin-email you@example.com -admin-name "Your Name" [-dir pacp-data]

Look after a server (run on the server itself, with [-dir pacp-data])
  add-admin     add another administrator            -email a@example.com -name "Name"
  new-token     replace a person's personal token    -email a@example.com
  add-gateway   register a gateway, write its file   -name plant-2 [-url https://SERVER:8443] [-replace]
  backup        copy everything into one file        -out FILE.zip | -out-dir FOLDER [-keep N] [-passphrase-file FILE]
  restore       new data folder from a backup        -from FILE -dir NEW-FOLDER [-passphrase-file FILE]
  audit-verify  check that nobody edited the activity log [-head HEAD]
  audit-export  save the activity log as a CSV file  -out activity.csv
  replace-key   new signing key, after the old one may have leaked   -admin-email a@example.com

Run the parts separately
  serve         server: HTTPS API + web console      -db FILE -tls-dir DIR [-addr 127.0.0.1:8443]
  agent         gateway                              -gateway FILE [-backend simulated|wireguard -wg-iface wg0]
  guard         block plain traffic to the gateway's services at boot, before the agent runs (Linux)
  seed          database + demo identities for serve and agent

Demo and tests
  demo          run the acceptance scenarios (simulated time and enforcement)
  status        every grant: what was recorded, what the gateway confirmed   [-db var/demo.db]
  audit         print the activity log               [-db var/demo.db] [-grant ID] [-source controller|agent]
  version       print the version`)
}

const banner = `
############################################################################
#  ENFORCEMENT IS SIMULATED. The agent uses the "simulated-local" backend:  #
#  ALLOW/DENY results are computed in memory, no packets are filtered.      #
#  Time is simulated with fake clocks (see docs/CLOCKS.md).                 #
############################################################################`

// runDemo plays the acceptance stories on fake clocks.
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

// runStatus prints every grant with what was recorded and what was
// confirmed.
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

// runAudit prints the activity log.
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

// openExisting opens a database, and refuses to make a new one by mistake.
func openExisting(path string) (*store.Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("%s: %w (run `pacp demo` first)", path, err)
	}
	return store.Open(path)
}

// dirOf is the folder a file is in.
func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}
