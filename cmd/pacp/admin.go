package main

// pacp init and pacp add-admin: an empty start in your own name, and a
// second administrator.

import (
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
	"github.com/ahmedshaaban57/sessiongrant/internal/tlsutil"
)

// runInit creates a data folder with your own administrator and one gateway,
// without the sample people, devices and services. `pacp up -dir DIR` then
// starts it like any other data folder.
func runInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder to create (must not hold a database yet)")
	email := fs.String("admin-email", "", "your email address (required)")
	name := fs.String("admin-name", "", "your name (required)")
	gateway := fs.String("gateway", "gateway-1", "name of the gateway that will enforce access")
	addr := fs.String("addr", "127.0.0.1:8443", "HTTPS address the controller will use with `pacp up`")
	url := fs.String("url", "", "address gateways use to reach this server (default https://ADDR)")
	hosts := fs.String("tls-hosts", "", "extra comma-separated host names / IPs for the HTTPS certificate")
	fs.Parse(args)
	if *email == "" || *name == "" {
		return fmt.Errorf("both -admin-email and -admin-name are required")
	}
	if *url == "" {
		*url = "https://" + *addr
	}
	db := filepath.Join(*dir, "pacp.db")
	if _, err := os.Stat(db); err == nil {
		return fmt.Errorf("%s already exists; use another -dir", db)
	}
	certPEM, err := tlsutil.Ensure(filepath.Join(*dir, "tls"), append(splitList(*hosts), hostOf(*addr))...)
	if err != nil {
		return err
	}
	err = initDB(ctx, db, filepath.Join(*dir, "seed.json"), *url, *email, *name, *gateway, certPEM)
	if err != nil {
		os.Remove(db) // do not leave a half-made database behind: the next try must start clean
		return err
	}
	fmt.Printf("Created %s for %s <%s>, with one gateway and no sample data.\nStart it with: pacp up -dir %s\n", *dir, *name, *email, *dir)
	return nil
}

// initDB makes the new database: the first administrator, one gateway, and
// the file that holds their tokens.
func initDB(ctx context.Context, db, seedPath, url, email, name, gateway string, certPEM []byte) error {
	st, err := store.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()
	c, err := controller.New(ctx, st, clock.Real{}, controllerConfig())
	if err != nil {
		return err
	}
	u, tok, err := c.AddAdmin(ctx, email, name)
	if err != nil {
		return err
	}
	ag, err := c.RegisterAgent(ctx, gateway, enforce.NewSimulated().Name())
	if err != nil {
		return err
	}
	sf := SeedFile{ControllerURL: url, ControllerCertPEM: string(certPEM), ControllerPubKey: base64.StdEncoding.EncodeToString(c.PublicKey()),
		AdminEmail: u.Email, AgentID: ag.ID, UserTokens: map[string]string{u.Email: tok},
		Devices: map[string]string{}, DevicePrivate: map[string]string{}, Services: map[string]string{}}
	if sf.AgentToken, err = c.IssueAgentToken(ctx, ag.ID); err != nil {
		return err
	}
	return writeSeed(seedPath, sf)
}

// runAddAdmin adds an administrator on the server. The console cannot do this,
// so an administrator cannot create a second one to approve their own requests.
func runAddAdmin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("add-admin", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder")
	dbFlag := fs.String("db", "", "SQLite database path (default DIR/pacp.db)")
	email := fs.String("email", "", "email address (required)")
	name := fs.String("name", "", "name (required)")
	fs.Parse(args)
	db := *dbFlag
	if db == "" {
		db = filepath.Join(*dir, "pacp.db")
	}
	if _, err := os.Stat(db); err != nil {
		return fmt.Errorf("%s: %w (create it with `pacp init` or `pacp up`)", db, err)
	}
	st, err := store.Open(db)
	if err != nil {
		return err
	}
	defer st.Close()
	c, err := controller.New(ctx, st, clock.Real{}, controllerConfig())
	if err != nil {
		return err
	}
	u, tok, err := c.AddAdmin(ctx, *email, *name)
	if err != nil {
		return err
	}
	fmt.Printf("Added administrator %s <%s>.\nPersonal token (shown only now): %s\n", u.Name, u.Email, tok)
	return nil
}
