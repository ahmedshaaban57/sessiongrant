package main

// pacp add-gateway and pacp replace-key.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
	"github.com/ahmedshaaban57/sessiongrant/internal/tlsutil"
)

// openController opens the data folder's database for a command on the server.
func openController(ctx context.Context, db string) (*store.Store, *controller.Controller, error) {
	st, err := openExisting(db)
	if err != nil {
		return nil, nil, err
	}
	c, err := controller.New(ctx, st, clock.Real{}, controllerConfig())
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	return st, c, nil
}

// controllerAddress returns the URL and certificate that a gateway file for
// this data folder needs. url, if set, wins over the one recorded at setup.
func controllerAddress(dir, url string) (string, string, error) {
	sf, err := readSeed(filepath.Join(dir, seedName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	if url == "" {
		url = sf.ControllerURL
	}
	if url == "" {
		return "", "", errors.New("-url is required: the address gateways use to reach this server, for example https://192.168.1.50:8443")
	}
	if !strings.HasPrefix(url, "https://") {
		return url, "", nil
	}
	cert, err := tlsutil.Ensure(filepath.Join(dir, "tls"))
	return url, string(cert), err
}

// runAddGateway registers a gateway and writes the one file it needs.
func runAddGateway(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("add-gateway", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder")
	name := fs.String("name", "", "name of the gateway (required)")
	out := fs.String("out", "", "file to write (default gateway-NAME.json; must not exist)")
	url := fs.String("url", "", "address the gateway uses to reach this server (default: the one recorded at setup)")
	replace := fs.Bool("replace", false, "the gateway exists already: make a new file for it and stop the old one")
	fs.Parse(args)
	if *name == "" {
		return errors.New("-name is required, for example: pacp add-gateway -name plant-2")
	}
	if *out == "" {
		*out = "gateway-" + *name + ".json"
	}
	addr, cert, err := controllerAddress(*dir, *url)
	if err != nil {
		return err
	}
	st, c, err := openController(ctx, filepath.Join(*dir, dbName))
	if err != nil {
		return err
	}
	defer st.Close()
	// The file is opened first: once the token exists it must have a place.
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	var g controller.GatewayFile
	if *replace {
		var id string
		if id, err = gatewayByName(ctx, st, *name); err == nil {
			g, err = c.ReplaceGatewayFileLocal(ctx, id, addr, cert)
		}
	} else {
		g, err = c.AddGatewayLocal(ctx, *name, addr, cert)
	}
	if err == nil {
		err = writeGatewayFile(f, g)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(*out)
		return err
	}
	fmt.Printf("Gateway %q is ready. Its file is %s: treat it like a password.\n\n", g.AgentName, *out)
	fmt.Printf("Copy the file to the gateway machine, then run there:\n  pacp agent -gateway %s\n", filepath.Base(*out))
	if u := strings.TrimPrefix(strings.TrimPrefix(addr, "https://"), "http://"); strings.HasPrefix(u, "localhost") || strings.HasPrefix(u, "127.") {
		fmt.Printf("\nNote: %s only works on this computer. For a gateway on another machine, add\n-url https://THIS-SERVER:8443 and start the server on an address that machine can reach.\n", addr)
	}
	return nil
}

// gatewayByName finds a gateway's ID by its name.
func gatewayByName(ctx context.Context, st *store.Store, name string) (string, error) {
	_, _, _, agents, err := st.Directory(ctx)
	if err != nil {
		return "", err
	}
	for _, a := range agents {
		if strings.EqualFold(a.Name, name) {
			return a.ID, nil
		}
	}
	return "", fmt.Errorf("there is no gateway named %q", name)
}

// writeGatewayFile writes the file that a new gateway starts with.
func writeGatewayFile(f *os.File, g controller.GatewayFile) error {
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// runReplaceKey makes a new signing key after the old one may have leaked.
func runReplaceKey(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("replace-key", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder; stop its server first")
	email := fs.String("admin-email", "", "administrator who does this; the log records it under this name (required)")
	out := fs.String("out-dir", "new-gateway-files", "folder to create for the new gateway files")
	url := fs.String("url", "", "address gateways use to reach this server (default: the one recorded at setup)")
	addr := fs.String("addr", "127.0.0.1:8443", "address the server listens on, to check that it is stopped")
	fs.Parse(args)
	if *email == "" {
		return errors.New("-admin-email is required")
	}
	if listening(*addr) {
		return fmt.Errorf("something is still listening on %s; stop the server first", *addr)
	}
	curl, cert, err := controllerAddress(*dir, *url)
	if err != nil {
		return err
	}
	st, err := openExisting(filepath.Join(*dir, dbName))
	if err != nil {
		return err
	}
	defer st.Close()
	if err := os.Mkdir(*out, 0o700); err != nil {
		return err
	}
	c, revoked, err := controller.ReplaceSigningKey(ctx, st, clock.Real{}, controllerConfig(), *email)
	if err != nil {
		if c == nil {
			os.Remove(*out)
		}
		return err
	}
	_, _, _, agents, err := st.Directory(ctx)
	if err != nil {
		return err
	}
	seedPath := filepath.Join(*dir, seedName)
	sf, serr := readSeed(seedPath)
	if serr != nil && !errors.Is(serr, os.ErrNotExist) {
		return serr
	}
	n := 0
	for _, a := range agents {
		g, err := c.ReplaceGatewayFileLocal(ctx, a.ID, curl, cert)
		if err != nil {
			return err
		}
		if serr == nil && a.ID == sf.AgentID { // the gateway that runs next to this server
			sf.AgentToken, sf.ControllerPubKey = g.AgentToken, g.ControllerPubKey
			if err := writeSeed(seedPath, sf); err != nil {
				return err
			}
		}
		f, err := os.OpenFile(filepath.Join(*out, "gateway-"+a.Name+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if err := errors.Join(writeGatewayFile(f, g), f.Close()); err != nil {
			return err
		}
		n++
	}
	fmt.Printf(`The signing key was replaced. %d open grant(s) were revoked.

%d gateway file(s) are in %s. Now:
  1. Start the server again.
  2. Copy each file to its gateway, in place of the old one, and restart pacp there.
     Until then that gateway does not obey this server: it closes what is open when its time is up.
  3. Delete %s, and old backups: they hold the old key.
`, revoked, n, *out, *out)
	return nil
}

// isUnspecified: the address means "every network card", so no gateway can
// use it to find the server.
func isUnspecified(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Addr().IsUnspecified() || strings.HasPrefix(addr, ":")
}

// listening reports whether a server answers on addr.
func listening(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
