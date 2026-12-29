package tlsutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// makeCert writes a certificate as it would have been made at a past time.
func makeCert(t *testing.T, madeAt time.Time, hosts ...string) (dir string, certPEM []byte) {
	t.Helper()
	dir = t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if certPEM, err = selfSign(key, hosts, madeAt); err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	for name, b := range map[string][]byte{CertFile: certPEM, KeyFile: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, certPEM
}

func serve(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("hi")) }), ErrorLog: log.New(io.Discard, "", 0)}
	go s.Serve(ln)
	t.Cleanup(func() { s.Close() })
	return "https://" + ln.Addr().String()
}

func get(t *testing.T, pinned []byte, url string) error {
	t.Helper()
	c, err := PinnedClient(pinned, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(url)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

// A certificate lasts one year. Before renewal existed, every gateway lost the
// controller for good on that day.
func TestCertificateRenewsItselfAndGatewaysDoNotNotice(t *testing.T) {
	for _, age := range []time.Duration{340 * 24 * time.Hour, 500 * 24 * time.Hour} {
		dir, old := makeCert(t, time.Now().Add(-age), "localhost", "127.0.0.1", "pacp.lan")
		cfg, err := ServerConfig(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := get(t, old, serve(t, cfg)); err != nil {
			t.Fatalf("age %s: a gateway that pinned the old certificate must still connect: %v", age, err)
		}
		now, err := Ensure(dir)
		if err != nil {
			t.Fatal(err)
		}
		c := leaf(now)
		if bytes.Equal(now, old) || time.Until(c.NotAfter) < 360*24*time.Hour {
			t.Fatalf("age %s: not renewed, ends %s", age, c.NotAfter)
		}
		if !SameKey(now, old) || c.VerifyHostname("pacp.lan") != nil || c.VerifyHostname("127.0.0.1") != nil {
			t.Fatal("renewal must keep the key and the names")
		}
	}
}

func TestRunningServerRenewsWithoutRestart(t *testing.T) {
	dir, _ := makeCert(t, time.Now(), "localhost")
	s := &servedCert{dir: dir}
	first, err := s.get(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	later, err := s.get(time.Now().Add(350 * 24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !later.Leaf.NotAfter.After(first.Leaf.NotAfter) {
		t.Fatal("the running server still serves the old certificate")
	}
	// Broken files must not take down a server that is running.
	os.WriteFile(filepath.Join(dir, CertFile), []byte("junk"), 0o600)
	if c, err := s.get(time.Now().Add(352 * 24 * time.Hour)); err != nil || c != later {
		t.Fatalf("broken files: %v", err)
	}
	if _, err := ServerConfig(dir); err == nil {
		t.Fatal("a new server must refuse broken files")
	}
}

func TestFreshOrForeignCertificateIsNotTouched(t *testing.T) {
	dir, old := makeCert(t, time.Now(), "localhost")
	if got, err := Ensure(dir); err != nil || !bytes.Equal(got, old) {
		t.Fatalf("a fresh certificate was replaced (%v)", err)
	}
	// The same bytes under another name: someone else's certificate.
	c := leaf(old)
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	c.Subject.CommonName, c.RawSubject = "corp.example.com", nil
	c.NotAfter = time.Now().Add(24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, c, c, c.PublicKey, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	foreign := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	os.WriteFile(filepath.Join(dir, CertFile), foreign, 0o600)
	if got, err := Ensure(dir); err != nil || !bytes.Equal(got, foreign) {
		t.Fatalf("a certificate made elsewhere was replaced (%v)", err)
	}
}

func TestPinnedClientRefusesAnotherKey(t *testing.T) {
	dir, _ := makeCert(t, time.Now(), "localhost", "127.0.0.1")
	_, other := makeCert(t, time.Now(), "localhost", "127.0.0.1")
	cfg, err := ServerConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	url := serve(t, cfg)
	if err := get(t, other, url); err == nil {
		t.Fatal("same names, another key: an interceptor was accepted")
	}
	if _, err := PinnedClient([]byte("junk"), time.Second); err == nil {
		t.Fatal("nothing to pin must be an error")
	}
}
