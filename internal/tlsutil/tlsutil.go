// Package tlsutil gives the controller an HTTPS certificate without any
// external tool, and lets agents trust exactly that certificate.
//
// The certificate is self-signed (ECDSA P-256, valid 1 year) for localhost,
// 127.0.0.1, ::1 and any extra host names given. Agents do not use the
// system trust store: the seed file carries the certificate and the agent
// pins its public key, so a different key (another machine, an interceptor) is
// refused. The certificate renews itself before it ends and keeps its key, so
// gateways never notice. A certificate from somewhere else is never touched.
// A browser shows a warning for a self-signed certificate; that is
// expected for a local install and is why the fingerprint is printed.
package tlsutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Files names the certificate and key inside a TLS directory.
const (
	CertFile = "cert.pem"
	KeyFile  = "key.pem"
)

const (
	commonName  = "pacp controller (self-signed)"
	validFor    = 365 * 24 * time.Hour
	renewBefore = 30 * 24 * time.Hour
)

// Ensure returns the certificate in dir, creating a new self-signed one
// (and the directory) if none exists, and renewing one that is about to end.
// It returns the certificate PEM.
func Ensure(dir string, hosts ...string) (certPEM []byte, err error) {
	cp, kp := filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	if b, err := os.ReadFile(cp); err == nil {
		if _, err := os.Stat(kp); err != nil {
			return nil, fmt.Errorf("tls: %s exists but %s does not", cp, kp)
		}
		if renewed, err := renew(dir, time.Now()); err != nil {
			return nil, err
		} else if renewed != nil {
			return renewed, nil
		}
		return b, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	certPEM, err = selfSign(key, append([]string{"localhost", "127.0.0.1", "::1"}, hosts...), time.Now())
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cp, certPEM, 0o644); err != nil {
		return nil, err
	}
	return certPEM, nil
}

// renew replaces the certificate in dir if this package made it and it ends
// within renewBefore. The key and the names stay the same. It returns nil when
// there is nothing to do.
func renew(dir string, now time.Time) ([]byte, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	old := pair.Leaf
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || len(pair.Certificate) != 1 || old.Subject.CommonName != commonName || old.CheckSignatureFrom(old) != nil {
		return nil, nil // somebody else's certificate: they renew it
	}
	if old.NotAfter.Sub(now) > renewBefore {
		return nil, nil
	}
	hosts := slices.Clone(old.DNSNames)
	for _, ip := range old.IPAddresses {
		hosts = append(hosts, ip.String())
	}
	certPEM, err := selfSign(key, hosts, now)
	if err != nil {
		return nil, err
	}
	// Written under another name and renamed: a crash leaves the old one.
	f, err := os.CreateTemp(dir, ".cert-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, werr := f.Write(certPEM)
	if err := errors.Join(werr, f.Chmod(0o644), f.Sync(), f.Close()); err != nil {
		return nil, err
	}
	return certPEM, os.Rename(f.Name(), filepath.Join(dir, CertFile))
}

// SameKey reports whether two certificates (PEM) hold the same public key.
func SameKey(a, b []byte) bool {
	x, y := leaf(a), leaf(b)
	return x != nil && y != nil && bytes.Equal(x.RawSubjectPublicKeyInfo, y.RawSubjectPublicKeyInfo)
}

// leaf is the first certificate in a file; nil if there is none.
func leaf(certPEM []byte) *x509.Certificate {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return nil
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil
	}
	return c
}

// selfSign makes a certificate for these hosts, signed with its own key.
func selfSign(key *ecdsa.PrivateKey, hosts []string, now time.Time) (certPEM []byte, err error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true, // self-signed: it is its own trust anchor when pinned
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ServerConfig loads the certificate and key in dir for an HTTPS server. The
// server looks at the certificate again every hour, so one that is about to end
// is renewed, and a replaced one is used, without a restart.
func ServerConfig(dir string) (*tls.Config, error) {
	s := &servedCert{dir: dir}
	if _, err := s.get(time.Now()); err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.get(time.Now()) }}, nil
}

type servedCert struct {
	dir  string
	mu   sync.Mutex
	cert *tls.Certificate
	next time.Time // when to look at the files again
}

// get returns the certificate to serve. Once an hour it looks whether it
// needs a new one.
func (s *servedCert) get(now time.Time) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cert != nil && now.Before(s.next) {
		return s.cert, nil
	}
	s.next = now.Add(time.Hour)
	_, err := renew(s.dir, now)
	if err == nil {
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(filepath.Join(s.dir, CertFile), filepath.Join(s.dir, KeyFile)); err == nil {
			s.cert = &c
			return s.cert, nil
		}
	}
	if s.cert != nil {
		return s.cert, nil // keep serving what worked; try again in an hour
	}
	return nil, fmt.Errorf("tls: %w", err)
}

// PinnedClient returns an HTTP client that trusts only the certificate(s)
// in certPEM, not the system roots. A server whose certificate holds a pinned
// public key is accepted whatever its dates and names say: the key is what
// proves who it is, and the certificate is renewed around it. Anything else must
// be signed by a pinned certificate, with the usual checks.
func PinnedClient(certPEM []byte, timeout time.Duration) (*http.Client, error) {
	pool, pins, rest := x509.NewCertPool(), [][]byte{}, certPEM
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); b.Type == "CERTIFICATE" && err == nil {
			pool.AddCert(c)
			pins = append(pins, c.RawSubjectPublicKeyInfo)
		}
	}
	if len(pins) == 0 {
		return nil, errors.New("tls: no certificate in pinned PEM")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // the controller is reached directly, never through a proxy
	// InsecureSkipVerify turns off only Go's own check, which would refuse a
	// pinned key in a renewed certificate. VerifyConnection replaces it and runs
	// on every connection. The handshake proves that the server has the key.
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			got := cs.PeerCertificates[0]
			for _, p := range pins {
				if bytes.Equal(p, got.RawSubjectPublicKeyInfo) {
					return nil
				}
			}
			mid := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				mid.AddCert(c)
			}
			_, err := got.Verify(x509.VerifyOptions{Roots: pool, Intermediates: mid, DNSName: cs.ServerName})
			return err
		}}
	return &http.Client{Timeout: timeout, Transport: tr}, nil
}

// Fingerprint returns the SHA-256 fingerprint of the first certificate in
// certPEM as colon-separated hex, the form browsers show.
func Fingerprint(certPEM []byte) string {
	c := leaf(certPEM)
	if c == nil {
		return ""
	}
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}
