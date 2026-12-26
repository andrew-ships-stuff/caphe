package servertls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/tlsprobe"
)

func testIdentity(t *testing.T) (string, string, *x509.Certificate) {
	t.Helper()
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	identity := s.TLS.Certificates[0]
	keyBytes, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key, s.Certificate()
}

func TestNativeTLSHybridFallbackAndTrust(t *testing.T) {
	cert, key, leaf := testIdentity(t)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, strict := range []bool{false, true} {
		config, err := Load(cert, key, strict)
		if err != nil {
			t.Fatal(err)
		}
		if config.MinVersion != tls.VersionTLS13 {
			t.Fatal("TLS 1.3 is not required")
		}
		s := httptest.NewUnstartedServer(nil)
		s.TLS = config
		s.StartTLS()
		u, err := url.Parse(s.URL)
		if err != nil {
			t.Fatal(err)
		}
		result, err := tlsprobe.Probe(t.Context(), u.Host, tlsprobe.Options{Roots: roots, RequirePQ: true})
		if err != nil || !result.CertificateVerified {
			t.Fatalf("hybrid probe: %+v %v", result, err)
		}
		_, classicalErr := tlsprobe.Probe(t.Context(), u.Host, tlsprobe.Options{Roots: roots, ClassicalOnly: true})
		if strict && classicalErr == nil || !strict && classicalErr != nil {
			t.Fatalf("strict=%v classical result: %v", strict, classicalErr)
		}
		if _, err := tlsprobe.Probe(t.Context(), u.Host, tlsprobe.Options{Roots: x509.NewCertPool()}); err == nil {
			t.Fatal("untrusted certificate accepted")
		}
		s.Close()
	}
}

func TestNativeTLSConfigurationErrors(t *testing.T) {
	if _, err := Load("", "", true); err == nil {
		t.Fatal("strict mode without identity accepted")
	}
	if _, err := Load("missing.pem", "", false); err == nil {
		t.Fatal("incomplete identity accepted")
	}
	if _, err := Load("missing.pem", "missing-key.pem", false); err == nil {
		t.Fatal("missing identity accepted")
	}
}
