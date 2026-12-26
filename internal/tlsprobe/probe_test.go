package tlsprobe

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestProbeVerifiesCertificateAndNegotiation(t *testing.T) {
	s := httptest.NewUnstartedServer(nil)
	s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	s.StartTLS()
	defer s.Close()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	result, err := Probe(t.Context(), u.Host, Options{Roots: roots, RequirePQ: true})
	if err != nil {
		t.Fatal(err)
	}
	if !result.HybridKeyExchange || !result.CertificateVerified || result.CertificateSignature == "" {
		t.Fatalf("unexpected result: %+v", result)
	}
	classical, err := Probe(t.Context(), u.Host, Options{Roots: roots, ClassicalOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if classical.HybridKeyExchange {
		t.Fatalf("classical client negotiated hybrid: %+v", classical)
	}
	if _, err := Probe(t.Context(), u.Host, Options{Roots: roots, ClassicalOnly: true, RequirePQ: true}); err == nil || !strings.Contains(err.Error(), "required hybrid") {
		t.Fatalf("strict mode accepted classical exchange: %v", err)
	}
	if _, err := Probe(t.Context(), u.Host, Options{Roots: x509.NewCertPool()}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
}
