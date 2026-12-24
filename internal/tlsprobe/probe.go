package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

type Options struct {
	ServerName    string
	Roots         *x509.CertPool
	ClassicalOnly bool
	RequirePQ     bool
}

type Result struct {
	Address              string `json:"address"`
	ServerName           string `json:"serverName"`
	TLSVersion           string `json:"tlsVersion"`
	KeyExchangeGroup     string `json:"keyExchangeGroup"`
	HybridKeyExchange    bool   `json:"hybridKeyExchange"`
	CertificateSignature string `json:"certificateSignature"`
	CertificateSubject   string `json:"certificateSubject"`
	CertificateIssuer    string `json:"certificateIssuer"`
	CertificateVerified  bool   `json:"certificateVerified"`
}

func Probe(ctx context.Context, address string, options Options) (Result, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return Result{}, fmt.Errorf("TLS endpoint must be host:port: %w", err)
	}
	name := options.ServerName
	if name == "" {
		name = host
	}
	config := &tls.Config{ServerName: name, RootCAs: options.Roots, MinVersion: tls.VersionTLS12}
	if options.ClassicalOnly {
		config.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	}
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	hybrid := state.CurveID == tls.X25519MLKEM768 || state.CurveID == tls.SecP256r1MLKEM768 || state.CurveID == tls.SecP384r1MLKEM1024
	result := Result{Address: address, ServerName: name, TLSVersion: tlsVersion(state.Version), KeyExchangeGroup: state.CurveID.String(), HybridKeyExchange: hybrid, CertificateVerified: len(state.VerifiedChains) > 0}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		result.CertificateSignature = cert.SignatureAlgorithm.String()
		result.CertificateSubject = cert.Subject.String()
		result.CertificateIssuer = cert.Issuer.String()
	}
	if options.RequirePQ && !hybrid {
		return result, fmt.Errorf("required hybrid post-quantum key exchange absent: negotiated %s", result.KeyExchangeGroup)
	}
	return result, nil
}

func tlsVersion(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}
