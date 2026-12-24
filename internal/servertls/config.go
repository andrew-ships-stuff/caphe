package servertls

import (
	"crypto/tls"
	"fmt"
)

func Load(certFile, keyFile string, requirePQ bool) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		if requirePQ {
			return nil, fmt.Errorf("strict hybrid TLS requires a certificate and key")
		}
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("TLS certificate and key must be configured together")
	}
	identity, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS identity: %w", err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity}}
	if requirePQ {
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return config, nil
}
