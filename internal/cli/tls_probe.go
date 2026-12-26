package cli

import (
	"crypto/x509"
	"fmt"
	"os"

	"github.com/andrew-ships-stuff/caphe/internal/tlsprobe"
	"github.com/spf13/cobra"
)

func (a *app) tlsProbeCmd() *cobra.Command {
	var serverName, caFile string
	var classicalOnly, requirePQ bool
	c := &cobra.Command{Use: "tls-probe HOST:PORT", Short: "Inspect a TLS endpoint's negotiated key exchange and certificate", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		var roots *x509.CertPool
		if caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				return err
			}
			roots, err = x509.SystemCertPool()
			if err != nil {
				return err
			}
			if !roots.AppendCertsFromPEM(pem) {
				return fmt.Errorf("CA file contains no certificates")
			}
		}
		result, err := tlsprobe.Probe(cmd.Context(), args[0], tlsprobe.Options{ServerName: serverName, Roots: roots, ClassicalOnly: classicalOnly, RequirePQ: requirePQ})
		if err != nil {
			return err
		}
		return a.print(result)
	}}
	c.Flags().StringVar(&serverName, "server-name", "", "TLS server name for SNI and certificate validation")
	c.Flags().StringVar(&caFile, "ca-file", "", "additional trusted PEM CA file")
	c.Flags().BoolVar(&classicalOnly, "classical-only", false, "offer only classical X25519/P-256 key exchange")
	c.Flags().BoolVar(&requirePQ, "require-pq", false, "fail unless a hybrid ML-KEM key exchange is negotiated")
	return c
}
