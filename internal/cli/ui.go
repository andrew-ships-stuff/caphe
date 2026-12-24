package cli

import (
	"github.com/andrew-ships-stuff/caphe/internal/servertls"
	"github.com/andrew-ships-stuff/caphe/internal/workbench"
	"github.com/spf13/cobra"
)

func (a *app) uiCmd() *cobra.Command {
	var listen, endpoint, tlsCert, tlsKey string
	var tlsRequirePQ bool
	cmd := &cobra.Command{Use: "ui", Short: "Open the security engineering workbench server", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		config, err := servertls.Load(tlsCert, tlsKey, tlsRequirePQ)
		if err != nil {
			return err
		}
		return workbench.ServeTLS(cmd.Context(), listen, endpoint, a.stdout, config)
	}}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:3000", "workbench HTTP listen address")
	cmd.Flags().StringVar(&endpoint, "api", "http://127.0.0.1:8787", "cluster API origin (fixed server-side proxy target)")
	cmd.Flags().StringVar(&tlsCert, "tls-cert", "", "PEM server certificate for native TLS")
	cmd.Flags().StringVar(&tlsKey, "tls-key", "", "PEM private key for native TLS")
	cmd.Flags().BoolVar(&tlsRequirePQ, "tls-require-pq", false, "require a hybrid ML-KEM TLS key exchange (controlled clients only)")
	return cmd
}
