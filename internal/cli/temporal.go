package cli

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/temporalworker"
	"github.com/spf13/cobra"
)

func (a *app) temporalCmd() *cobra.Command {
	command := &cobra.Command{Use: "temporal", Short: "Run fixed-target audits through a Temporal worker"}
	command.AddCommand(a.temporalWorkerCmd())
	return command
}

func (a *app) temporalWorkerCmd() *cobra.Command {
	var address, namespace, taskQueue, target, workflowRef, outputDir, caFile, certFile, keyFile, serverName string
	var timeout time.Duration
	var concurrency, taskConcurrency int
	var enableTLS bool
	command := &cobra.Command{Use: "worker", Short: "Poll Temporal for audits of one operator-configured local target", RunE: func(cmd *cobra.Command, _ []string) error {
		tlsConfig, err := temporalTLSConfig(enableTLS, caFile, certFile, keyFile, serverName)
		if err != nil {
			return err
		}
		service, err := temporalworker.New(temporalworker.Config{
			Address: address, Namespace: namespace, TaskQueue: taskQueue, Target: target,
			WorkflowRef: workflowRef, OutputDir: outputDir, Timeout: timeout, TLS: tlsConfig,
			CapheVersion: Version, Registry: a.registry, Concurrency: concurrency, TaskConcurrency: taskConcurrency,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(a.stderr, "Temporal worker polling %s/%s for %s\n", namespace, taskQueue, temporalworker.WorkflowType)
		return service.Run(cmd.Context())
	}}
	command.Flags().StringVar(&address, "address", "127.0.0.1:7233", "Temporal gRPC address (remote addresses require TLS)")
	command.Flags().StringVar(&namespace, "namespace", "default", "Temporal namespace")
	command.Flags().StringVar(&taskQueue, "task-queue", temporalworker.DefaultQueue, "dedicated task queue for this fixed target")
	command.Flags().StringVar(&target, "target", "", "fixed local directory or ZIP to audit (required)")
	command.Flags().StringVar(&workflowRef, "workflow", "caphe:default", "trusted Caphe workflow for every audit")
	command.Flags().StringVar(&outputDir, "output-dir", filepath.Join(a.dataDir, "temporal-bundles"), "local directory for verified JSON bundles")
	command.Flags().DurationVar(&timeout, "timeout", time.Hour, "maximum time for each audit (up to 24h)")
	command.Flags().IntVar(&concurrency, "concurrency", 2, "maximum concurrent audit activities in this worker (1-16)")
	command.Flags().IntVar(&taskConcurrency, "task-concurrency", 1, "scanner tasks per audit (1-32)")
	command.Flags().BoolVar(&enableTLS, "tls", false, "use TLS with normal server certificate validation")
	command.Flags().StringVar(&caFile, "tls-ca-file", "", "additional PEM CA roots for Temporal TLS")
	command.Flags().StringVar(&certFile, "tls-cert", "", "PEM client certificate for Temporal mTLS")
	command.Flags().StringVar(&keyFile, "tls-key", "", "PEM client private key for Temporal mTLS")
	command.Flags().StringVar(&serverName, "tls-server-name", "", "expected Temporal TLS server name")
	_ = command.MarkFlagRequired("target")
	return command
}

func temporalTLSConfig(enabled bool, caFile, certFile, keyFile, serverName string) (*tls.Config, error) {
	if !enabled {
		if caFile != "" || certFile != "" || keyFile != "" || serverName != "" {
			return nil, errors.New("Temporal TLS files and server name require --tls")
		}
		return nil, nil
	}
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("--tls-cert and --tls-key must be provided together")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if caFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--tls-ca-file contains no certificates")
		}
		config.RootCAs = roots
	}
	if certFile != "" {
		identity, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		config.Certificates = []tls.Certificate{identity}
	}
	return config, nil
}
