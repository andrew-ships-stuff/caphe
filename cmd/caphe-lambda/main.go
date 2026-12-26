package main

import (
	"fmt"
	"os"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/cli"
	"github.com/andrew-ships-stuff/caphe/internal/cluster"
	"github.com/andrew-ships-stuff/caphe/internal/lambdahandler"
	"github.com/aws/aws-lambda-go/lambda"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "caphe-lambda:", err)
		os.Exit(1)
	}
}

func run() error {
	root := os.Getenv("CAPHE_CLUSTER_ROOT")
	if root == "" {
		return fmt.Errorf("CAPHE_CLUSTER_ROOT is required")
	}
	if os.Getenv("CAPHE_NETWORK_ENFORCED") != "true" {
		return fmt.Errorf("CAPHE_NETWORK_ENFORCED=true is required")
	}
	store, err := cluster.OpenStore(root)
	if err != nil {
		return err
	}
	worker, err := cluster.NewWorker(cluster.WorkerConfig{
		Store:           store,
		Registry:        adapters.DefaultRegistry(),
		CapheVersion:    cli.Version,
		NetworkEnforced: true,
	})
	if err != nil {
		return err
	}
	lambda.Start((lambdahandler.Handler{Processor: worker}).Handle)
	return nil
}
