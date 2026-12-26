package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/audit"
	"github.com/andrew-ships-stuff/caphe/internal/cluster"
	"github.com/andrew-ships-stuff/caphe/internal/source"
	"github.com/andrew-ships-stuff/caphe/internal/sqsworker"
	"github.com/spf13/cobra"
)

func (a *app) clusterSQSCmd() *cobra.Command {
	command := &cobra.Command{Use: "sqs", Short: "Run opt-in SQS-backed cluster jobs"}
	command.AddCommand(a.clusterSQSWorkerCmd(), a.clusterSQSEnqueueCmd())
	return command
}

func (a *app) clusterSQSWorkerCmd() *cobra.Command {
	var root, queueURL, region, workerID string
	var concurrency, taskConcurrency int
	var visibility, leaseTimeout, maxJobTimeout time.Duration
	var maxOutput int64
	var networkEnforced bool
	command := &cobra.Command{Use: "worker", Short: "Poll SQS for scoped job references and run bounded audits", RunE: func(cmd *cobra.Command, _ []string) error {
		if !networkEnforced {
			return fmt.Errorf("SQS worker requires an externally enforced network boundary")
		}
		if maxJobTimeout <= 0 || visibility < maxJobTimeout+leaseTimeout {
			return fmt.Errorf("SQS visibility timeout must cover maximum job timeout and lease timeout")
		}
		if err := sqsworker.ValidateQueueURL(queueURL); err != nil {
			return err
		}
		store, err := cluster.OpenStore(root)
		if err != nil {
			return err
		}
		client, err := sqsworker.NewAWSClient(cmd.Context(), region)
		if err != nil {
			return err
		}
		worker, err := cluster.NewWorker(cluster.WorkerConfig{AI: audit.AIOptions{Enabled: false}, ID: workerID, Store: store, Registry: a.registry, TaskConcurrency: taskConcurrency, LeaseTimeout: leaseTimeout, MaxOutputBytes: maxOutput, ArchiveLimits: source.DefaultLimits(), CapheVersion: Version, NetworkEnforced: networkEnforced, Log: a.stderr})
		if err != nil {
			return err
		}
		return (sqsworker.Poller{Client: client, QueueURL: queueURL, Process: worker.ProcessSQSMessage, Concurrency: concurrency, Visibility: visibility, WaitTime: 20 * time.Second, Log: a.stderr}).Run(cmd.Context())
	}}
	command.Flags().StringVar(&root, "root", filepath.Join(a.dataDir, "cluster"), "shared cluster state directory")
	command.Flags().StringVar(&queueURL, "queue-url", "", "HTTPS SQS queue URL")
	command.Flags().StringVar(&region, "region", "", "AWS region (default SDK region chain when empty)")
	command.Flags().StringVar(&workerID, "worker-id", "", "stable worker identifier (generated when empty)")
	command.Flags().IntVar(&concurrency, "concurrency", 4, "maximum independent standard-queue jobs in this process (FIFO requires 1)")
	command.Flags().IntVar(&taskConcurrency, "task-concurrency", 2, "scanner tasks per job")
	command.Flags().DurationVar(&visibility, "visibility-timeout", 2*time.Hour, "SQS visibility period, renewed during processing")
	command.Flags().DurationVar(&leaseTimeout, "lease-timeout", 2*time.Minute, "stale worker lease timeout")
	command.Flags().DurationVar(&maxJobTimeout, "max-job-timeout", time.Hour, "maximum duration admitted by the paired API server")
	command.Flags().Int64Var(&maxOutput, "max-output-bytes", 64<<20, "maximum combined report size")
	command.Flags().BoolVar(&networkEnforced, "network-enforced", false, "confirm an external runtime boundary enforces worker network policy")
	return command
}

func (a *app) clusterSQSEnqueueCmd() *cobra.Command {
	var root, queueURL, region, jobID string
	command := &cobra.Command{Use: "enqueue", Short: "Republish one durable job reference to SQS", RunE: func(cmd *cobra.Command, _ []string) error {
		if err := sqsworker.ValidateQueueURL(queueURL); err != nil {
			return err
		}
		store, err := cluster.OpenStore(root)
		if err != nil {
			return err
		}
		job, err := store.LoadJob(jobID)
		if err != nil {
			return err
		}
		client, err := sqsworker.NewAWSClient(cmd.Context(), region)
		if err != nil {
			return err
		}
		if err := (sqsworker.Publisher{Client: client, QueueURL: queueURL, Store: store}).PublishJob(cmd.Context(), job); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Queued durable job reference", job.ID)
		return nil
	}}
	command.Flags().StringVar(&root, "root", filepath.Join(a.dataDir, "cluster"), "shared cluster state directory")
	command.Flags().StringVar(&queueURL, "queue-url", "", "HTTPS SQS queue URL")
	command.Flags().StringVar(&region, "region", "", "AWS region (default SDK region chain when empty)")
	command.Flags().StringVar(&jobID, "job-id", "", "durable job ID to republish")
	return command
}
