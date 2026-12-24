package cli

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/audit"
	"github.com/andrew-ships-stuff/caphe/internal/cluster"
	"github.com/andrew-ships-stuff/caphe/internal/source"
	"github.com/spf13/cobra"
)

func (a *app) clusterAuditCmd() *cobra.Command {
	var endpoint, token, ref, digest, output, memory, idempotencyKey string
	var cpu float64
	var timeout time.Duration
	var generateKey bool
	command := &cobra.Command{Use: "audit TARGET", Args: cobra.ExactArgs(1), Short: "Submit a directory, ZIP, or Git URL and retrieve its verified audit", RunE: func(cmd *cobra.Command, args []string) error {
		if cpu <= 0 || math.IsNaN(cpu) || math.IsInf(cpu, 0) || cpu > float64(math.MaxInt64)/1000 {
			return fmt.Errorf("--cpu must be positive")
		}
		memoryBytes, err := parseBytes(memory)
		if err != nil {
			return fmt.Errorf("invalid --memory: %w", err)
		}
		if timeout <= 0 {
			return fmt.Errorf("--timeout must be positive")
		}
		client, err := cluster.NewClient(endpointValue(endpoint), tokenValue(token))
		if err != nil {
			return err
		}
		if digest == "" {
			workflows, err := client.Workflows(cmd.Context())
			if err != nil {
				return err
			}
			if len(workflows) != 1 {
				return fmt.Errorf("cluster has %d registered workflows; specify --workflow-digest", len(workflows))
			}
			digest = workflows[0]
		}
		target := args[0]
		sub := cluster.Submission{WorkflowDigest: digest, Limits: cluster.Limits{CPUMillis: int64(cpu * 1000), MemoryBytes: memoryBytes, TimeoutSeconds: int64(timeout / time.Second), Network: "disabled"}}
		archive := ""
		if strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://") {
			commit, err := source.ResolveGitCommit(cmd.Context(), target, ref)
			if err != nil {
				return err
			}
			sub.Source = cluster.Source{Kind: "git", GitURL: target, CommitSHA: commit}
		} else {
			if ref != "" {
				return fmt.Errorf("--ref requires an HTTPS Git URL target")
			}
			sub.Source = cluster.Source{Kind: "archive"}
			prepared, err := source.PrepareContextWithLimits(cmd.Context(), target, "", source.DefaultLimits())
			if err != nil {
				return err
			}
			defer prepared.Cleanup()
			if strings.EqualFold(filepath.Ext(target), ".zip") {
				archive = target
			} else {
				root, err := os.MkdirTemp("", "caphe-cluster-upload-")
				if err != nil {
					return err
				}
				defer os.RemoveAll(root)
				archive = filepath.Join(root, "source.zip")
				if err := cluster.ArchiveDirectory(prepared.Path, archive, source.Limits{MaxFiles: 100_000, MaxExpandedBytes: 2 << 30}, 256<<20); err != nil {
					return err
				}
			}
		}
		if generateKey {
			if idempotencyKey != "" {
				return fmt.Errorf("--generate-idempotency-key cannot be combined with --idempotency-key")
			}
			idempotencyKey, err = cluster.NewIdempotencyKey()
			if err != nil {
				return err
			}
			fmt.Fprintf(a.stderr, "Idempotency-Key: %s\n", idempotencyKey)
		}
		job, err := client.SubmitWithKey(cmd.Context(), sub, archive, idempotencyKey)
		if err != nil {
			return err
		}
		job, err = waitForClusterJob(cmd, client, job.ID)
		if err != nil {
			return err
		}
		if job.Phase != cluster.PhaseSucceeded {
			return fmt.Errorf("cluster audit %s failed: %s", job.ID, job.Error)
		}
		if err := client.Download(cmd.Context(), job.ID, output); err != nil {
			return err
		}
		bundle, err := audit.ReadJSON(output)
		if err != nil {
			_ = os.Remove(output)
			return err
		}
		if a.jsonOutput {
			return a.print(bundle)
		}
		return a.print(map[string]any{"job": job.ID, "bundle": output, "status": bundle.Status, "findings": bundle.Metrics.Findings, "coverage": bundle.Coverage, "digest": bundle.Digest})
	}}
	clusterClientFlags(command, &endpoint, &token)
	command.Flags().StringVar(&ref, "ref", "", "full commit SHA for an HTTPS Git target (defaults to its current HEAD)")
	command.Flags().StringVar(&digest, "workflow-digest", "", "registered workflow digest (automatic when exactly one is registered)")
	command.Flags().StringVarP(&output, "output", "o", "caphe-audit.json", "new verified bundle output path")
	command.Flags().Float64Var(&cpu, "cpu", 1, "requested CPU cores")
	command.Flags().StringVar(&memory, "memory", "1GiB", "requested memory")
	command.Flags().DurationVar(&timeout, "timeout", 30*time.Minute, "job timeout")
	command.Flags().StringVar(&idempotencyKey, "idempotency-key", "", "stable key to recover a submission after a lost response")
	command.Flags().BoolVar(&generateKey, "generate-idempotency-key", false, "generate and print a new key before submitting")
	return command
}
