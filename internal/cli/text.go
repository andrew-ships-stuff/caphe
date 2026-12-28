package cli

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/audit"
	"github.com/andrew-ships-stuff/caphe/internal/compiler"
	"github.com/andrew-ships-stuff/caphe/internal/textscan"
	"github.com/andrew-ships-stuff/caphe/internal/workflow"
	"github.com/spf13/cobra"
)

func (a *app) textCmd() *cobra.Command {
	var checks, framing, syslogAddress, webhook, workflowRef string
	var stream bool
	var deliveryTimeout time.Duration
	command := &cobra.Command{Use: "text", Short: "Scan text from stdin with bounded in-process checks", RunE: func(cmd *cobra.Command, _ []string) error {
		selected, err := textscan.ParseChecks(checks)
		if err != nil {
			return err
		}
		var plan *compiler.Plan
		if workflowRef != "" {
			if cmd.Flags().Changed("checks") {
				return fmt.Errorf("--checks cannot be combined with --workflow; configure scanner.text in the workflow")
			}
			definition, err := workflow.Load(workflowRef)
			if err != nil {
				return err
			}
			plan, err = compiler.New(a.registry).Compile(definition)
			if err != nil {
				return err
			}
			found := false
			for _, task := range plan.Tasks {
				if task.Uses == "scanner.text" && !task.Optional {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("text workflow must include required scanner.text")
			}
		}
		if deliveryTimeout <= 0 || deliveryTimeout > 30*time.Second {
			return fmt.Errorf("--delivery-timeout must be between 0 and 30 seconds")
		}
		if webhook != "" {
			u, err := url.Parse(webhook)
			if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackTextHost(u.Hostname()))) {
				return fmt.Errorf("--webhook must be HTTPS or loopback HTTP without credentials or fragment")
			}
		}
		if syslogAddress != "" {
			if _, _, err := net.SplitHostPort(syslogAddress); err != nil {
				return fmt.Errorf("--syslog must be host:port: %w", err)
			}
		}
		emit := func(id, input string) error {
			var result textscan.Result
			var err error
			if plan == nil {
				result, err = textscan.Scan(id, input, selected)
			} else {
				result, err = a.scanWorkflowText(cmd.Context(), id, input, plan)
			}
			if err != nil {
				return err
			}
			data, err := json.Marshal(result)
			if err != nil {
				return err
			}
			if _, err := a.stdout.Write(append(data, '\n')); err != nil {
				return err
			}
			if len(result.Findings) == 0 {
				return nil
			}
			if syslogAddress != "" {
				conn, err := net.DialTimeout("udp", syslogAddress, deliveryTimeout)
				if err != nil {
					return err
				}
				_ = conn.SetWriteDeadline(time.Now().Add(deliveryTimeout))
				_, err = conn.Write(append([]byte("<134>1 - - caphe - - - "), data...))
				closeErr := conn.Close()
				if err != nil {
					return err
				}
				if closeErr != nil {
					return closeErr
				}
			}
			if webhook != "" {
				ctx, cancel := context.WithTimeout(cmd.Context(), deliveryTimeout)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(data))
				if err != nil {
					return err
				}
				req.Header.Set("Content-Type", "application/json")
				client := &http.Client{Timeout: deliveryTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				_ = resp.Body.Close()
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
				}
			}
			return nil
		}
		if !stream {
			data, err := io.ReadAll(io.LimitReader(a.stdin, textscan.MaxBytes+1))
			if err != nil {
				return err
			}
			return emit("", string(data))
		}
		switch framing {
		case "jsonl":
			scanner := bufio.NewScanner(a.stdin)
			scanner.Buffer(make([]byte, 64<<10), textscan.MaxBytes+4096)
			for scanner.Scan() {
				var record struct {
					ID   string `json:"id"`
					Text string `json:"text"`
				}
				decoder := json.NewDecoder(strings.NewReader(scanner.Text()))
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(&record); err != nil {
					return fmt.Errorf("invalid JSONL record: %w", err)
				}
				if err := decoder.Decode(&struct{}{}); err != io.EOF {
					return fmt.Errorf("JSONL record has trailing content")
				}
				if err := emit(record.ID, record.Text); err != nil {
					return err
				}
			}
			return scanner.Err()
		case "length":
			for {
				var header [4]byte
				_, err := io.ReadFull(a.stdin, header[:])
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
				size := binary.BigEndian.Uint32(header[:])
				if size > textscan.MaxBytes {
					return fmt.Errorf("text frame exceeds %d bytes", textscan.MaxBytes)
				}
				data := make([]byte, size)
				if _, err := io.ReadFull(a.stdin, data); err != nil {
					return err
				}
				if err := emit("", string(data)); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("--framing must be jsonl or length")
		}
	}}
	command.Flags().StringVar(&checks, "checks", "all", "comma-separated checks: secret,injection,pii")
	command.Flags().StringVar(&workflowRef, "workflow", "", "workflow YAML or caphe:<bundled-name> for deeper scanner selection")
	command.Flags().BoolVar(&stream, "stream", false, "scan a stream of framed records")
	command.Flags().StringVar(&framing, "framing", "jsonl", "stream framing: jsonl or length")
	command.Flags().StringVar(&syslogAddress, "syslog", "", "send redacted alerts to a syslog UDP host:port")
	command.Flags().StringVar(&webhook, "webhook", "", "POST redacted alerts to an HTTPS JSON webhook")
	command.Flags().DurationVar(&deliveryTimeout, "delivery-timeout", 2*time.Second, "maximum time for each alert delivery")
	return command
}

func (a *app) scanWorkflowText(ctx context.Context, id, input string, plan *compiler.Plan) (textscan.Result, error) {
	if _, err := textscan.Scan(id, input, []string{"secret"}); err != nil {
		return textscan.Result{}, err
	}
	dir, err := os.MkdirTemp("", "caphe-text-workflow-")
	if err != nil {
		return textscan.Result{}, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "source.zip")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return textscan.Result{}, err
	}
	archive := zip.NewWriter(file)
	entry, err := archive.Create("input.txt")
	if err == nil {
		_, err = io.WriteString(entry, input)
	}
	if closeErr := archive.Close(); err == nil {
		err = closeErr
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return textscan.Result{}, err
	}
	bundle, err := audit.Run(ctx, audit.Options{Target: path, Workflow: plan.Digest, DataDir: filepath.Join(dir, "state"), Concurrency: 1, CapheVersion: Version, Registry: a.registry, Plan: plan})
	if err != nil {
		return textscan.Result{}, fmt.Errorf("text workflow failed")
	}
	result := textscan.Result{SchemaVersion: "caphe.dev/text-result/v1alpha1", ID: id, Checks: []string{"workflow:" + plan.Workflow.Name}, Findings: []textscan.Finding{}}
	for _, finding := range bundle.Findings {
		if len(result.Findings) == textscan.MaxFindings {
			result.Truncated = true
			break
		}
		title, rule, category := finding.Title, finding.RuleID, finding.Category
		if finding.Tool != "scanner.text" {
			title, rule, category = "External scanner indicator", "external-indicator", "external"
		}
		result.Findings = append(result.Findings, textscan.Finding{ID: finding.ID, RuleID: rule, Category: category, Title: title, Severity: string(finding.Severity), Confidence: "hypothesis", StartLine: finding.Location.StartLine})
	}
	return result, nil
}

func isLoopbackTextHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
