package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/modelreview"
	"github.com/spf13/cobra"
)

func (a *app) modelCollectCmd() *cobra.Command {
	var collection, configPath, outputDir string
	command := &cobra.Command{Use: "collect", Short: "Collect public Hugging Face model metadata and review every pinned revision", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if configPath == "" || outputDir == "" || collection == "" {
			return fmt.Errorf("--collection, --config, and --output-dir are required")
		}
		const prefix = "https://huggingface.co/collections/"
		if strings.HasPrefix(collection, prefix) {
			collection = strings.TrimPrefix(collection, prefix)
		}
		if strings.ContainsAny(collection, "?#") || strings.HasSuffix(collection, "/") {
			return fmt.Errorf("invalid Hugging Face collection")
		}
		configRaw, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read collection config: %w", err)
		}
		config, err := modelreview.ParseCollectConfig(configRaw)
		if err != nil {
			return err
		}
		collected, err := modelreview.CollectHuggingFace(cmd.Context(), modelreview.PublicHTTPClient(), modelreview.HuggingFaceBaseURL, collection, config.Policy, config.Use, time.Now().UTC())
		if err != nil {
			return err
		}
		if _, err := os.Lstat(outputDir); err == nil {
			return fmt.Errorf("output directory already exists")
		} else if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(outputDir)
		tempDir, err := os.MkdirTemp(parent, ".caphe-model-collect-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tempDir)
		type summaryItem struct {
			ModelID      string                          `json:"model_id"`
			Revision     string                          `json:"revision"`
			Assessment   string                          `json:"assessment"`
			Requirements []modelreview.RequirementResult `json:"requirements"`
		}
		summary := struct {
			SchemaVersion string        `json:"schema_version"`
			Collection    string        `json:"collection"`
			Models        []summaryItem `json:"models"`
		}{"caphe.dev/model-review/collection-result/v1", collection, []summaryItem{}}
		for _, request := range collected {
			encoded, err := json.MarshalIndent(request, "", "  ")
			if err != nil {
				return err
			}
			encoded = append(encoded, '\n')
			report, err := modelreview.ReviewJSON(bytes.NewReader(encoded))
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(request.Model.RepositoryID, strings.SplitN(request.Model.RepositoryID, "/", 2)[0]+"/")
			if err := writeReviewOutput(io.Discard, filepath.Join(tempDir, name+".request.json"), encoded, true); err != nil {
				return err
			}
			reportRaw, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			if err := writeReviewOutput(io.Discard, filepath.Join(tempDir, name+".report.json"), append(reportRaw, '\n'), true); err != nil {
				return err
			}
			summary.Models = append(summary.Models, summaryItem{request.Model.RepositoryID, request.Model.Version, report.Assessment, report.Requirements})
		}
		summaryRaw, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		if err := writeReviewOutput(io.Discard, filepath.Join(tempDir, "summary.json"), append(summaryRaw, '\n'), true); err != nil {
			return err
		}
		var markdown strings.Builder
		fmt.Fprintf(&markdown, "# Public model review: %s\n\n", collection)
		markdown.WriteString("These results answer named policy requirements from recorded evidence. They do not approve any model or deployment. `unknown` requires more evidence; `no` may reflect a company policy denial. See each request and report for sources, threat prompts, and limitations.\n\n")
		markdown.WriteString("| Model | Review readiness |")
		for _, requirement := range config.Policy.Requirements {
			fmt.Fprintf(&markdown, " %s |", markdownCell(requirement.ID))
		}
		markdown.WriteString("\n| --- | --- |")
		for range config.Policy.Requirements {
			markdown.WriteString(" --- |")
		}
		markdown.WriteByte('\n')
		for _, item := range summary.Models {
			name := strings.TrimPrefix(item.ModelID, strings.SplitN(item.ModelID, "/", 2)[0]+"/")
			fmt.Fprintf(&markdown, "| [%s](%s.report.json) | %s |", markdownCell(item.ModelID), name, item.Assessment)
			for _, result := range item.Requirements {
				fmt.Fprintf(&markdown, " %s |", markdownCell(result.Status))
			}
			markdown.WriteByte('\n')
		}
		if err := writeReviewOutput(io.Discard, filepath.Join(tempDir, "summary.md"), []byte(markdown.String()), true); err != nil {
			return err
		}
		if err := os.Rename(tempDir, outputDir); err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", filepath.Join(outputDir, "summary.json"))
		return err
	}}
	command.Flags().StringVar(&collection, "collection", "", "Hugging Face owner/name or exact collections URL")
	command.Flags().StringVar(&configPath, "config", "", "JSON policy and use config")
	command.Flags().StringVar(&outputDir, "output-dir", "", "new directory for per-model requests, reports, and summary")
	return command
}

func markdownCell(value string) string { return strings.ReplaceAll(value, "|", "\\|") }
