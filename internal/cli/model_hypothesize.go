package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/inference"
	"github.com/andrew-ships-stuff/caphe/internal/modelreview"
	"github.com/spf13/cobra"
)

func (a *app) modelHypothesizeCmd() *cobra.Command {
	var inputPath, endpoint, model, outputPath string
	command := &cobra.Command{Use: "hypothesize", Short: "Ask an explicitly selected private model for unverified public-source threat hypotheses", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if inputPath == "" || endpoint == "" || model == "" {
			return fmt.Errorf("--input, --endpoint, and --analysis-model are required")
		}
		encoded, err := runModelHypothesis(cmd.Context(), inputPath, endpoint, model)
		if err != nil {
			return err
		}
		if outputPath == inputPath {
			return fmt.Errorf("output must not overwrite input")
		}
		return writeReviewOutput(cmd.OutOrStdout(), outputPath, encoded, true)
	}}
	command.Flags().StringVar(&inputPath, "input", "", "public-source review request file")
	command.Flags().StringVar(&endpoint, "endpoint", "", "explicit private-IP OpenAI-compatible /v1 endpoint")
	command.Flags().StringVar(&model, "analysis-model", "", "exact analysis model ID")
	command.Flags().StringVarP(&outputPath, "output", "o", "-", "new hypothesis file or - for stdout")
	return command
}

func runModelHypothesis(ctx context.Context, inputPath, endpoint, model string) ([]byte, error) {
	file, err := os.Open(inputPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, modelreview.MaxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read public review input: %w", err)
	}
	if len(raw) > modelreview.MaxInputBytes {
		return nil, fmt.Errorf("public review input exceeds %d bytes", modelreview.MaxInputBytes)
	}
	request, err := modelreview.ParseRequest(raw)
	if err != nil {
		return nil, err
	}
	deterministic, err := modelreview.ReviewJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	draft, err := inference.DraftPublicModelThreats(ctx, endpoint, model, request, deterministic)
	if err != nil {
		return nil, err
	}
	encoded, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func (a *app) modelHypothesizeCollectionCmd() *cobra.Command {
	var inputDir, outputDir, endpoint, model string
	var maxModels int
	command := &cobra.Command{Use: "hypothesize-collection", Short: "Draft separate hypotheses for every public-source request in a collection", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if inputDir == "" || outputDir == "" || endpoint == "" || model == "" {
			return fmt.Errorf("--input-dir, --output-dir, --endpoint, and --analysis-model are required")
		}
		entries, err := os.ReadDir(inputDir)
		if err != nil {
			return err
		}
		var names []string
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".request.json") {
				names = append(names, entry.Name())
			}
		}
		if len(names) == 0 || len(names) > maxModels {
			return fmt.Errorf("collection has %d requests; maximum %d", len(names), maxModels)
		}
		if _, err := os.Lstat(outputDir); err == nil {
			return fmt.Errorf("output directory already exists")
		} else if !os.IsNotExist(err) {
			return err
		}
		tempDir, err := os.MkdirTemp(filepath.Dir(outputDir), ".caphe-model-hypotheses-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tempDir)
		type entry struct {
			Request string `json:"request"`
			Status  string `json:"status"`
			Error   string `json:"error,omitempty"`
		}
		summary := struct {
			SchemaVersion string  `json:"schema_version"`
			AnalysisModel string  `json:"analysis_model"`
			Results       []entry `json:"results"`
		}{"caphe.dev/model-review/hypotheses-collection/v1", model, []entry{}}
		budgetCtx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute)
		defer cancel()
		for _, name := range names {
			result := entry{Request: name, Status: "skipped"}
			encoded, err := runModelHypothesis(budgetCtx, filepath.Join(inputDir, name), endpoint, model)
			if err != nil {
				result.Error = err.Error()
			} else {
				filename := strings.TrimSuffix(name, ".request.json") + ".hypotheses.json"
				if err := writeReviewOutput(io.Discard, filepath.Join(tempDir, filename), encoded, true); err != nil {
					return err
				}
				result.Status = "generated"
			}
			summary.Results = append(summary.Results, result)
			if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s\n", name, result.Status); err != nil {
				return err
			}
		}
		encoded, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return err
		}
		if err := writeReviewOutput(io.Discard, filepath.Join(tempDir, "summary.json"), append(encoded, '\n'), true); err != nil {
			return err
		}
		if err := os.Rename(tempDir, outputDir); err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), filepath.Join(outputDir, "summary.json"))
		return err
	}}
	command.Flags().StringVar(&inputDir, "input-dir", "", "directory produced by model collect")
	command.Flags().StringVar(&outputDir, "output-dir", "", "new directory for hypotheses and generation summary")
	command.Flags().StringVar(&endpoint, "endpoint", "", "explicit private-IP OpenAI-compatible /v1 endpoint")
	command.Flags().StringVar(&model, "analysis-model", "", "exact analysis model ID")
	command.Flags().IntVar(&maxModels, "max-models", 20, "maximum model calls (1..100)")
	command.PreRunE = func(_ *cobra.Command, _ []string) error {
		if maxModels < 1 || maxModels > 100 {
			return fmt.Errorf("--max-models must be 1..100")
		}
		return nil
	}
	return command
}
