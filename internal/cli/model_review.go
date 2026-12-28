package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/andrew-ships-stuff/caphe/internal/modelreview"
	"github.com/spf13/cobra"
)

func (a *app) modelCmd() *cobra.Command {
	command := &cobra.Command{Use: "model", Short: "Assess an AI model candidate"}
	command.AddCommand(a.modelInitCmd(), a.modelReviewCmd(), a.modelCollectCmd(), a.modelHypothesizeCmd(), a.modelHypothesizeCollectionCmd())
	return command
}

func (a *app) modelInitCmd() *cobra.Command {
	var outputPath string
	command := &cobra.Command{Use: "init", Short: "Write a model-review request template", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		encoded, err := json.MarshalIndent(modelreview.Template(), "", "  ")
		if err != nil {
			return err
		}
		return writeReviewOutput(cmd.OutOrStdout(), outputPath, append(encoded, '\n'), true)
	}}
	command.Flags().StringVarP(&outputPath, "output", "o", "-", "Template file or - for stdout; existing files are preserved")
	return command
}

func (a *app) modelReviewCmd() *cobra.Command {
	var inputPath, outputPath string
	command := &cobra.Command{Use: "review", Short: "Generate a deterministic model threat review from supplied JSON", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		var input io.Reader = cmd.InOrStdin()
		if inputPath != "-" {
			file, err := os.Open(inputPath)
			if err != nil {
				return fmt.Errorf("open input: %w", err)
			}
			defer file.Close()
			input = file
		}
		report, err := modelreview.ReviewJSON(input)
		if err != nil {
			return err
		}
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		if outputPath != "-" && inputPath != "-" {
			inputInfo, err := os.Stat(inputPath)
			if err != nil {
				return err
			}
			outputInfo, err := os.Stat(outputPath)
			if err == nil && os.SameFile(inputInfo, outputInfo) {
				return fmt.Errorf("output must not overwrite input")
			}
			if err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return writeReviewOutput(cmd.OutOrStdout(), outputPath, append(encoded, '\n'), false)
	}}
	command.Flags().StringVarP(&inputPath, "input", "i", "-", "JSON request file or - for stdin")
	command.Flags().StringVarP(&outputPath, "output", "o", "-", "JSON result file or - for stdout")
	return command
}

func writeReviewOutput(stdout io.Writer, path string, data []byte, exclusive bool) error {
	if path == "-" {
		_, err := stdout.Write(data)
		return err
	}
	if exclusive {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err = file.Write(data); err != nil {
			file.Close()
			os.Remove(path)
			return err
		}
		return file.Close()
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("output must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".caphe-model-review-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
