package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"time"
)

type grypeDatabaseReport struct {
	Available bool   `json:"available"`
	Valid     bool   `json:"valid"`
	Built     string `json:"built,omitempty"`
	Error     string `json:"error,omitempty"`
}

func inspectGrypeDatabase(ctx context.Context) grypeDatabaseReport {
	path, err := exec.LookPath("grype")
	if err != nil {
		return grypeDatabaseReport{}
	}
	command := exec.CommandContext(ctx, path, "db", "status", "-o", "json")
	output, runErr := command.Output()
	var status struct {
		Valid bool   `json:"valid"`
		Built string `json:"built"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(output, &status); err != nil {
		return grypeDatabaseReport{Available: true, Error: "could not read Grype database status"}
	}
	if runErr != nil && status.Error == "" {
		status.Error = "Grype database status command failed"
	}
	return grypeDatabaseReport{Available: true, Valid: runErr == nil && status.Valid, Built: status.Built, Error: status.Error}
}

func ensureGrypeDatabase(ctx context.Context) error {
	status := inspectGrypeDatabase(ctx)
	if !status.Available {
		return fmt.Errorf("Grype is not installed")
	}
	if status.Valid {
		return nil
	}
	path, err := exec.LookPath("grype")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, path, "db", "update")
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return fmt.Errorf("update Grype vulnerability database: %w (run grype db update for details)", err)
	}
	if status := inspectGrypeDatabase(ctx); !status.Valid {
		return fmt.Errorf("Grype database remains invalid after update: %s", status.Error)
	}
	return nil
}
