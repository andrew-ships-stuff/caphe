package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/compiler"
)

func taskReuseIdentity(ctx context.Context, registry *adapters.Registry, task compiler.PlanTask, targetDigest string, states map[string]TaskResult) (string, string) {
	if targetDigest == "" {
		return "", ""
	}
	adapter, ok := registry.Get(task.Uses)
	if !ok {
		return "", ""
	}
	toolHash := ""
	version := ""
	if strings.HasPrefix(task.Uses, "scanner.") {
		switch task.Uses {
		case "scanner.syft", "scanner.gitleaks":
		default:
			return "", ""
		}
		info := adapter.Detect(ctx)
		if !info.Available || info.Path == "" {
			return "", ""
		}
		file, err := os.Open(info.Path)
		if err != nil {
			return "", ""
		}
		stat, err := file.Stat()
		if err != nil || !stat.Mode().IsRegular() || stat.Size() > 1<<30 {
			file.Close()
			return "", ""
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(file, stat.Size()+1))
		closeErr := file.Close()
		if err != nil || closeErr != nil || n != stat.Size() {
			return "", ""
		}
		toolHash = hex.EncodeToString(h.Sum(nil))
		version = info.Version
	}
	deps := make([]struct {
		ID             string
		Status         TaskStatus
		ArtifactDigest string
	}, 0, len(task.Needs))
	for _, id := range task.Needs {
		deps = append(deps, struct {
			ID             string
			Status         TaskStatus
			ArtifactDigest string
		}{id, states[id].Status, states[id].ArtifactDigest})
	}
	data, err := json.Marshal(struct {
		Task         compiler.PlanTask
		TargetDigest string
		ToolHash     string
		Dependencies any
	}{task, targetDigest, toolHash, deps})
	if err != nil {
		return "", ""
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("sha256:%x", sum), version
}
