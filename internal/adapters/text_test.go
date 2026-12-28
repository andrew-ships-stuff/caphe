package adapters

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTextAdapterRedactsAndValidatesConfiguration(t *testing.T) {
	adapter := &Text{}
	for _, config := range []string{`{"command":"sh"}`, `{"checks":"secret,unknown"}`, `{"checks":123}`, `{} {}`} {
		if err := adapter.Validate(json.RawMessage(config)); err == nil {
			t.Fatalf("accepted %s", config)
		}
	}
	root := t.TempDir()
	const secret = "api_key=abcdefghijklmnop"
	if err := os.WriteFile(filepath.Join(root, "input.txt"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Execute(context.Background(), Request{Target: root, Config: json.RawMessage(`{"checks":"secret"}`), MaxOutput: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings.Findings) != 1 || strings.Contains(string(result.Raw), secret) {
		t.Fatalf("unsafe result: %+v", result)
	}
	if result.Findings.Findings[0].Properties["confidence"] != "hypothesis" {
		t.Fatalf("confidence=%+v", result.Findings.Findings[0])
	}
	if _, err := adapter.Execute(context.Background(), Request{Target: root, Config: json.RawMessage(`{}`), MaxOutput: 1}); err == nil {
		t.Fatal("output bound ignored")
	}
}
