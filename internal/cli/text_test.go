package cli

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrew-ships-stuff/caphe/internal/adapters"
	"github.com/andrew-ships-stuff/caphe/internal/textscan"
)

func runTextCLI(t *testing.T, input []byte, args ...string) (string, error) {
	t.Helper()
	var out, stderr bytes.Buffer
	a := &app{stdout: &out, stderr: &stderr, stdin: bytes.NewReader(input), registry: adapters.DefaultRegistry()}
	cmd := a.root()
	cmd.SetArgs(append([]string{"text"}, args...))
	cmd.SetOut(&out)
	cmd.SetErr(&stderr)
	err := cmd.Execute()
	return out.String(), err
}

func TestTextCLIStreamsRedactedResults(t *testing.T) {
	output, err := runTextCLI(t, []byte("{\"id\":\"one\",\"text\":\"api_key=abcdefghijklmnop\"}\n{\"id\":\"two\",\"text\":\"nothing\"}\n"), "--stream")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "abcdefghijklmnop") {
		t.Fatal("secret leaked to output")
	}
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%q", output)
	}
	var result textscan.Result
	if err := json.Unmarshal([]byte(lines[0]), &result); err != nil || result.ID != "one" || len(result.Findings) != 1 {
		t.Fatalf("first=%+v err=%v", result, err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &result); err != nil || result.ID != "two" || len(result.Findings) != 0 {
		t.Fatalf("second=%+v err=%v", result, err)
	}
}

func TestTextCLILengthFramingAndBounds(t *testing.T) {
	var input bytes.Buffer
	_ = binary.Write(&input, binary.BigEndian, uint32(len("user@example.com")))
	input.WriteString("user@example.com")
	output, err := runTextCLI(t, input.Bytes(), "--stream", "--framing", "length", "--checks", "pii")
	if err != nil || !strings.Contains(output, "email-address") || strings.Contains(output, "user@example.com") {
		t.Fatalf("output=%q err=%v", output, err)
	}
	if _, err := runTextCLI(t, []byte(strings.Repeat("x", textscan.MaxBytes+1))); err == nil {
		t.Fatal("oversized input accepted")
	}
	if _, err := runTextCLI(t, []byte("{\"text\":\"x\",\"extra\":1}\n"), "--stream"); err == nil {
		t.Fatal("unknown JSONL field accepted")
	}
}

func TestTextCLIWorkflowUsesCompiledScanner(t *testing.T) {
	output, err := runTextCLI(t, []byte("api_key = abcdefghijklmnop"), "--workflow", "caphe:text-fast")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "credential-assignment") || strings.Contains(output, "abcdefghijklmnop") {
		t.Fatalf("unsafe workflow output: %q", output)
	}
	if _, err := runTextCLI(t, []byte("test"), "--workflow", "caphe:text-fast", "--checks", "pii"); err == nil {
		t.Fatal("conflicting check selection accepted")
	}
	path := filepath.Join(t.TempDir(), "optional.yaml")
	if err := os.WriteFile(path, []byte("apiVersion: caphe.dev/v1alpha1\nkind: SecurityWorkflow\nmetadata: {name: optional-text, version: '1'}\nspec: {target: {type: repository}, tasks: [{id: text, uses: scanner.text, optional: true}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runTextCLI(t, []byte("test"), "--workflow", path); err == nil {
		t.Fatal("optional text scanner accepted")
	}
}

func TestTextCLIDeliversOnlyRedactedAlerts(t *testing.T) {
	const secret = "api_key=abcdefghijklmnop"
	deliveries := make(chan []byte, 1)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("invalid webhook request")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		deliveries <- body
	}))
	defer webhook.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	output, err := runTextCLI(t, []byte(secret), "--webhook", webhook.URL, "--syslog", udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	delivered := <-deliveries
	if strings.Contains(output, secret) || strings.Contains(string(delivered), secret) || !strings.Contains(string(delivered), "credential-assignment") {
		t.Fatalf("unsafe delivery: output=%q webhook=%q", output, delivered)
	}
	_ = udp.SetReadDeadline(time.Now().Add(time.Second))
	packet := make([]byte, 4096)
	n, _, err := udp.ReadFrom(packet)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(packet[:n]), secret) || !strings.Contains(string(packet[:n]), "credential-assignment") {
		t.Fatalf("unsafe syslog packet: %q", packet[:n])
	}
}
