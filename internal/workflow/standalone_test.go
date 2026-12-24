package workflow

import (
	"slices"
	"testing"

	"github.com/andrew-ships-stuff/caphe/internal/standalone"
)

func TestStandaloneWorkflowOnlyAvailableInStandaloneBuild(t *testing.T) {
	names, err := BundledNames()
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(names, "standalone") != standalone.Available() {
		t.Fatalf("standalone workflow availability does not match build: %v", names)
	}
	_, err = LoadBundled("caphe:standalone")
	if standalone.Available() && err != nil {
		t.Fatal(err)
	}
	if !standalone.Available() && err == nil {
		t.Fatal("regular build accepted standalone workflow")
	}
}
