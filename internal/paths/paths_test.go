package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPaths_OverrideRunsAndEnsureDir(t *testing.T) {
	dir := t.TempDir()
	custom := filepath.Join(dir, "custom-hardness")
	if got := DataDir(custom); got != custom {
		t.Fatalf("DataDir(%q) = %q", custom, got)
	}
	if got := RunsDir(custom); got != filepath.Join(custom, "runs") {
		t.Fatalf("RunsDir = %q", got)
	}
	target := filepath.Join(custom, "nested")
	if err := EnsureDir(target); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(target); err != nil || !st.IsDir() {
		t.Fatalf("expected directory at %s, err=%v", target, err)
	}
	if def := DataDir(""); def == "" {
		t.Fatal("default DataDir returned empty string")
	}
}
