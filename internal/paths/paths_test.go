package paths

import (
	"os"
	"path/filepath"
	"strings"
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

func TestUpdateCacheFileIsOutsideDataDir(t *testing.T) {
	t.Setenv("HARDNESS_CACHE_DIR", "")
	cache := UpdateCacheFile()
	if cache == "" {
		t.Skip("no user cache directory on this system")
	}
	data := DataDir("")
	if rel, err := filepath.Rel(data, cache); err == nil && !strings.HasPrefix(rel, "..") {
		t.Fatalf("update cache %s must not live inside the data dir %s (dry runs must not create it)", cache, data)
	}
	t.Setenv("HARDNESS_CACHE_DIR", filepath.Join("x", "y"))
	if got := UpdateCacheFile(); got != filepath.Join("x", "y", "update-check.json") {
		t.Fatalf("HARDNESS_CACHE_DIR override ignored: %s", got)
	}
}
