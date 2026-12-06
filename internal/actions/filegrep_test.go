package actions

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileGrep_PresentAbsentCommentsAndIfMissing(t *testing.T) {
	dir := t.TempDir()
	hostsEquiv := filepath.Join(dir, "hosts.equiv")
	pattern := `(?m)^\s*[^#\s]`

	// Comment-only file must PASS match: absent.
	if err := os.WriteFile(hostsEquiv, []byte("# disabled\n   # indented\n\n"), 0644); err != nil {
		t.Fatal(err)
	}
	res := fileGrepDetect(Params{"path": hostsEquiv, "pattern": pattern, "match": "absent"})
	if res.Status != StatusPass {
		t.Fatalf("comment-only file should PASS, got %+v", res)
	}

	// Active entry must FAIL.
	if err := os.WriteFile(hostsEquiv, []byte("# comment\n  +\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if res := fileGrepDetect(Params{"path": hostsEquiv, "pattern": pattern, "match": "absent"}); res.Status != StatusFail {
		t.Fatalf("active entry should FAIL, got %+v", res)
	}

	// Missing file with if_missing: skip returns StatusSkip.
	missing := filepath.Join(dir, "missing")
	if res := fileGrepDetect(Params{"path": missing, "pattern": "foo", "if_missing": "skip"}); res.Status != StatusSkip {
		t.Fatalf("expected StatusSkip when if_missing=skip, got %+v", res)
	}
}
