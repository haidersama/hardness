package actions

import (
	"os"
	"path/filepath"
	"strings"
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

func TestFileGrep_ExtraPathsAndGlobs(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sudoers")
	dropDir := filepath.Join(dir, "sudoers.d")
	if err := os.Mkdir(dropDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dropDir, "subdir"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte("root ALL=(ALL) ALL\n"), 0644); err != nil {
		t.Fatal(err)
	}
	pattern := `(?m)^[^#\n]*\bNOPASSWD\b`
	p := Params{"path": main, "extra_paths": []interface{}{filepath.Join(dropDir, "*")}, "pattern": pattern, "match": "absent"}

	// Only the main file (and an ignored directory) exist: clean.
	if res := fileGrepDetect(p); res.Status != StatusPass {
		t.Fatalf("expected PASS with clean files, got %+v", res)
	}

	// A drop-in with NOPASSWD must be caught even though the main file is clean.
	cloud := filepath.Join(dropDir, "90-cloud-init-users")
	if err := os.WriteFile(cloud, []byte("ubuntu ALL=(ALL) NOPASSWD:ALL\n"), 0644); err != nil {
		t.Fatal(err)
	}
	res := fileGrepDetect(p)
	if res.Status != StatusFail {
		t.Fatalf("expected FAIL from drop-in, got %+v", res)
	}
	if !strings.Contains(res.Message, "90-cloud-init-users") {
		t.Fatalf("failure should name the offending file, got %q", res.Message)
	}

	// match: present succeeds if any file matches.
	pp := Params{"path": main, "extra_paths": []interface{}{filepath.Join(dropDir, "*")}, "pattern": pattern}
	if res := fileGrepDetect(pp); res.Status != StatusPass {
		t.Fatalf("expected PASS for present match in drop-in, got %+v", res)
	}

	// Main file missing but drop-ins present: still scanned, not "missing".
	if err := os.Remove(main); err != nil {
		t.Fatal(err)
	}
	p["if_missing"] = "skip"
	if res := fileGrepDetect(p); res.Status != StatusFail {
		t.Fatalf("expected FAIL from drop-in with main file missing, got %+v", res)
	}
}

func TestFileGrep_GlobPathMissingHonorsIfMissing(t *testing.T) {
	dir := t.TempDir()
	p := Params{"path": filepath.Join(dir, "modprobe.d", "*.conf"), "pattern": `install\s+cramfs`, "if_missing": "skip"}
	if res := fileGrepDetect(p); res.Status != StatusSkip {
		t.Fatalf("expected SKIP when the glob matches nothing, got %+v", res)
	}
	if err := os.Mkdir(filepath.Join(dir, "modprobe.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "modprobe.d", "a.conf"), []byte("blacklist floppy\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "modprobe.d", "b.conf"), []byte("install cramfs /bin/false\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if res := fileGrepDetect(p); res.Status != StatusPass {
		t.Fatalf("expected PASS when any matched file has the rule, got %+v", res)
	}
}
