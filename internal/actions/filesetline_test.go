package actions

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileSetLine_DetectPassAndFail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conf")
	os.WriteFile(path, []byte("Foo bar\nOther yes\n"), 0644)

	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}
	if got := fileSetLineDetect(p).Status; got != StatusFail {
		t.Fatalf("expected FAIL, got %s", got)
	}

	p2 := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo bar"}
	if got := fileSetLineDetect(p2).Status; got != StatusPass {
		t.Fatalf("expected PASS, got %s", got)
	}
}

func TestFileSetLine_FixCommentsAndAppends_RollbackRestoresExactly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conf")
	original := "# header\nFoo bar\nKeep me\n"
	os.WriteFile(path, []byte(original), 0640)

	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}

	res := fileSetLineFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected a change with a backup, got %+v", res)
	}

	got, _ := os.ReadFile(path)
	want := "# header\n# Foo bar  # disabled by hardness\nKeep me\nFoo baz\n"
	if string(got) != want {
		t.Fatalf("fix produced:\n%s\nwant:\n%s", got, want)
	}

	// Detect should now pass.
	if s := fileSetLineDetect(p).Status; s != StatusPass {
		t.Fatalf("expected PASS after fix, got %s", s)
	}

	// Fixing again should be a no-op (idempotent).
	res2 := fileSetLineFix(p, false)
	if res2.Changed {
		t.Fatalf("expected second fix to be a no-op, got Changed=true: %s", res2.Message)
	}

	// Rollback must restore the exact original bytes.
	if err := fileSetLineRollback(p, *res.Backup, false); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	got, _ = os.ReadFile(path)
	if string(got) != original {
		t.Fatalf("rollback produced:\n%s\nwant original:\n%s", got, original)
	}
}

func TestFileSetLine_RollbackRefusesAfterExternalEdit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conf")
	os.WriteFile(path, []byte("Foo bar\n"), 0644)
	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}

	res := fileSetLineFix(p, false)
	if res.Backup == nil {
		t.Fatal("expected a backup")
	}

	// Someone else edits the file after hardness wrote it.
	os.WriteFile(path, []byte("Foo baz\nExtra line added by someone else\n"), 0644)

	if err := fileSetLineRollback(p, *res.Backup, false); err == nil {
		t.Fatal("expected rollback to refuse after an external edit, but it succeeded")
	}

	// force=true must override the refusal.
	if err := fileSetLineRollback(p, *res.Backup, true); err != nil {
		t.Fatalf("expected forced rollback to succeed, got %v", err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "Foo bar\n" {
		t.Fatalf("forced rollback produced unexpected content: %s", got)
	}
}

func TestFileSetLine_DryRunTouchesNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conf")
	original := "Foo bar\n"
	os.WriteFile(path, []byte(original), 0644)
	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}

	res := fileSetLineFix(p, true)
	if !res.Changed {
		t.Fatal("dry-run should still report that a change WOULD happen")
	}
	if res.Backup != nil {
		t.Fatal("dry-run must not produce a backup (nothing was changed)")
	}
	got, _ := os.ReadFile(path)
	if string(got) != original {
		t.Fatalf("dry-run modified the file: %s", got)
	}
}

func TestFileSetLine_CreatesFileWhenMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist-yet")
	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}

	if s := fileSetLineDetect(p).Status; s != StatusFail {
		t.Fatalf("expected FAIL for missing file, got %s", s)
	}
	res := fileSetLineFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected file to be created, got %+v", res)
	}
	if err := fileSetLineRollback(p, *res.Backup, false); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("expected rollback to remove the file it created")
	}
}

func TestFileSetLine_HandlesCRLFWithoutMidLineCR(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "conf")
	os.WriteFile(path, []byte("Foo bar\r\nKeep me\r\n"), 0644)

	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}
	res := fileSetLineFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected change, got %+v", res)
	}
	got, _ := os.ReadFile(path)
	want := "# Foo bar  # disabled by hardness\nKeep me\nFoo baz\n"
	if string(got) != want {
		t.Fatalf("unexpected CRLF-normalized output: %q want %q", got, want)
	}
}

func TestFileSetLine_DetectSkipsWhenParentDirMissing(t *testing.T) {
	dir := t.TempDir()
	p := Params{
		"path":          filepath.Join(dir, "no-such-dir", "conf"),
		"match_pattern": `^\s*Foo\b`,
		"desired_line":  "Foo bar",
	}
	if got := fileSetLineDetect(p).Status; got != StatusSkip {
		t.Fatalf("expected SKIP when parent directory is absent, got %s", got)
	}

	// Directory exists but file does not: still a finding (file would be created).
	p["path"] = filepath.Join(dir, "conf")
	if got := fileSetLineDetect(p).Status; got != StatusFail {
		t.Fatalf("expected FAIL when only the file is absent, got %s", got)
	}
}
