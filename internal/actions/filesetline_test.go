package actions

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func TestFileSetLine_FixCreatesMissingDirAndRollbackRemovesIt(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "modprobe.d")
	path := filepath.Join(dir, "hardness-x.conf")
	p := Params{"path": path, "match_pattern": `^\s*install\s+x\b`, "desired_line": "install x /bin/false"}

	// A dry run reports the directory but creates nothing.
	dry := fileSetLineFix(p, true)
	if !dry.Changed || !strings.Contains(dry.Message, "would create "+dir) {
		t.Fatalf("dry-run should mention the directory it would create, got %+v", dry)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("dry-run created the directory")
	}

	res := fileSetLineFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected the file to be written, got %+v", res)
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		t.Fatalf("directory was not created: %v", err)
	}
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("created directory has mode %v, want 0755", st.Mode().Perm())
	}
	if !strings.Contains(res.Message, "created "+dir) {
		t.Fatalf("message should say which directory was created: %q", res.Message)
	}
	if got := fileSetLineDetect(p).Status; got != StatusPass {
		t.Fatalf("expected PASS after the fix, got %s", got)
	}

	// Through the JSON manifest, as rollback really runs.
	b := roundTripBackup(t, *res.Backup)
	if err := fileSetLineRollback(p, b, false); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("rollback must remove the directory the fix created")
	}
}

func TestFileSetLine_RollbackKeepsDirThatIsNoLongerEmpty(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "conf.d")
	path := filepath.Join(dir, "hardness-x.conf")
	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}

	res := fileSetLineFix(p, false)
	if res.Backup == nil {
		t.Fatalf("fix failed: %+v", res)
	}
	other := filepath.Join(dir, "someone-elses.conf")
	os.WriteFile(other, []byte("keep\n"), 0644)

	if err := fileSetLineRollback(p, *res.Backup, false); err != nil {
		t.Fatalf("rollback must not fail because the directory is not empty: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("rollback should still remove the file it created")
	}
	if got, _ := os.ReadFile(other); string(got) != "keep\n" {
		t.Fatal("rollback touched a file it did not write")
	}
}

func TestFileSetLine_FixRefusesToCreateMoreThanOneDirectory(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "missing", "deeper", "conf")
	p := Params{"path": path, "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}

	res := fileSetLineFix(p, false)
	if res.Changed || res.Backup != nil {
		t.Fatalf("fix must fail when the grandparent is missing, got %+v", res)
	}
	if _, err := os.Stat(filepath.Join(base, "missing")); !os.IsNotExist(err) {
		t.Fatal("fix created directories although it failed")
	}
}

func TestFileSetLine_FixFailsWhenParentIsAFile(t *testing.T) {
	base := t.TempDir()
	notDir := filepath.Join(base, "afile")
	os.WriteFile(notDir, []byte("x"), 0644)
	p := Params{"path": filepath.Join(notDir, "conf"), "match_pattern": `^\s*Foo\b`, "desired_line": "Foo baz"}
	if res := fileSetLineFix(p, false); res.Changed {
		t.Fatalf("expected a failure, got %+v", res)
	}
}

func TestRestoreSnaps_OldBackupWithoutCreatedDirsStillRestores(t *testing.T) {
	// A manifest written before created_dirs existed has no such key.
	dir := t.TempDir()
	path := filepath.Join(dir, "conf")
	os.WriteFile(path, []byte("new\n"), 0644)
	raw := `{"files":[{"path":"` + path + `","existed":false,"content":null,"mode":0,"after_sha":""}]}`
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatal(err)
	}
	snaps, err := decodeSnaps(Backup{ActionType: "file-set-line", Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreSnaps(snaps, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("old-format backup did not remove the created file")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("rollback removed a directory it was never told it created")
	}
}

// roundTripBackup pushes a backup through JSON, as the manifest on disk does.
func roundTripBackup(t *testing.T, b Backup) Backup {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var out Backup
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
