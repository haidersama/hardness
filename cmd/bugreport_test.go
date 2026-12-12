package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/haidersama/hardness/internal/bugreport"
)

// writeProblemTemplates writes two fix templates: one whose fix does not make
// its check pass (so it is reverted) and one whose check cannot run.
func writeProblemTemplates(t *testing.T, dir string) string {
	t.Helper()
	target := filepath.Join(dir, "conf")
	if err := os.WriteFile(target, []byte("Key old\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"verify.yaml": `
id: test-bugreport-verify
info:
  name: fix that does not verify
  severity: low
detect:
  type: file-set-line
  path: ` + target + `
  match_pattern: '^Key\b'
  desired_line: 'Key expected'
fix:
  type: file-set-line
  path: ` + target + `
  match_pattern: '^Key\b'
  desired_line: 'Key wrong'
rollback:
  type: file-set-line
  path: ` + target + `
  match_pattern: '^Key\b'
  desired_line: 'Key wrong'
`,
		"check.yaml": `
id: test-bugreport-check
info:
  name: check that cannot run
  severity: low
detect:
  type: file-set-line
  path: ` + filepath.Join(dir, "missing.conf") + `
  match_pattern: '^Key\b'
  desired_line: 'Key x'
  if_missing: error
fix:
  type: file-set-line
  path: ` + filepath.Join(dir, "missing.conf") + `
  match_pattern: '^Key\b'
  desired_line: 'Key x'
rollback:
  type: file-set-line
  path: ` + filepath.Join(dir, "missing.conf") + `
  match_pattern: '^Key\b'
  desired_line: 'Key x'
`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(rulesDir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return rulesDir
}

func TestFix_RecordsProblemsAndBugReportIncludesThem(t *testing.T) {
	dir := t.TempDir()
	rulesDir := writeProblemTemplates(t, dir)
	dataDir := filepath.Join(dir, "data")

	// A dry run must not create the data directory or a record.
	err := Fix([]string{"-t", rulesDir, "--all", "--dry-run", "--no-banner", "--no-update-check", "--data-dir", dataDir})
	var exitErr ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("dry run with a check error should exit 1, got %v", err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("dry run created the data directory (stat err=%v)", err)
	}

	err = Fix([]string{"-t", rulesDir, "--all", "--yes", "--no-banner", "--no-update-check", "--data-dir", dataDir})
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("fix with problems should exit 1, got %v", err)
	}

	run, err := bugreport.LoadLastFix(dataDir)
	if err != nil || run == nil {
		t.Fatalf("expected a recorded fix run, got run=%v err=%v", run, err)
	}
	stages := map[string]string{}
	for _, p := range run.Problems {
		stages[p.TemplateID] = p.Stage
	}
	if stages["test-bugreport-verify"] != bugreport.StageVerify || stages["test-bugreport-check"] != bugreport.StageCheck {
		t.Fatalf("unexpected problems recorded: %+v", run.Problems)
	}
	if info, err := os.Stat(filepath.Join(dataDir, "last-fix-problems.json")); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("record should be mode 0600, got %v", info.Mode().Perm())
	}

	out := filepath.Join(dir, "report.md")
	if err := BugReport([]string{"-t", rulesDir, "--data-dir", dataDir, "-o", out}); err != nil {
		t.Fatalf("BugReport failed: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"# hardness bug report",
		"| hardness | " + toolVersion + " |",
		"## Last fix run with problems",
		"`hardness fix -t ",
		"`test-bugreport-verify` (verify)",
		"`test-bugreport-check` (check)",
		"## Checks that could not run",
		"1 of 2 checks could not run",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report is missing %q\n---\n%s", want, text)
		}
	}
}

func TestBugReport_NoRecordAndNoChecks(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.md")
	if err := BugReport([]string{"--data-dir", filepath.Join(dir, "empty"), "--no-checks", "-o", out}); err != nil {
		t.Fatalf("BugReport failed: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "Checks were not run (--no-checks).") {
		t.Errorf("expected the --no-checks note:\n%s", text)
	}
	if os.Geteuid() == 0 && !strings.Contains(text, "No fix run with problems is recorded") {
		t.Errorf("expected the no-record note:\n%s", text)
	}
	if err := BugReport([]string{"extra"}); err == nil {
		t.Error("expected an error for a positional argument")
	}

	// Templates that fail to load are explained in a note, not counted as checks.
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("id: [not valid\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := BugReport([]string{"-t", bad, "--data-dir", filepath.Join(dir, "empty"), "-o", out}); err != nil {
		t.Fatalf("BugReport with bad templates failed: %v", err)
	}
	data, _ = os.ReadFile(out)
	if text := string(data); !strings.Contains(text, "The templates could not be loaded, so no checks were run") || strings.Contains(text, "of 0 checks") {
		t.Errorf("expected a load-failure note:\n%s", text)
	}
}
