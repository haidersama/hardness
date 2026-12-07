package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/haidersama/hardness/internal/backup"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

func TestLintAndValidate_BuiltinStrictAndCustom(t *testing.T) {
	if err := Lint([]string{"--strict", "-silent"}); err != nil {
		t.Fatalf("Lint --strict on built-ins failed: %v", err)
	}
	if err := Validate([]string{"--strict", "-silent"}); err != nil {
		t.Fatalf("Validate --strict alias failed: %v", err)
	}

	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0755); err != nil {
		t.Fatal(err)
	}
	tmpl := filepath.Join(auditDir, "ok.yaml")
	err := os.WriteFile(tmpl, []byte(`
id: ok
info:
  name: custom check
  author: tester
  description: checks localhost exists
  severity: low
  remediation: add localhost to /etc/hosts
  references: ["Custom Ref 1"]
  classification:
    custom: ["1"]
  tags: [test]
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'localhost'
  pass_message: "localhost present"
  fail_message: "localhost missing"
examples:
  - name: present
    expect: pass
    content: "127.0.0.1 localhost\n"
  - name: missing
    expect: fail
    content: "127.0.0.1 other\n"
`), 0644)
	if err != nil {
		t.Fatal(err)
	}

	if err := Lint([]string{"-t", tmpl, "--strict", "-silent"}); err != nil {
		t.Fatalf("Lint -t custom template failed: %v", err)
	}

	bad := filepath.Join(auditDir, "bad.yaml")
	err = os.WriteFile(bad, []byte(`
id: bad
info:
  name: bad action
  severity: low
detect:
  type: nonexistent-action
`), 0644)
	if err != nil {
		t.Fatal(err)
	}
	if err := Lint([]string{"-t", bad, "-silent"}); err == nil {
		t.Fatal("expected Lint to fail for unknown action type")
	}
}

func TestCLI_RejectsExtraArgsAndDryRunSkipsDataDir(t *testing.T) {
	if err := Fix([]string{"--all", "dry-run"}); err == nil || !strings.Contains(err.Error(), "unexpected positional") {
		t.Fatalf("expected extra-arg error on 'fix --all dry-run', got %v", err)
	}
	if err := Audit([]string{"ssh"}); err == nil || !strings.Contains(err.Error(), "unexpected positional") {
		t.Fatalf("expected extra-arg error on 'audit ssh', got %v", err)
	}
	if err := Rollback([]string{"--last", "extra"}); err == nil || !strings.Contains(err.Error(), "unexpected positional") {
		t.Fatalf("expected extra-arg error on rollback, got %v", err)
	}
	if err := Lint([]string{"extra"}); err == nil || !strings.Contains(err.Error(), "unexpected positional") {
		t.Fatalf("expected extra-arg error on lint, got %v", err)
	}

	// Dry-run must NOT create --data-dir on disk.
	dir := t.TempDir()
	dryData := filepath.Join(dir, "never-created-data")
	tmpl := filepath.Join(dir, "fix.yaml")
	os.WriteFile(tmpl, []byte(`
id: dry-test
info:
  name: dry test
  severity: low
detect:
  type: file-set-line
  path: `+filepath.Join(dir, "target")+`
  match_pattern: '^Key\b'
  desired_line: 'Key yes'
fix:
  type: file-set-line
  path: `+filepath.Join(dir, "target")+`
  match_pattern: '^Key\b'
  desired_line: 'Key yes'
rollback:
  type: file-set-line
  path: `+filepath.Join(dir, "target")+`
  match_pattern: '^Key\b'
  desired_line: 'Key yes'
`), 0644)
	if err := Fix([]string{"-t", tmpl, "--dry-run", "--data-dir", dryData}); err != nil {
		t.Fatalf("dry-run fix failed: %v", err)
	}
	if _, err := os.Stat(dryData); !os.IsNotExist(err) {
		t.Fatalf("dry-run should not create data-dir %s", dryData)
	}
}

func TestAudit_JSONAndJSONLExitCodes(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "conf")
	os.WriteFile(target, []byte("wrong\n"), 0644)

	failTmpl := filepath.Join(dir, "fail.yaml")
	os.WriteFile(failTmpl, []byte(`
id: fail-json
info:
  name: fail json
  severity: low
detect:
  type: file-grep
  path: `+target+`
  pattern: 'expected'
`), 0644)

	for _, flag := range []string{"--json", "-jsonl"} {
		err := Audit([]string{"-t", failTmpl, flag})
		var exitErr ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 1 {
			t.Fatalf("Audit %s with failure expected ExitError{1}, got %v", flag, err)
		}
	}

	skipTmpl := filepath.Join(dir, "skip.yaml")
	os.WriteFile(skipTmpl, []byte(`
id: skip-json
info:
  name: skip json
  severity: low
detect:
  type: file-grep
  path: `+filepath.Join(dir, "nonexistent")+`
  pattern: 'expected'
  if_missing: skip
`), 0644)
	if err := Audit([]string{"-t", skipTmpl, "--json"}); err != nil {
		t.Fatalf("Audit --json with SKIP only should exit 0, got %v", err)
	}
}

func TestFixAndRollback_CustomTemplateFallbackAndDoubleRollbackSafe(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "conf")
	orig := "Key old\n"
	os.WriteFile(target, []byte(orig), 0644)

	tmpl := filepath.Join(dir, "custom-fix.yaml")
	os.WriteFile(tmpl, []byte(`
id: custom-fix
info:
  name: custom fix
  severity: low
detect:
  type: file-set-line
  path: `+target+`
  match_pattern: '^Key\b'
  desired_line: 'Key new'
fix:
  type: file-set-line
  path: `+target+`
  match_pattern: '^Key\b'
  desired_line: 'Key new'
rollback:
  type: file-set-line
  path: `+target+`
  match_pattern: '^Key\b'
  desired_line: 'Key new'
`), 0644)

	dataDir := filepath.Join(dir, "data")
	if err := Fix([]string{"-t", tmpl, "--yes", "--no-banner", "--data-dir", dataDir}); err != nil {
		t.Fatalf("Fix custom template failed: %v", err)
	}
	got, _ := os.ReadFile(target)
	if !strings.Contains(string(got), "Key new") {
		t.Fatalf("expected target updated, got %q", got)
	}

	// Rollback WITHOUT passing `-t` must still succeed via Backup.ActionType!
	if err := Rollback([]string{"--last", "--data-dir", dataDir}); err != nil {
		t.Fatalf("Rollback without -t failed: %v", err)
	}
	restored, _ := os.ReadFile(target)
	if string(restored) != orig {
		t.Fatalf("expected %q after rollback, got %q", orig, restored)
	}

	// Running Rollback a second time must skip cleanly instead of tampering error.
	if err := Rollback([]string{"--last", "--data-dir", dataDir}); err != nil {
		t.Fatalf("second Rollback should skip cleanly, got %v", err)
	}
}

func TestPostFixVerification_AutoRevertsAndRollbackSkipsReverted(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "conf")
	orig := "Key old\n"
	if err := os.WriteFile(target, []byte(orig), 0644); err != nil {
		t.Fatal(err)
	}

	r := rules.Rule{
		ID:       "test-verify-revert",
		Category: rules.CategoryFix,
		Info:     rules.Info{Name: "verify revert", Severity: rules.SeverityLow},
		Detect: rules.ActionSpec{
			Type:   "file-set-line",
			Params: map[string]interface{}{"path": target, "match_pattern": `^\s*Key\b`, "desired_line": "Key expected"},
		},
		Fix: rules.ActionSpec{
			Type:   "file-set-line",
			Params: map[string]interface{}{"path": target, "match_pattern": `^\s*Key\b`, "desired_line": "Key wrong_after_fix"},
		},
		Rollback: rules.ActionSpec{
			Type:   "file-set-line",
			Params: map[string]interface{}{"path": target, "match_pattern": `^\s*Key\b`, "desired_line": "Key wrong_after_fix"},
		},
	}

	res, err := engine.Fix(r, false)
	if err != nil || !res.Changed || res.Backup == nil {
		t.Fatalf("expected fix to run and produce backup, got res=%+v err=%v", res, err)
	}

	dataDir := filepath.Join(dir, "data")
	m, err := backup.NewRun(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Add(backup.Entry{
		RuleID:    r.ID,
		Applied:   true,
		Message:   res.Message,
		Backup:    res.Backup,
		Timestamp: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	if reverted := verifyAndRevertIfNeeded(r, res.Backup, m, true); !reverted {
		t.Fatal("expected verifyAndRevertIfNeeded to trigger rollback when post-fix detect fails")
	}

	got, _ := os.ReadFile(target)
	if string(got) != orig {
		t.Fatalf("expected byte-for-byte restore to %q, got %q", orig, string(got))
	}

	loaded, err := backup.Load(dataDir, m.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) != 1 || !loaded.Entries[0].Reverted {
		t.Fatalf("expected manifest entry marked Reverted=true, got %+v", loaded.Entries)
	}
	if err := Rollback([]string{"--run", m.RunID, "--data-dir", dataDir}); err != nil {
		t.Fatalf("rollback should skip reverted entry cleanly, got err=%v", err)
	}
}
