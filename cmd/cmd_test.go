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

	for _, flag := range []string{"--json", "-jsonl", "--sarif"} {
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
	for _, flag := range []string{"--json", "--sarif"} {
		if err := Audit([]string{"-t", skipTmpl, flag}); err != nil {
			t.Fatalf("Audit %s with SKIP only should exit 0, got %v", flag, err)
		}
	}
}

func TestAudit_SARIFCannotCombineWithJSON(t *testing.T) {
	for _, other := range []string{"--json", "--jsonl"} {
		err := Audit([]string{"--sarif", other})
		if err == nil || !strings.Contains(err.Error(), "--sarif cannot be combined") {
			t.Fatalf("--sarif %s: expected combination error, got %v", other, err)
		}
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

func TestFix_HighRiskRequiresExplicitFlag(t *testing.T) {
	dir := t.TempDir()
	safeTarget := filepath.Join(dir, "safe.conf")
	riskTarget := filepath.Join(dir, "risk.conf")
	if err := os.WriteFile(safeTarget, []byte("Safe old\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(riskTarget, []byte("Risk old\n"), 0644); err != nil {
		t.Fatal(err)
	}

	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	writeRule := func(name, id, target, key, tags string) {
		body := "id: " + id + "\n" +
			"info:\n" +
			"  name: " + id + "\n" +
			"  severity: medium\n" +
			"  tags: [" + tags + "]\n" +
			"detect:\n" +
			"  type: file-set-line\n" +
			"  path: " + target + "\n" +
			"  match_pattern: '^" + key + "\\b'\n" +
			"  desired_line: '" + key + " new'\n" +
			"fix:\n" +
			"  type: file-set-line\n" +
			"  path: " + target + "\n" +
			"  match_pattern: '^" + key + "\\b'\n" +
			"  desired_line: '" + key + " new'\n" +
			"rollback:\n" +
			"  type: file-set-line\n" +
			"  path: " + target + "\n" +
			"  match_pattern: '^" + key + "\\b'\n" +
			"  desired_line: '" + key + " new'\n"
		if err := os.WriteFile(filepath.Join(rulesDir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeRule("safe.yaml", "test-safe-fix", safeTarget, "Safe", "linux")
	writeRule("risk.yaml", "test-high-risk-fix", riskTarget, "Risk", "linux, high-risk")

	dataDir := filepath.Join(dir, "data")

	// --all --yes without --include-high-risk must fix safeTarget and leave riskTarget untouched.
	if err := Fix([]string{"-t", rulesDir, "--all", "--yes", "--no-banner", "--data-dir", dataDir}); err != nil {
		t.Fatalf("Fix --all --yes failed: %v", err)
	}
	gotSafe, _ := os.ReadFile(safeTarget)
	if !strings.Contains(string(gotSafe), "Safe new") {
		t.Fatalf("expected safe rule to be applied, got %q", gotSafe)
	}
	gotRisk, _ := os.ReadFile(riskTarget)
	if string(gotRisk) != "Risk old\n" {
		t.Fatalf("high-risk rule must NOT be applied without --include-high-risk, got %q", gotRisk)
	}

	// Even targeted --id --yes without --include-high-risk must keep riskTarget untouched.
	if err := Fix([]string{"-t", rulesDir, "--id", "test-high-risk-fix", "--yes", "--no-banner", "--data-dir", dataDir}); err != nil {
		t.Fatalf("Fix --id without --include-high-risk failed: %v", err)
	}
	gotRisk, _ = os.ReadFile(riskTarget)
	if string(gotRisk) != "Risk old\n" {
		t.Fatalf("high-risk rule via --id --yes must NOT apply without --include-high-risk, got %q", gotRisk)
	}

	// Passing --include-high-risk applies riskTarget and rollback restores it.
	if err := Fix([]string{"-t", rulesDir, "--all", "--yes", "--include-high-risk", "--no-banner", "--data-dir", dataDir}); err != nil {
		t.Fatalf("Fix --all --yes --include-high-risk failed: %v", err)
	}
	gotRisk, _ = os.ReadFile(riskTarget)
	if !strings.Contains(string(gotRisk), "Risk new") {
		t.Fatalf("expected high-risk rule to apply with --include-high-risk, got %q", gotRisk)
	}
	if err := Rollback([]string{"--last", "--data-dir", dataDir}); err != nil {
		t.Fatalf("rollback of high-risk run failed: %v", err)
	}
	gotRisk, _ = os.ReadFile(riskTarget)
	if string(gotRisk) != "Risk old\n" {
		t.Fatalf("expected riskTarget restored after rollback, got %q", gotRisk)
	}
}

func TestAudit_HTMLReport(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "conf")
	os.WriteFile(target, []byte("wrong\n"), 0644)

	tmpl := filepath.Join(dir, "fail.yaml")
	os.WriteFile(tmpl, []byte(`
id: fail-html
info:
  name: failing html check
  severity: high
  remediation: put the expected value in the file
detect:
  type: file-grep
  path: `+target+`
  pattern: 'expected'
`), 0644)

	out := filepath.Join(dir, "report.html")
	// A stale file at the target must be replaced, and a failing check must
	// still exit 1 even though the report was written.
	os.WriteFile(out, []byte("old"), 0644)
	err := Audit([]string{"-t", tmpl, "--no-update-check", "--silent", "--html", out})
	var exitErr ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("Audit --html with a failing check expected ExitError{1}, got %v", err)
	}

	data, readErr := os.ReadFile(out)
	if readErr != nil {
		t.Fatalf("report not written: %v", readErr)
	}
	html := string(data)
	for _, want := range []string{"<!DOCTYPE html>", "fail-html", "failing html check", "put the expected value in the file"} {
		if !strings.Contains(html, want) {
			t.Errorf("report missing %q", want)
		}
	}
	if info, _ := os.Stat(out); info != nil && info.Mode().Perm() != 0600 {
		t.Errorf("report mode = %v, want 0600", info.Mode().Perm())
	}

	// No temp files may be left next to the report.
	left, _ := filepath.Glob(filepath.Join(dir, ".hardness-report-*"))
	if len(left) != 0 {
		t.Errorf("leftover temp files: %v", left)
	}

	// An unwritable destination is reported as an error, not swallowed.
	bad := filepath.Join(dir, "no-such-dir", "report.html")
	if err := Audit([]string{"-t", tmpl, "--no-update-check", "--silent", "--html", bad}); err == nil ||
		errors.As(err, &exitErr) {
		t.Fatalf("expected a write error for an unwritable path, got %v", err)
	}
}

func TestAudit_StandardFilterAndUnknownStandardHint(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "conf")
	os.WriteFile(target, []byte("wrong\n"), 0644)
	write := func(id, classification string) string {
		p := filepath.Join(dir, id+".yaml")
		os.WriteFile(p, []byte(`
id: `+id+`
info:
  name: `+id+`
  severity: low
  classification:
`+classification+`
detect:
  type: file-grep
  path: `+target+`
  pattern: 'expected'
`), 0644)
		return p
	}
	mapped := write("mapped", `    cis-ubuntu-24.04: ["5.1.20"]`)
	unmapped := write("unmapped", `    cwe: ["CWE-1"]`)

	// Only the mapped template runs, and it fails -> exit 1.
	err := Audit([]string{"-t", mapped + "," + unmapped, "--standard", "cis-ubuntu-24.04", "--no-update-check", "--no-banner", "--silent"})
	var exitErr ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected ExitError{1} from the failing mapped template, got %v", err)
	}

	// Filtering on a standard that only the failing template lacks must leave nothing to fail.
	err = Audit([]string{"-t", unmapped, "--standard", "cis-ubuntu-24.04", "--no-update-check", "--no-banner", "--silent"})
	if err == nil || !strings.Contains(err.Error(), "no templates matched") || !strings.Contains(err.Error(), "cis-ubuntu-24.04") {
		t.Fatalf("expected a no-match error that lists the built-in standards, got %v", err)
	}
}

// waiverFixture writes a failing, fixable template and returns its path, the
// file it fixes, and a function that writes a policy waiving it until expires.
func waiverFixture(t *testing.T) (tmpl, target string, writePolicy func(expires string) string) {
	t.Helper()
	dir := t.TempDir()
	target = filepath.Join(dir, "conf")
	if err := os.WriteFile(target, []byte("Key old\n"), 0644); err != nil {
		t.Fatal(err)
	}
	spec := `
  type: file-set-line
  path: ` + target + `
  match_pattern: '^Key\b'
  desired_line: 'Key new'
`
	tmpl = filepath.Join(dir, "waive-me.yaml")
	if err := os.WriteFile(tmpl, []byte(`
id: waive-me
info:
  name: waive me
  severity: high
detect:`+spec+`fix:`+spec+`rollback:`+spec), 0644); err != nil {
		t.Fatal(err)
	}
	writePolicy = func(expires string) string {
		p := filepath.Join(dir, "policy.yaml")
		body := "version: 1\nwaivers:\n  - id: waive-me\n    reason: kept on purpose for the legacy tool\n    approved_by: haider\n    expires: " + expires + "\n"
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return tmpl, target, writePolicy
}

func TestAudit_PolicyWaiverTurnsFailureIntoWaived(t *testing.T) {
	tmpl, _, writePolicy := waiverFixture(t)
	base := []string{"-t", tmpl, "--no-update-check", "--no-banner"}

	// No policy: the failing check fails the run.
	var exitErr ExitError
	if err := Audit(append(base, "--json")); !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("without a waiver the audit must exit 1, got %v", err)
	}
	// A waiver in force: same check, run passes.
	future := time.Now().AddDate(0, 6, 0).Format("2006-01-02")
	pol := writePolicy(future)
	for _, flag := range []string{"--json", "--sarif", ""} {
		args := append(append([]string{}, base...), "--policy", pol)
		if flag != "" {
			args = append(args, flag)
		}
		if err := Audit(args); err != nil {
			t.Fatalf("with an active waiver (%q) the audit must exit 0, got %v", flag, err)
		}
	}
	// A lapsed waiver: the check fails again.
	past := time.Now().AddDate(0, -1, 0).Format("2006-01-02")
	pol = writePolicy(past)
	if err := Audit(append(base, "--policy", pol, "--json")); !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("an expired waiver must not hide the failure, got %v", err)
	}
}

func TestPolicy_ErrorsAreReported(t *testing.T) {
	tmpl, _, writePolicy := waiverFixture(t)
	if err := Audit([]string{"-t", tmpl, "--no-update-check", "--policy", "/nonexistent/policy.yaml"}); err == nil || !strings.Contains(err.Error(), "policy") {
		t.Fatalf("a missing policy file must be an error, got %v", err)
	}
	pol := writePolicy("2099-01-01")
	if err := os.Chmod(pol, 0666); err != nil {
		t.Fatal(err)
	}
	if err := Audit([]string{"-t", tmpl, "--no-update-check", "--policy", pol}); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("a group/world-writable policy must be refused, got %v", err)
	}
}

func TestFix_SkipsWaivedTemplateUntilWaiverExpires(t *testing.T) {
	tmpl, target, writePolicy := waiverFixture(t)
	dataDir := filepath.Join(filepath.Dir(target), "data")
	future := time.Now().AddDate(0, 6, 0).Format("2006-01-02")

	if err := Fix([]string{"-t", tmpl, "--yes", "--no-banner", "--no-update-check", "--data-dir", dataDir, "--policy", writePolicy(future)}); err != nil {
		t.Fatalf("fix with a waiver: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "Key old\n" {
		t.Fatalf("a waived template must not be fixed, file is now %q", got)
	}

	past := time.Now().AddDate(0, -1, 0).Format("2006-01-02")
	if err := Fix([]string{"-t", tmpl, "--yes", "--no-banner", "--no-update-check", "--data-dir", dataDir, "--policy", writePolicy(past)}); err != nil {
		t.Fatalf("fix with an expired waiver: %v", err)
	}
	if got, _ := os.ReadFile(target); !strings.Contains(string(got), "Key new") {
		t.Fatalf("once the waiver has expired the fix must apply, file is %q", got)
	}
}
