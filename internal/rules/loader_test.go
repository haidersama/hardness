package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/haidersama/hardness/internal/sshconf"
)

func writeRule(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad_BuiltinTemplatesAreValidAndCategorized(t *testing.T) {
	set, err := Load(nil)
	if err != nil {
		t.Fatalf("built-in templates failed to load: %v", err)
	}
	all := set.All()
	if len(all) == 0 {
		t.Fatal("expected at least one built-in template")
	}

	auditCount := len(set.FilterWithOptions(FilterOptions{Category: CategoryAudit}))
	fixCount := len(set.FilterWithOptions(FilterOptions{Category: CategoryFix}))
	if auditCount == 0 {
		t.Fatal("expected at least one built-in audit template under templates/audit")
	}
	if fixCount == 0 {
		t.Fatal("expected at least one built-in fix template under templates/fix")
	}
	if auditCount+fixCount != len(all) {
		t.Fatalf("expected all templates to be categorized as audit or fix (%d+%d != %d)", auditCount, fixCount, len(all))
	}
}

func TestLoad_RejectsFixWithoutRollback(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "bad.yaml", `
id: no-rollback
info:
  name: dangerous
  severity: low
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'x'
fix:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_line: 'y'
`)
	if _, err := Load([]string{dir}); err == nil {
		t.Fatal("expected an error for a template with fix but no rollback")
	}
}

func TestLoad_RejectsFixInsideAuditFolder(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, filepath.Join("audit", "misplaced.yaml"), `
id: fix-in-audit
info:
  name: misplaced
  severity: low
detect:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_line: 'y'
fix:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_line: 'y'
rollback:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_line: 'y'
`)
	if _, err := LoadTemplates([]string{dir}, nil); err == nil {
		t.Fatal("expected error when a template inside audit/ defines fix/rollback")
	}
}

func TestLoad_RejectsAuditOnlyInsideFixFolder(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, filepath.Join("fix", "missing-fix.yaml"), `
id: audit-in-fix
info:
  name: misplaced
  severity: low
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'x'
`)
	if _, err := LoadTemplates([]string{dir}, nil); err == nil {
		t.Fatal("expected error when a template inside fix/ has no fix action")
	}
}

func TestLoad_RejectsDuplicateID(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "dup.yaml", `
id: ssh-root-login-disabled
info:
  name: duplicate of a built-in
  severity: low
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'x'
`)
	if _, err := Load([]string{dir}); err == nil {
		t.Fatal("expected an error for a template ID colliding with a built-in")
	}
}

func TestLoad_RejectsInvalidSeverity(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "bad-sev.yaml", `
id: bad-severity
info:
  name: x
  severity: super-duper-critical
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'x'
`)
	if _, err := Load([]string{dir}); err == nil {
		t.Fatal("expected an error for an invalid severity")
	}
}

func TestLoadTemplates_SingleFileTargetsOnlyThatTemplate(t *testing.T) {
	dir := t.TempDir()
	file := writeRule(t, dir, filepath.Join("audit", "only-me.yaml"), `
id: only-me
info:
  name: single template
  author: tester
  severity: info
  remediation: none needed
  classification:
    cwe: ["CWE-200"]
  tags: [custom]
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'localhost'
`)
	set, err := LoadTemplates([]string{file}, nil)
	if err != nil {
		t.Fatalf("failed loading single template file: %v", err)
	}
	all := set.All()
	if len(all) != 1 {
		t.Fatalf("expected exactly 1 template with -t, got %d", len(all))
	}
	if all[0].ID != "only-me" || all[0].Category != CategoryAudit || all[0].Info.Author != "tester" {
		t.Fatalf("unexpected loaded template: %+v", all[0])
	}

	// Single-file -t outside templates/ must not fail if an ancestor dir is named "audit".
	fixInAuditAncestor := writeRule(t, dir, filepath.Join("audit", "standalone-fix.yaml"), `
id: standalone-fix
info:
  name: standalone fix
  severity: low
detect:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_line: 'y'
fix:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_line: 'y'
rollback:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_line: 'y'
`)
	if _, err := LoadTemplates([]string{fixInAuditAncestor}, nil); err != nil {
		t.Fatalf("single-file -t should ignore ancestor folder names outside templates/: %v", err)
	}
}

func TestSet_FilterByTagAndSeverity(t *testing.T) {
	set, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshRules := set.Filter([]string{"ssh"}, "", nil)
	if len(sshRules) == 0 {
		t.Fatal("expected at least one template tagged 'ssh'")
	}
	for _, r := range sshRules {
		if !r.HasTag("ssh") {
			t.Fatalf("template %s returned by tag filter but lacks the tag", r.ID)
		}
	}

	// Exclude high-risk templates (Nuclei -etags style).
	noHighRisk := set.FilterWithOptions(FilterOptions{
		Tags:        []string{"ssh"},
		ExcludeTags: []string{"high-risk"},
	})
	for _, r := range noHighRisk {
		if r.HasTag("high-risk") {
			t.Fatalf("template %s should have been excluded by ExcludeTags", r.ID)
		}
	}

	// Exact severity list (-s critical,high).
	exact := set.FilterWithOptions(FilterOptions{
		Severities: []Severity{SeverityCritical, SeverityHigh},
	})
	if len(exact) == 0 {
		t.Fatal("expected critical/high templates")
	}
	for _, r := range exact {
		if r.Info.Severity != SeverityCritical && r.Info.Severity != SeverityHigh {
			t.Fatalf("severity list filter returned %s (%s)", r.ID, r.Info.Severity)
		}
	}

	critical := set.Filter(nil, SeverityCritical, nil)
	for _, r := range critical {
		if r.Info.Severity != SeverityCritical {
			t.Fatalf("severity-min=critical returned non-critical template %s (%s)", r.ID, r.Info.Severity)
		}
	}
}

func TestSet_CommunityTemplatesAreTrustTagged(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "extra.yaml", `
id: my-custom-check
info:
  name: custom
  severity: info
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'x'
`)
	set, err := Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	r, ok := set.Get("my-custom-check")
	if !ok {
		t.Fatal("expected custom template to be loaded")
	}
	if r.Trust != TrustCommunity {
		t.Fatalf("expected TrustCommunity, got %s", r.Trust)
	}
	builtin, _ := set.Get("ssh-root-login-disabled")
	if builtin.Trust != TrustBuiltin {
		t.Fatalf("expected TrustBuiltin for a shipped template, got %s", builtin.Trust)
	}
}

func TestLoad_RejectsUnknownTopLevelAndTypoParam(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "unknown-top.yaml", `
id: unknown-top
bogus_key: 123
info:
  name: test
  severity: low
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'x'
`)
	if _, err := LoadTemplates([]string{filepath.Join(dir, "unknown-top.yaml")}, nil); err == nil {
		t.Fatal("expected strict decoder to reject unknown top-level key")
	}

	writeRule(t, dir, "typo-param.yaml", `
id: typo-param
info:
  name: typo param
  severity: low
detect:
  type: file-set-line
  path: /etc/hosts
  match_pattern: 'x'
  desired_lin: 'y'
`)
	_, err := LoadTemplates([]string{filepath.Join(dir, "typo-param.yaml")}, nil)
	if err == nil || !strings.Contains(err.Error(), "desired_line") {
		t.Fatalf("expected typo error suggesting desired_line, got %v", err)
	}
}

// An ssh-directive template whose keyword has no recorded OpenSSH default
// reports ERROR ("unknown keyword") on every host where the key is unset, so
// every built-in ssh-directive keyword must be in sshconf.Defaults.
func TestLoad_BuiltinSSHDirectiveKeysHaveDefaults(t *testing.T) {
	set, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, r := range set.All() {
		if r.Detect.Type != "ssh-directive" {
			continue
		}
		key, _ := r.Detect.Params["key"].(string)
		if _, ok := sshconf.Defaults[strings.ToLower(key)]; !ok {
			t.Errorf("%s: ssh keyword %q has no entry in sshconf.Defaults", r.ID, key)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("expected built-in ssh-directive templates")
	}
}

func TestSet_FilterByStandard(t *testing.T) {
	set, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	all := len(set.All())

	ubuntu := set.FilterWithOptions(FilterOptions{Standards: []string{"CIS-Ubuntu-24.04"}}) // case-insensitive
	if len(ubuntu) == 0 || len(ubuntu) >= all {
		t.Fatalf("expected a non-empty strict subset for cis-ubuntu-24.04, got %d of %d", len(ubuntu), all)
	}
	for _, r := range ubuntu {
		if !r.MapsToStandard("cis-ubuntu-24.04") {
			t.Fatalf("%s returned for cis-ubuntu-24.04 but has no such classification", r.ID)
		}
	}

	// Several keys mean "any of them"; a key nothing maps to matches nothing.
	either := set.FilterWithOptions(FilterOptions{Standards: []string{"cis-ubuntu-24.04", "cis-debian-12"}})
	if len(either) < len(ubuntu) {
		t.Fatalf("union (%d) must not be smaller than one side (%d)", len(either), len(ubuntu))
	}
	if got := set.FilterWithOptions(FilterOptions{Standards: []string{"no-such-standard"}}); len(got) != 0 {
		t.Fatalf("unknown standard matched %d templates", len(got))
	}

	// An empty ID list does not count as a mapping.
	r := Rule{Info: Info{Classification: map[string][]string{"cis-ubuntu-24.04": {}}}}
	if r.MapsToStandard("cis-ubuntu-24.04") {
		t.Fatal("empty classification list must not count as a mapping")
	}
}
