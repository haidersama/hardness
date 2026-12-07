package lint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/haidersama/hardness/internal/rules"
)

func TestBuiltinTemplatesLint(t *testing.T) {
	set, err := rules.Load(nil)
	if err != nil {
		t.Fatalf("failed loading built-in templates: %v", err)
	}
	rep := Set(set)
	for _, e := range rep.Errors {
		t.Errorf("lint error: %s", e)
	}
	for _, w := range rep.Warnings {
		t.Errorf("strict lint warning: %s", w)
	}
	if rep.Failed(true) {
		t.Fatalf("built-in templates failed strict lint (%d errors, %d warnings)", len(rep.Errors), len(rep.Warnings))
	}
}

func TestLint_DetectsMissingExamplesIDMismatchAndFailingFixture(t *testing.T) {
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0755); err != nil {
		t.Fatal(err)
	}

	// Missing fail example + id != filename + missing remediation + missing author.
	bad := filepath.Join(auditDir, "wrong-name.yaml")
	err := os.WriteFile(bad, []byte(`
id: different-id
info:
  name: test
  description: checking something
  severity: low
  references: ["Ref 1"]
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'localhost'
examples:
  - name: passing only
    expect: pass
    content: "127.0.0.1 localhost\n"
`), 0644)
	if err != nil {
		t.Fatal(err)
	}

	set, err := rules.LoadTemplates([]string{bad}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep := Set(set)
	if !rep.Failed(false) {
		t.Fatal("expected lint errors")
	}

	joined := joinIssues(rep.Errors)
	for _, want := range []string{"does not match filename stem", "info.remediation", "fail example"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected lint errors to mention %q; got:\n%s", want, joined)
		}
	}
	if len(rep.Warnings) == 0 {
		t.Error("expected strict-mode warnings (classification, pass/fail_message, author)")
	}
}

func joinIssues(issues []Issue) string {
	var b strings.Builder
	for _, i := range issues {
		b.WriteString(i.String())
		b.WriteByte('\n')
	}
	return b.String()
}
