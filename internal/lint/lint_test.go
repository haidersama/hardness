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

func TestLint_RejectsBadClassificationIDs(t *testing.T) {
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(id, classification string) {
		t.Helper()
		body := `
id: ` + id + `
info:
  name: classification test
  author: tester
  description: checks hosts
  severity: low
  remediation: add localhost
  references: ["Ref 1"]
  classification:
` + classification + `
detect:
  type: file-grep
  path: /etc/hosts
  pattern: 'localhost'
  pass_message: ok
  fail_message: bad
examples:
  - name: pass
    content: "127.0.0.1 localhost\n"
    expect: pass
  - name: fail
    content: "nothing\n"
    expect: fail
`
		if err := os.WriteFile(filepath.Join(auditDir, id+".yaml"), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("good", "    cwe: [\"CWE-732\"]\n    cis-ubuntu-24.04: [\"5.1.20\"]\n    my-policy: [\"anything\"]")
	write("bad-cwe", "    cwe: [\"732\"]")
	write("missing-control", "    cis-ubuntu-24.04: [\"5.1.999\"]")
	write("not-a-number", "    cis-debian-12: [\"five\"]")

	set, err := rules.LoadTemplates([]string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep := Set(set)
	joined := strings.Join(errStrings(rep), "\n")
	for _, want := range []string{
		`bad-cwe`, `is not of the form CWE-<number>`,
		`missing-control`, `does not exist in CIS Ubuntu Linux 24.04 LTS Benchmark v`,
		`not-a-number`, `is not a control number`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected lint errors to mention %q, got:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "good (") || strings.Contains(joined, "my-policy") {
		t.Errorf("a template with valid or custom classification must not be flagged:\n%s", joined)
	}
}

func errStrings(rep Report) []string {
	out := make([]string, 0, len(rep.Errors))
	for _, e := range rep.Errors {
		out = append(out, e.String())
	}
	return out
}
