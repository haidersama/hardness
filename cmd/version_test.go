package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain keeps the CLI tests offline and independent of any templates
// installed on the developer's machine.
func TestMain(m *testing.M) {
	os.Setenv("HARDNESS_NO_UPDATE_CHECK", "1")
	dir, err := os.MkdirTemp("", "hardness-cmd-test-*")
	if err != nil {
		panic(err)
	}
	os.Setenv("HARDNESS_TEMPLATES_DIR", filepath.Join(dir, "templates"))
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestStatusLine(t *testing.T) {
	cases := []struct {
		current, latest  string
		failed, disabled bool
		want             string
	}{
		{"0.1.0", "0.1.0", false, false, "[INF] hardness version 0.1.0 (up to date)"},
		{"0.1.0", "0.2.0", false, false, "[WRN] hardness version 0.1.0 is outdated: 0.2.0 is available, HOW"},
		{"0.3.0", "0.2.0", false, false, "[INF] hardness version 0.3.0 (newer than the latest release, 0.2.0)"},
		{"0.1.0", "", true, false, "[INF] hardness version 0.1.0 (could not check for updates)"},
		{"0.1.0", "", false, true, "[INF] hardness version 0.1.0 (update check disabled)"},
		{"0.1.0", "", false, false, "[INF] hardness version 0.1.0 (no published release to compare with)"},
	}
	for _, c := range cases {
		if got := statusLine("hardness", c.current, c.latest, c.failed, c.disabled, false, "HOW"); got != c.want {
			t.Errorf("statusLine(%q, %q) =\n  %q\nwant\n  %q", c.current, c.latest, got, c.want)
		}
	}
}

func TestPrintVersionStatusDisabled(t *testing.T) {
	var buf bytes.Buffer
	printVersionStatus(&buf, false, false) // HARDNESS_NO_UPDATE_CHECK=1 from TestMain
	out := buf.String()
	for _, want := range []string{"hardness version " + toolVersion, "templates version ", "update check disabled"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(strings.TrimSpace(out), "\n"); n != 1 {
		t.Fatalf("expected exactly two lines, got:\n%s", out)
	}
}

func TestValidateTemplateDir(t *testing.T) {
	// The repository's own templates must validate as a downloadable set.
	n, err := validateTemplateDir(filepath.Join("..", "templates"))
	if err != nil {
		t.Fatalf("built-in templates failed download validation: %v", err)
	}
	if n < 100 {
		t.Fatalf("expected the full template set, got %d", n)
	}

	// A template using an action this binary doesn't have must be refused.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "audit", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	bad := `id: future-check
info:
  name: Future check
  author: hardness
  description: uses an action from a newer release
  severity: low
  remediation: upgrade
  references: ["n/a"]
  classification:
    cwe: ["CWE-1"]
  tags: [linux]
detect:
  type: service-state
  unit: sshd
`
	if err := os.WriteFile(filepath.Join(dir, "audit", "x", "future-check.yaml"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := validateTemplateDir(dir); err == nil {
		t.Fatal("expected a template with an unknown action to fail validation")
	}
}
