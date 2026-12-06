package sshconf

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEffective_UsesDefaultWhenUnset(t *testing.T) {
	dir := t.TempDir()
	main := writeFile(t, dir, "sshd_config", "Port 22\n")
	cfg, err := Parse(main)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective("PermitEmptyPasswords")
	if !eff.Known || !eff.IsDefault {
		t.Fatalf("expected known default, got %+v", eff)
	}
	if eff.Value != "no" {
		t.Fatalf("expected default 'no', got %q", eff.Value)
	}
}

func TestEffective_ExplicitOverridesDefault(t *testing.T) {
	dir := t.TempDir()
	main := writeFile(t, dir, "sshd_config", "PermitRootLogin yes\n")
	cfg, err := Parse(main)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective("PermitRootLogin")
	if eff.IsDefault {
		t.Fatal("expected explicit value, got default")
	}
	if eff.Value != "yes" {
		t.Fatalf("got %q", eff.Value)
	}
}

func TestEffective_FollowsIncludeQuotedSpacesAndSkipsDirs(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "my conf/99-custom.conf", "PermitRootLogin no\n")
	// Also create a subdirectory matched by wildcard to ensure dirs are skipped cleanly.
	if err := os.MkdirAll(filepath.Join(dir, "my conf", "subdir.conf"), 0755); err != nil {
		t.Fatal(err)
	}
	incGlob := `"` + filepath.Join(dir, "my conf", "*.conf") + `"`
	main := writeFile(t, dir, "sshd_config", "Include "+incGlob+"\nPort 22\n")
	cfg, err := Parse(main)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective("PermitRootLogin")
	if eff.Value != "no" || eff.IsDefault {
		t.Fatalf("expected value from included file with spaces, got %+v", eff)
	}
	if eff.Source == nil || filepath.Base(eff.Source.File) != "99-custom.conf" {
		t.Fatalf("expected source to be the included file, got %+v", eff.Source)
	}
}

func TestEffective_FirstOccurrenceWins(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "sshd_config.d/99-custom.conf", "PermitRootLogin no\n")
	main := writeFile(t, dir, "sshd_config",
		"Include "+filepath.Join(dir, "sshd_config.d", "*.conf")+"\nPermitRootLogin yes\n")
	cfg, err := Parse(main)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective("PermitRootLogin")
	if eff.Value != "no" {
		t.Fatalf("expected the included (first-read) value 'no' to win, got %q from %v", eff.Value, eff.Source)
	}
}

func TestEffective_IgnoresCommentsAndMatchBlocks(t *testing.T) {
	dir := t.TempDir()
	main := writeFile(t, dir, "sshd_config", `
# PermitRootLogin no
Match User deploy
    PermitRootLogin yes
`)
	cfg, err := Parse(main)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective("PermitRootLogin")
	if !eff.IsDefault {
		t.Fatalf("expected default (comment and Match-scoped line should both be ignored), got %+v", eff)
	}
	if line, ok := cfg.FirstMatch[main]; !ok || line != 2 {
		t.Fatalf("expected FirstMatch line 2, got %d (ok=%v)", line, ok)
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"YES":              "yes",
		"  no  ":           "no",
		"true":             "yes",
		"false":            "no",
		"without-password": "prohibit-password",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseNumber(t *testing.T) {
	cases := map[string]int{
		"0":     0,
		"90":    90,
		"2m":    120,
		"1h":    3600,
		"1h30m": 5400,
		"2m10s": 130,
		"1d":    86400,
	}
	for in, want := range cases {
		got, ok := ParseNumber(in)
		if !ok || got != want {
			t.Errorf("ParseNumber(%q) = %d,%v want %d", in, got, ok, want)
		}
	}
	for _, bad := range []string{"garbage", "-1", "-5m", "+4", "1h30", "1x"} {
		if _, ok := ParseNumber(bad); ok {
			t.Errorf("expected ParseNumber(%q) to reject invalid input", bad)
		}
	}
}
