package actions

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSSHDirective_AbsentUsesDefault_NoFalsePositive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	os.WriteFile(path, []byte("Port 22\n"), 0644)

	// PermitEmptyPasswords defaults to "no" in OpenSSH. This is exactly
	// the false positive the original file-grep-based check produced.
	p := Params{"key": "PermitEmptyPasswords", "desired": "no", "config_path": path}
	res := sshDirectiveDetect(p)
	if res.Status != StatusPass {
		t.Fatalf("expected PASS via default, got %s: %s", res.Status, res.Message)
	}
}

func stubSSHDValidator(t *testing.T, fn func(string) error) {
	t.Helper()
	orig := validateSSHDConfig
	validateSSHDConfig = fn
	t.Cleanup(func() { validateSSHDConfig = orig })
}

func TestSSHDirective_FixAcrossIncludedFile(t *testing.T) {
	stubSSHDValidator(t, func(string) error { return nil })
	dir := t.TempDir()
	dropinDir := filepath.Join(dir, "sshd_config.d")
	os.MkdirAll(dropinDir, 0755)
	dropin := filepath.Join(dropinDir, "99-custom.conf")
	os.WriteFile(dropin, []byte("PermitRootLogin yes\n"), 0644)

	main := filepath.Join(dir, "sshd_config")
	os.WriteFile(main, []byte("Include "+dropinDir+"/*.conf\nPort 22\n"), 0644)

	p := Params{"key": "PermitRootLogin", "desired": "no", "config_path": main}

	if s := sshDirectiveDetect(p).Status; s != StatusFail {
		t.Fatalf("expected FAIL before fix, got %s", s)
	}

	res := sshDirectiveFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected a change with backup, got %+v", res)
	}

	// The conflicting line in the drop-in must be disabled, not deleted.
	got, _ := os.ReadFile(dropin)
	if string(got) != "# PermitRootLogin yes  # disabled by hardness\n" {
		t.Fatalf("drop-in not handled as expected: %q", got)
	}
	// The main file gets the new, winning directive appended.
	gotMain, _ := os.ReadFile(main)
	wantMain := "Include " + dropinDir + "/*.conf\nPort 22\nPermitRootLogin no\n"
	if string(gotMain) != wantMain {
		t.Fatalf("main file = %q, want %q", gotMain, wantMain)
	}

	if s := sshDirectiveDetect(p).Status; s != StatusPass {
		t.Fatalf("expected PASS after fix, got %s", s)
	}

	// Rollback restores both files exactly.
	if err := sshDirectiveRollback(p, *res.Backup, false); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	gotDropin, _ := os.ReadFile(dropin)
	if string(gotDropin) != "PermitRootLogin yes\n" {
		t.Fatalf("drop-in not restored: %q", gotDropin)
	}
	gotMain2, _ := os.ReadFile(main)
	if string(gotMain2) != "Include "+dropinDir+"/*.conf\nPort 22\n" {
		t.Fatalf("main file not restored: %q", gotMain2)
	}
}

func TestSSHDirective_AlreadyCompliantIsNoOp(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	os.WriteFile(main, []byte("PermitRootLogin no\n"), 0644)
	p := Params{"key": "PermitRootLogin", "desired": "no", "config_path": main}

	res := sshDirectiveFix(p, false)
	if res.Changed {
		t.Fatalf("expected no-op fix, got Changed=true: %s", res.Message)
	}
	if res.Backup != nil {
		t.Fatal("a no-op fix must not produce a backup")
	}
}

func TestSSHDirective_MatchBlockIgnored(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	os.WriteFile(main, []byte("Match User deploy\n    PermitRootLogin yes\n"), 0644)
	p := Params{"key": "PermitRootLogin", "desired": "no", "config_path": main}

	// The only occurrence is inside a Match block, so the global effective
	// value should fall back to the default (prohibit-password), which is
	// not "no" in this test's OpenSSH default table... so it should FAIL,
	// but NOT because of the Match-scoped line specifically.
	res := sshDirectiveDetect(p)
	if res.Status != StatusFail {
		t.Fatalf("expected FAIL from default value, got %s: %s", res.Status, res.Message)
	}
	if res.Message == "" {
		t.Fatal("expected a message")
	}
}

func TestSSHDirective_ComparisonOperators(t *testing.T) {
	stubSSHDValidator(t, func(string) error { return nil })
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")

	// MaxAuthTries 3 with le 4 -> PASS, fix is no-op without backup.
	os.WriteFile(main, []byte("MaxAuthTries 3\n"), 0644)
	p := Params{"key": "MaxAuthTries", "op": "le", "desired": "4", "fix_value": "4", "config_path": main}
	if res := sshDirectiveDetect(p); res.Status != StatusPass {
		t.Fatalf("MaxAuthTries 3 with le 4 should PASS, got %+v", res)
	}
	if res := sshDirectiveFix(p, false); res.Changed || res.Backup != nil {
		t.Fatalf("MaxAuthTries 3 fix must be no-op, got %+v", res)
	}

	// Default MaxAuthTries (6) -> FAIL le 4, fix writes MaxAuthTries 4.
	os.WriteFile(main, []byte("Port 22\n"), 0644)
	if res := sshDirectiveDetect(p); res.Status != StatusFail {
		t.Fatalf("default MaxAuthTries 6 should FAIL le 4, got %+v", res)
	}
	res := sshDirectiveFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected fix to write MaxAuthTries 4, got %+v", res)
	}
	got, _ := os.ReadFile(main)
	if string(got) != "Port 22\nMaxAuthTries 4\n" {
		t.Fatalf("unexpected fixed sshd_config: %q", got)
	}

	// ClientAliveInterval 120 (and 2m) with between 1..900 -> PASS.
	pAlive := Params{"key": "ClientAliveInterval", "op": "between", "desired": "1..900", "fix_value": "300", "config_path": main}
	os.WriteFile(main, []byte("ClientAliveInterval 120\n"), 0644)
	if res := sshDirectiveDetect(pAlive); res.Status != StatusPass {
		t.Fatalf("120 with between 1..900 should PASS, got %+v", res)
	}
	os.WriteFile(main, []byte("ClientAliveInterval 2m\n"), 0644)
	if res := sshDirectiveDetect(pAlive); res.Status != StatusPass {
		t.Fatalf("2m (120s) with between 1..900 should PASS, got %+v", res)
	}

	// 0 or unset -> FAIL, fix sets 300.
	os.WriteFile(main, []byte("ClientAliveInterval 0\n"), 0644)
	if res := sshDirectiveDetect(pAlive); res.Status != StatusFail {
		t.Fatalf("0 with between 1..900 should FAIL, got %+v", res)
	}
	os.WriteFile(main, []byte("Port 22\n"), 0644)
	if res := sshDirectiveDetect(pAlive); res.Status != StatusFail {
		t.Fatalf("unset ClientAliveInterval should FAIL, got %+v", res)
	}

	// Missing sshd_config defaults to StatusSkip.
	missing := filepath.Join(dir, "no-such-sshd_config")
	if res := sshDirectiveDetect(Params{"key": "PermitRootLogin", "desired": "no", "config_path": missing}); res.Status != StatusSkip {
		t.Fatalf("missing sshd_config should default to StatusSkip, got %+v", res)
	}
}

func TestSSHDirective_RollsBackWhenSSHDValidationFails(t *testing.T) {
	stubSSHDValidator(t, func(string) error { return os.ErrInvalid })

	dir := t.TempDir()
	dropinDir := filepath.Join(dir, "sshd_config.d")
	os.MkdirAll(dropinDir, 0755)
	dropin := filepath.Join(dropinDir, "10.conf")
	origDropin := "PermitRootLogin yes\n"
	os.WriteFile(dropin, []byte(origDropin), 0644)

	main := filepath.Join(dir, "sshd_config")
	origMain := "Include " + dropinDir + "/*.conf\n"
	os.WriteFile(main, []byte(origMain), 0644)

	p := Params{"key": "PermitRootLogin", "desired": "no", "config_path": main}
	res := sshDirectiveFix(p, false)
	if res.Changed || res.Backup != nil {
		t.Fatalf("failed sshd -t must revert and report Changed=false, got %+v", res)
	}
	gotDropin, _ := os.ReadFile(dropin)
	gotMain, _ := os.ReadFile(main)
	if string(gotDropin) != origDropin || string(gotMain) != origMain {
		t.Fatalf("files were not restored byte-for-byte after sshd -t failure: dropin=%q main=%q", gotDropin, gotMain)
	}
}

func TestSSHDirective_InsertsBeforeMatchBlock(t *testing.T) {
	stubSSHDValidator(t, func(string) error { return nil })

	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	orig := "Port 22\nPermitRootLogin yes\nMatch User deploy\n    AllowTcpForwarding yes\n"
	os.WriteFile(main, []byte(orig), 0644)

	p := Params{"key": "PermitRootLogin", "desired": "no", "config_path": main}
	res := sshDirectiveFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected fix to succeed, got %+v", res)
	}

	got, _ := os.ReadFile(main)
	want := "Port 22\n# PermitRootLogin yes  # disabled by hardness\nPermitRootLogin no\nMatch User deploy\n    AllowTcpForwarding yes\n"
	if string(got) != want {
		t.Fatalf("expected PermitRootLogin no before Match block;\ngot:\n%s\nwant:\n%s", got, want)
	}

	// Global Detect MUST now pass (because it was inserted before Match, not after!).
	if det := sshDirectiveDetect(p); det.Status != StatusPass {
		t.Fatalf("expected PASS after inserting before Match, got %+v", det)
	}

	if err := sshDirectiveRollback(p, *res.Backup, false); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(main)
	if string(restored) != orig {
		t.Fatalf("expected exact original restore, got %q", restored)
	}
}
