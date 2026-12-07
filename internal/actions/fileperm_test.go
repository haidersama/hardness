package actions

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestFilePermission_DetectFixRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod 0640/0666 bits require Unix")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	os.WriteFile(path, []byte("x"), 0644)
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}

	p := Params{"path": path, "mode": "0640"}
	if s := filePermDetect(p).Status; s != StatusFail {
		t.Fatalf("expected FAIL, got %s", s)
	}

	res := filePermFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected change+backup, got %+v", res)
	}
	_, _, gotMode, _ := statOwnerGroup(path)
	if gotMode != 0640 {
		t.Fatalf("mode not applied: got %04o", gotMode)
	}
	if s := filePermDetect(p).Status; s != StatusPass {
		t.Fatal("expected PASS after fix")
	}

	if err := filePermRollback(p, *res.Backup, false); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	_, _, restMode, _ := statOwnerGroup(path)
	if restMode != 0666 {
		t.Fatalf("rollback did not restore original mode: got %04o", restMode)
	}
}

func TestFilePermission_RequiresAtLeastOneField(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	os.WriteFile(path, []byte("x"), 0644)
	p := Params{"path": path}
	if res := filePermDetect(p); res.Status != StatusError {
		t.Fatalf("expected error status when no mode/owner/group given, got %s", res.Status)
	}
}

func TestFilePermission_DryRunTouchesNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	os.WriteFile(path, []byte("x"), 0644)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	p := Params{"path": path, "mode": "0444"}
	filePermFix(p, true)
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode() != before.Mode() {
		t.Fatalf("dry-run modified the file mode: before=%o after=%o", before.Mode(), after.Mode())
	}
}

func TestFilePermission_MaxModeNeverLoosens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits require Unix")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "shadow")
	os.WriteFile(path, []byte("x"), 0644)

	// 0000 is stricter than 0640: must PASS and fix must be a no-op.
	os.Chmod(path, 0000)
	p := Params{"path": path, "max_mode": "0640"}
	if res := filePermDetect(p); res.Status != StatusPass {
		t.Fatalf("0000 with max_mode 0640 should PASS, got %+v", res)
	}
	if res := filePermFix(p, false); res.Changed || !res.NoOp || res.Backup != nil {
		t.Fatalf("0000 fix must be a NoOp, got %+v", res)
	}
	if _, _, m, _ := statOwnerGroup(path); m != 0000 {
		t.Fatalf("0000 mode was altered to %04o", m)
	}

	// 0666 -> clears bits outside 0640 -> 0640; rollback restores 0666.
	os.Chmod(path, 0666)
	if res := filePermDetect(p); res.Status != StatusFail {
		t.Fatalf("0666 with max_mode 0640 should FAIL, got %+v", res)
	}
	res := filePermFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected fix change+backup, got %+v", res)
	}
	if _, _, m, _ := statOwnerGroup(path); m != 0640 {
		t.Fatalf("expected 0640, got %04o", m)
	}
	if err := filePermRollback(p, *res.Backup, false); err != nil {
		t.Fatal(err)
	}
	if _, _, m, _ := statOwnerGroup(path); m != 0666 {
		t.Fatalf("expected rollback to 0666, got %04o", m)
	}

	// 0750 -> clears owner-exec (0100) and group-exec (0010) -> 0640.
	os.Chmod(path, 0750)
	res = filePermFix(p, false)
	if !res.Changed {
		t.Fatalf("expected 0750 fix to change mode, got %+v", res)
	}
	if _, _, m, _ := statOwnerGroup(path); m != 0640 {
		t.Fatalf("expected 0750 & 0640 == 0640, got %04o", m)
	}
}

func TestFilePermission_RejectsSymlinkDetectsSpecialBitsAndTamperRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinks/SUID bits require Unix")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	os.WriteFile(target, []byte("x"), 0640)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	// Symlink must fail with StatusError instead of inspecting 0777 and modifying target.
	if res := filePermDetect(Params{"path": link, "max_mode": "0640"}); res.Status != StatusError || !strings.Contains(res.Message, "symlink") {
		t.Fatalf("expected symlink error, got %+v", res)
	}

	// SUID/SGID/sticky bit (04640) must FAIL max_mode: 0640, and fix clears 04000.
	if err := os.Chmod(target, toGoFileMode(04640)); err != nil {
		t.Fatal(err)
	}
	p := Params{"path": target, "max_mode": "0640"}
	if res := filePermDetect(p); res.Status != StatusFail {
		t.Fatalf("SUID 04640 must FAIL max_mode 0640, got %+v", res)
	}
	res := filePermFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected SUID bit fix, got %+v", res)
	}
	if _, _, m, _ := statOwnerGroup(target); m != 0640 {
		t.Fatalf("expected 0640 after clearing SUID, got %04o", m)
	}

	// Tamper after fix must refuse rollback unless force=true.
	os.Chmod(target, 0600)
	if err := filePermRollback(p, *res.Backup, false); err == nil {
		t.Fatal("expected rollback refusal after external chmod")
	}
	if err := filePermRollback(p, *res.Backup, true); err != nil {
		t.Fatalf("expected forced rollback to succeed, got %v", err)
	}
	if _, _, m, _ := statOwnerGroup(target); m != 04640 {
		t.Fatalf("expected forced rollback to restore 04640, got %04o", m)
	}
}

func TestFilePermission_GroupListAndIfMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	os.WriteFile(path, []byte("x"), 0640)
	_, curGID, _, err := statOwnerGroup(path)
	if err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		// First entry does not exist; second matches current group GID -> PASS.
		p := Params{"path": path, "max_mode": "0640", "group": []interface{}{"nonexistent-hardness-grp", strconv.Itoa(curGID)}}
		if res := filePermDetect(p); res.Status != StatusPass {
			t.Fatalf("expected PASS with fallback group, got %+v", res)
		}
	}

	// Both mode and max_mode is an error.
	if res := filePermDetect(Params{"path": path, "mode": "0640", "max_mode": "0640"}); res.Status != StatusError {
		t.Fatalf("expected error when both mode and max_mode are set, got %+v", res)
	}

	// Missing file with if_missing: skip -> StatusSkip.
	missing := filepath.Join(dir, "does-not-exist")
	if res := filePermDetect(Params{"path": missing, "max_mode": "0600", "if_missing": "skip"}); res.Status != StatusSkip {
		t.Fatalf("expected StatusSkip, got %+v", res)
	}
}
