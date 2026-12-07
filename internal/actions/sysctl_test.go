package actions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupFakeSysctl(t *testing.T) (procRoot, persistDir, mainConf string) {
	t.Helper()
	dir := t.TempDir()
	procRoot = filepath.Join(dir, "proc_sys")
	persistDir = filepath.Join(dir, "sysctl.d")
	mainConf = filepath.Join(dir, "sysctl.conf")

	origProc := sysctlProcRoot
	origPersist := sysctlPersistDir
	origMain := sysctlMainConf
	sysctlProcRoot = procRoot
	sysctlPersistDir = persistDir
	sysctlMainConf = mainConf
	t.Cleanup(func() {
		sysctlProcRoot = origProc
		sysctlPersistDir = origPersist
		sysctlMainConf = origMain
	})
	return procRoot, persistDir, mainConf
}

func writeFakeProcKey(t *testing.T, procRoot, key, val string) string {
	t.Helper()
	p := filepath.Join(procRoot, strings.ReplaceAll(key, ".", "/"))
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(val+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSysctlProcAndPersistPath(t *testing.T) {
	if got := sysctlProcPath("net.ipv4.ip_forward"); filepath.ToSlash(got) != "/proc/sys/net/ipv4/ip_forward" {
		t.Fatalf("got %q", got)
	}
	if got := sysctlPersistPath("net.ipv4.ip_forward"); filepath.ToSlash(got) != "/etc/sysctl.d/99-hardness-net_ipv4_ip_forward.conf" {
		t.Fatalf("got %q", got)
	}
}

func TestSysctl_KeyValidationRejectsTraversal(t *testing.T) {
	for _, bad := range []string{"../cron.d/evil", "net/ipv4/ip_forward", "net..ip", "single"} {
		if err := validateSysctlKey(bad); err == nil {
			t.Fatalf("expected invalid key %q to be rejected", bad)
		}
	}
}

func TestSysctl_GeOpFixRollbackAndTamperCheck(t *testing.T) {
	procRoot, persistDir, mainConf := setupFakeSysctl(t)
	procFile := writeFakeProcKey(t, procRoot, "kernel.kptr_restrict", "2")

	// kptr_restrict=2 with op: ge, desired: 1 -> PASS and fix is a no-op!
	p := Params{"key": "kernel.kptr_restrict", "op": "ge", "desired": "1", "fix_value": "1"}
	if res := sysctlDetect(p); res.Status != StatusPass {
		t.Fatalf("kptr_restrict=2 with ge 1 should PASS, got %+v", res)
	}
	if res := sysctlFix(p, false); res.Changed || !res.NoOp || res.Backup != nil {
		t.Fatalf("kptr_restrict=2 fix must be NoOp, got %+v", res)
	}

	// Set to 0 -> FAIL, fix sets 1 and warns about conflict in sysctl.conf.
	os.WriteFile(procFile, []byte("0\n"), 0644)
	os.WriteFile(mainConf, []byte("kernel.kptr_restrict = 0\n"), 0644)
	if res := sysctlDetect(p); res.Status != StatusFail {
		t.Fatalf("kptr_restrict=0 should FAIL, got %+v", res)
	}

	res := sysctlFix(p, false)
	if !res.Changed || res.Backup == nil {
		t.Fatalf("expected change+backup, got %+v", res)
	}
	if !strings.Contains(res.Message, "WARNING:") {
		t.Fatalf("expected conflict warning for sysctl.conf, got %q", res.Message)
	}
	live, _ := os.ReadFile(procFile)
	if strings.TrimSpace(string(live)) != "1" {
		t.Fatalf("expected live value 1, got %q", live)
	}

	persistPath := filepath.Join(persistDir, "99-hardness-kernel_kptr_restrict.conf")
	if _, err := os.Stat(persistPath); err != nil {
		t.Fatalf("expected persist file %s: %v", persistPath, err)
	}

	// Tampering with persist file refuses rollback unless force=true.
	os.WriteFile(persistPath, []byte("kernel.kptr_restrict = 99\n"), 0644)
	if err := sysctlRollback(p, *res.Backup, false); err == nil {
		t.Fatal("expected rollback refusal after external edit")
	}
	if err := sysctlRollback(p, *res.Backup, true); err != nil {
		t.Fatalf("forced rollback failed: %v", err)
	}
	liveAfter, _ := os.ReadFile(procFile)
	if strings.TrimSpace(string(liveAfter)) != "0" {
		t.Fatalf("expected live value restored to 0, got %q", liveAfter)
	}
	if _, err := os.Stat(persistPath); !os.IsNotExist(err) {
		t.Fatal("expected newly created persist file to be removed on rollback")
	}
}

func TestSysctl_MultiKeyMissingDoesNotDropEarlierFail(t *testing.T) {
	procRoot, _, _ := setupFakeSysctl(t)
	writeFakeProcKey(t, procRoot, "net.ipv4.conf.all.rp_filter", "0")

	p := Params{
		"keys":       []interface{}{"net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter"},
		"desired":    "1",
		"if_missing": "skip",
	}
	res := sysctlDetect(p)
	if res.Status != StatusFail {
		t.Fatalf("key #1 failed and key #2 missing: expected FAIL (not SKIP), got %+v", res)
	}

	// If ALL keys are missing -> StatusSkip.
	pMissing := Params{
		"keys":       []interface{}{"net.ipv6.conf.all.forwarding", "net.ipv6.conf.default.forwarding"},
		"desired":    "0",
		"if_missing": "skip",
	}
	if res := sysctlDetect(pMissing); res.Status != StatusSkip {
		t.Fatalf("expected StatusSkip when all keys are missing, got %+v", res)
	}
}
