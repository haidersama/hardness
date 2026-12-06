package actions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigValue_MaskCovers(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "login.defs")
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	for _, val := range []string{"027", "0027", "037", "077"} {
		p := write("UMASK " + val + "\n")
		res := configValueDetect(Params{"path": p, "key": "UMASK", "op": "mask_covers", "desired": "027"})
		if res.Status != StatusPass {
			t.Fatalf("UMASK %s with mask_covers 027: expected PASS, got %+v", val, res)
		}
	}

	p := write("UMASK 022\n")
	if res := configValueDetect(Params{"path": p, "key": "UMASK", "op": "mask_covers", "desired": "027"}); res.Status != StatusFail {
		t.Fatalf("UMASK 022 should FAIL mask_covers 027, got %+v", res)
	}

	p = write("# UMASK 027\n")
	if res := configValueDetect(Params{"path": p, "key": "UMASK", "op": "mask_covers", "desired": "027"}); res.Status != StatusFail {
		t.Fatalf("commented UMASK should FAIL as unset, got %+v", res)
	}
}

func TestConfigValue_NumericOpsAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "login.defs")

	for _, okVal := range []string{"90", "365"} {
		os.WriteFile(p, []byte("PASS_MAX_DAYS\t"+okVal+"\n"), 0644)
		res := configValueDetect(Params{"path": p, "key": "PASS_MAX_DAYS", "op": "between", "desired": "1..365"})
		if res.Status != StatusPass {
			t.Fatalf("PASS_MAX_DAYS %s should PASS between 1..365, got %+v", okVal, res)
		}
	}

	for _, badVal := range []string{"99999", "3650", "0"} {
		os.WriteFile(p, []byte("PASS_MAX_DAYS "+badVal+"\n"), 0644)
		res := configValueDetect(Params{"path": p, "key": "PASS_MAX_DAYS", "op": "between", "desired": "1..365"})
		if res.Status != StatusFail {
			t.Fatalf("PASS_MAX_DAYS %s should FAIL between 1..365, got %+v", badVal, res)
		}
	}

	os.WriteFile(p, []byte("PASS_MIN_DAYS 0\n"), 0644)
	if res := configValueDetect(Params{"path": p, "key": "PASS_MIN_DAYS", "op": "ge", "desired": "1"}); res.Status != StatusFail {
		t.Fatalf("PASS_MIN_DAYS 0 should FAIL ge 1, got %+v", res)
	}
	for _, okMin := range []string{"1", "7"} {
		os.WriteFile(p, []byte("PASS_MIN_DAYS = "+okMin+" # inline comment\n"), 0644)
		if res := configValueDetect(Params{"path": p, "key": "PASS_MIN_DAYS", "op": "ge", "desired": "1"}); res.Status != StatusPass {
			t.Fatalf("PASS_MIN_DAYS %s should PASS ge 1, got %+v", okMin, res)
		}
	}

	// Conflicting duplicate definitions must FAIL with explicit detail.
	os.WriteFile(p, []byte("PASS_MAX_DAYS 90\nPASS_MAX_DAYS 365\n"), 0644)
	res := configValueDetect(Params{"path": p, "key": "PASS_MAX_DAYS", "op": "le", "desired": "365"})
	if res.Status != StatusFail || !strings.Contains(strings.ToLower(res.Detail), "conflicting duplicate") {
		t.Fatalf("expected FAIL with conflicting duplicate detail, got %+v", res)
	}
}
