package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

const goodPolicy = `
version: 1
waivers:
  - id: ssh-password-auth-disabled
    reason: Legacy deploy tool needs password login until the key migration (OPS-123)
    approved_by: haider
    expires: 2027-03-01
  - id: sysctl-ip-forward-disabled
    reason: This host is a router
    approved_by: haider
    expires: "2026-12-31"
`

func day(y int, m time.Month, d, h int) time.Time {
	return time.Date(y, m, d, h, 0, 0, 0, time.Local)
}

func TestParse_ValidPolicy(t *testing.T) {
	p, err := Parse([]byte(goodPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Waivers) != 2 {
		t.Fatalf("want 2 waivers, got %d", len(p.Waivers))
	}
	w, ok := p.WaiverFor("ssh-password-auth-disabled")
	if !ok || w.ApprovedBy != "haider" || w.ExpiresOn() != "2027-03-01" || !strings.Contains(w.Reason, "OPS-123") {
		t.Fatalf("bad waiver: %+v ok=%v", w, ok)
	}
	if _, ok := p.WaiverFor("nope"); ok {
		t.Fatal("unknown id must not resolve")
	}
	var nilPolicy *Policy
	if _, ok := nilPolicy.WaiverFor("x"); ok {
		t.Fatal("nil policy must have no waivers")
	}
}

func TestParse_RejectsInvalidPolicies(t *testing.T) {
	ok := "    reason: r\n    approved_by: a\n    expires: 2027-01-01\n"
	cases := map[string]struct{ yaml, want string }{
		"no version":        {"waivers: []\n", "version: 1 is required"},
		"wrong version":     {"version: 2\n", "version: 1 is required"},
		"missing id":        {"version: 1\nwaivers:\n  - reason: r\n    approved_by: a\n    expires: 2027-01-01\n", "id is required"},
		"missing reason":    {"version: 1\nwaivers:\n  - id: x\n    approved_by: a\n    expires: 2027-01-01\n", "reason is required"},
		"missing approver":  {"version: 1\nwaivers:\n  - id: x\n    reason: r\n    expires: 2027-01-01\n", "approved_by is required"},
		"missing expiry":    {"version: 1\nwaivers:\n  - id: x\n    reason: r\n    approved_by: a\n", "expires is required"},
		"bad date":          {"version: 1\nwaivers:\n  - id: x\n    reason: r\n    approved_by: a\n    expires: next-month\n", "YYYY-MM-DD"},
		"impossible date":   {"version: 1\nwaivers:\n  - id: x\n    reason: r\n    approved_by: a\n    expires: 2027-02-30\n", "YYYY-MM-DD"},
		"duplicate":         {"version: 1\nwaivers:\n  - id: x\n" + ok + "  - id: x\n" + ok, "more than one waiver"},
		"typo in field":     {"version: 1\nwaivers:\n  - id: x\n    reason: r\n    approved_by: a\n    expiry: 2027-01-01\n", "expiry"},
		"unknown top level": {"version: 1\nwaiver: []\n", "waiver"},
		"blank reason":      {"version: 1\nwaivers:\n  - id: x\n    reason: \"  \"\n    approved_by: a\n    expires: 2027-01-01\n", "reason is required"},
	}
	for name, c := range cases {
		_, err := Parse([]byte(c.yaml))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", name, c.want, err)
		}
	}
}

func TestLoad_RefusesFileOthersCanWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte(goodPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("0644 policy should load: %v", err)
	}
	for _, mode := range []os.FileMode{0o664, 0o666, 0o646} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if err == nil || !strings.Contains(err.Error(), "writable by group or others") || !strings.Contains(err.Error(), "chmod go-w") {
			t.Errorf("mode %04o: expected a writable-file refusal, got %v", mode, err)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("missing file must be an error")
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a directory must be refused, got %v", err)
	}
}

func TestWaiverActiveThroughWholeExpiryDay(t *testing.T) {
	w := engine.Waiver{ID: "x", Expires: day(2026, 12, 31, 0)}
	if !w.ActiveAt(day(2026, 12, 31, 23)) {
		t.Error("waiver must still apply late on its expiry day")
	}
	if !w.ActiveAt(day(2026, 1, 1, 0)) {
		t.Error("waiver must apply before its expiry day")
	}
	if w.ActiveAt(day(2027, 1, 1, 0)) {
		t.Error("waiver must have lapsed the day after expiry")
	}
}

func result(id string, status actions.Status) engine.AuditResult {
	return engine.AuditResult{
		Rule:   rules.LoadedRule{Rule: rules.Rule{ID: id, Info: rules.Info{Name: id, Severity: rules.SeverityHigh}}},
		Result: actions.DetectResult{Status: status, Message: string(status)},
	}
}

func TestApply_OnlyFailingChecksAreWaived(t *testing.T) {
	p, err := Parse([]byte(goodPolicy))
	if err != nil {
		t.Fatal(err)
	}
	now := day(2026, 12, 12, 9)
	in := []engine.AuditResult{
		result("ssh-password-auth-disabled", actions.StatusFail), // active waiver
		result("sysctl-ip-forward-disabled", actions.StatusPass), // waiver no longer needed
		result("other", actions.StatusFail),                      // no waiver
		result("ssh-root-login-disabled", actions.StatusFail),    // no waiver
	}
	out, rep := p.Apply(in, now)

	if in[0].Waiver != nil {
		t.Fatal("Apply must not modify its input")
	}
	if !out[0].Waived() || out[0].Failing() {
		t.Fatalf("active waiver must waive the failure: %+v", out[0])
	}
	if out[1].Waiver != nil || out[1].Waived() {
		t.Fatal("a passing check must never be marked waived")
	}
	if out[2].Waived() || !out[2].Failing() || !out[3].Failing() {
		t.Fatal("unwaived failures must still fail")
	}
	if len(rep.Applied) != 1 || len(rep.Unused) != 1 || rep.Unused[0].ID != "sysctl-ip-forward-disabled" || len(rep.Expired) != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// Errors and skips are never hidden by a waiver either.
	for _, st := range []actions.Status{actions.StatusError, actions.StatusSkip} {
		o, _ := p.Apply([]engine.AuditResult{result("ssh-password-auth-disabled", st)}, now)
		if o[0].Waiver != nil || o[0].Waived() {
			t.Errorf("status %s must not be waived", st)
		}
	}
}

func TestApply_ExpiredWaiverFailsAgainAndSaysSo(t *testing.T) {
	p, _ := Parse([]byte(goodPolicy))
	late := day(2027, 1, 5, 9) // sysctl waiver expired 2026-12-31
	out, rep := p.Apply([]engine.AuditResult{result("sysctl-ip-forward-disabled", actions.StatusFail)}, late)
	if out[0].Waived() || !out[0].Failing() || !out[0].WaiverExpired {
		t.Fatalf("expired waiver must not waive: %+v", out[0])
	}
	if !strings.Contains(out[0].Result.Message, "waiver expired on 2026-12-31") {
		t.Fatalf("message should say the waiver expired, got %q", out[0].Result.Message)
	}
	if len(rep.Expired) != 1 || len(rep.Applied) != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestUnknownIDs(t *testing.T) {
	p, _ := Parse([]byte(goodPolicy))
	got := p.UnknownIDs(map[string]bool{"ssh-password-auth-disabled": true})
	if len(got) != 1 || got[0] != "sysctl-ip-forward-disabled" {
		t.Fatalf("unexpected unknown ids: %v", got)
	}
}
