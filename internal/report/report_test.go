package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

func sampleResults() []engine.AuditResult {
	return []engine.AuditResult{
		{
			Rule: rules.LoadedRule{
				Rule: rules.Rule{
					ID:       "audit-check",
					Category: rules.CategoryAudit,
					Info:     rules.Info{Name: "Audit", Author: "hardness", Severity: rules.SeverityMedium},
				},
				Trust: rules.TrustBuiltin,
			},
			Result: actions.DetectResult{Status: actions.StatusPass, Message: "ok"},
		},
		{
			Rule: rules.LoadedRule{
				Rule: rules.Rule{
					ID:       "skip-check",
					Category: rules.CategoryFix,
					Info:     rules.Info{Name: "Skip", Severity: rules.SeverityHigh},
				},
				Trust: rules.TrustBuiltin,
			},
			Result: actions.DetectResult{Status: actions.StatusSkip, Message: "sshd not installed"},
		},
		{
			Rule: rules.LoadedRule{
				Rule: rules.Rule{
					ID:       "fix-check",
					Category: rules.CategoryFix,
					Info:     rules.Info{Name: "Fix", Severity: rules.SeverityHigh, Remediation: "Set X = Y."},
				},
				Trust: rules.TrustCommunity,
			},
			Result: actions.DetectResult{Status: actions.StatusFail, Message: "bad", Detail: "current=1 expected=0"},
		},
	}
}

func TestPrintAuditHuman_SilentVerboseAndSkipCount(t *testing.T) {
	var buf bytes.Buffer
	pass, fail, skip, errs := PrintAuditHuman(&buf, sampleResults(), false, true, true)
	if pass != 1 || fail != 1 || skip != 1 || errs != 0 {
		t.Fatalf("unexpected counts: %d %d %d %d", pass, fail, skip, errs)
	}
	out := buf.String()
	if strings.Contains(out, "audit-check") || strings.Contains(out, "skip-check") || strings.Contains(out, "Summary:") {
		t.Fatalf("silent output should omit pass/skip/summary, got:\n%s", out)
	}
	if !strings.Contains(out, "fix-check") || !strings.Contains(out, "[community]") {
		t.Fatalf("expected failing community template in output, got:\n%s", out)
	}
	if !strings.Contains(out, "detail: current=1 expected=0") || !strings.Contains(out, "-> Set X = Y.") {
		t.Fatalf("expected detail and remediation lines, got:\n%s", out)
	}

	var full bytes.Buffer
	PrintAuditHuman(&full, sampleResults(), false, false, false)
	if !strings.Contains(full.String(), "SKIP   skip-check") ||
		!strings.Contains(full.String(), "1 passed, 1 failed, 1 skipped, 0 errored") ||
		!strings.Contains(full.String(), "Findings: 0 critical, 1 high, 0 medium, 0 low") {
		t.Fatalf("expected SKIP line, summary, and findings breakdown, got:\n%s", full.String())
	}
}

func TestPrintAuditHuman_FindingsBreakdown(t *testing.T) {
	mk := func(id string, sev rules.Severity, status actions.Status) engine.AuditResult {
		return engine.AuditResult{
			Rule: rules.LoadedRule{
				Rule: rules.Rule{
					ID:       id,
					Category: rules.CategoryAudit,
					Info:     rules.Info{Name: id, Severity: sev},
				},
			},
			Result: actions.DetectResult{Status: status, Message: "msg"},
		}
	}
	results := []engine.AuditResult{
		mk("c-pass", rules.SeverityCritical, actions.StatusPass), // passing critical must NOT count as a finding
		mk("c-fail-1", rules.SeverityCritical, actions.StatusFail),
		mk("c-fail-2", rules.SeverityCritical, actions.StatusFail),
		mk("h-fail", rules.SeverityHigh, actions.StatusFail),
		mk("m-skip", rules.SeverityMedium, actions.StatusSkip), // skipped must NOT count as a finding
		mk("m-fail", rules.SeverityMedium, actions.StatusFail),
		mk("l-fail-1", rules.SeverityLow, actions.StatusFail),
		mk("l-fail-2", rules.SeverityLow, actions.StatusFail),
		mk("l-fail-3", rules.SeverityLow, actions.StatusFail),
		mk("i-fail", rules.SeverityInfo, actions.StatusFail),
	}

	var buf bytes.Buffer
	PrintAuditHuman(&buf, results, false, false, false)
	want := "Findings: 2 critical, 1 high, 1 medium, 3 low, 1 info"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("expected %q in output, got:\n%s", want, buf.String())
	}
}

func TestPrintAuditJSONL(t *testing.T) {
	var buf bytes.Buffer
	if err := PrintAuditJSONL(&buf, sampleResults(), true); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSONL line in silent mode, got %d: %q", len(lines), buf.String())
	}
	var item AuditJSON
	if err := json.Unmarshal([]byte(lines[0]), &item); err != nil {
		t.Fatal(err)
	}
	if item.ID != "fix-check" || item.Category != "fix" || item.Status != "fail" || item.Detail != "current=1 expected=0" {
		t.Fatalf("unexpected JSONL object: %+v", item)
	}
}
