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
	if !strings.Contains(full.String(), "SKIP   skip-check") || !strings.Contains(full.String(), "1 passed, 1 failed, 1 skipped, 0 errored") {
		t.Fatalf("expected SKIP line and skipped count in summary, got:\n%s", full.String())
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
