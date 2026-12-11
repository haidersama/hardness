package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

func TestPrintAuditHTML_ContentAndSummary(t *testing.T) {
	var buf bytes.Buffer
	meta := HTMLMeta{
		ToolVersion:      "1.2.3",
		TemplatesVersion: "0.4.0",
		Hostname:         "web-01",
		OS:               "Ubuntu 24.04 LTS",
		GeneratedAt:      time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC),
	}
	if err := PrintAuditHTML(&buf, sampleResults(), meta); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	for _, want := range []string{
		"<!DOCTYPE html>",
		"Content-Security-Policy",
		"web-01",
		"Ubuntu 24.04 LTS",
		"2026-12-11 18:00:00 UTC",
		"hardness 1.2.3",
		"templates 0.4.0",
		"Findings (1)",
		"fix-check",
		"current=1 expected=0",
		"Set X = Y.",
		"community",
		"Passed checks (1)",
		"Skipped checks (1)",
		"sshd not installed",
		"1 high",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html report missing %q", want)
		}
	}
	// 1 pass, 1 fail, 0 error => 50% of applicable checks pass.
	if !strings.Contains(out, "50%") {
		t.Errorf("expected 50%% score in report")
	}
	for _, banned := range []string{"<script", "http://", "https://fonts"} {
		if strings.Contains(out, banned) {
			t.Errorf("report must be self-contained, found %q", banned)
		}
	}
}

func TestPrintAuditHTML_EscapesUntrustedText(t *testing.T) {
	evil := `<script>alert(1)</script>`
	results := []engine.AuditResult{{
		Rule: rules.LoadedRule{
			Rule: rules.Rule{
				ID:       "evil",
				Category: rules.CategoryFix,
				Info: rules.Info{
					Name:        evil,
					Severity:    rules.SeverityCritical,
					Remediation: evil,
					References:  []string{"javascript:alert(1)", "https://example.com/ok"},
				},
			},
			Trust: rules.TrustCommunity,
		},
		Result: actions.DetectResult{Status: actions.StatusFail, Message: evil, Detail: evil},
	}}

	var buf bytes.Buffer
	if err := PrintAuditHTML(&buf, results, HTMLMeta{Hostname: evil}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>alert(1)") {
		t.Fatalf("unescaped script tag in report:\n%s", out)
	}
	if strings.Contains(out, `href="javascript:`) {
		t.Fatalf("javascript: URL must not survive in an href")
	}
	if !strings.Contains(out, `href="https://example.com/ok"`) {
		t.Fatalf("expected safe reference link to be kept")
	}
}

func TestPrintAuditHTML_CleanAndEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := PrintAuditHTML(&buf, nil, HTMLMeta{}); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "n/a") || !strings.Contains(out, "No failing checks") {
		t.Fatalf("empty report should show n/a score and the all-clear message:\n%s", out)
	}

	allPass := []engine.AuditResult{sampleResults()[0]}
	buf.Reset()
	if err := PrintAuditHTML(&buf, allPass, HTMLMeta{}); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "100%") || !strings.Contains(out, "No failing checks") {
		t.Fatalf("all-pass report should show 100%% and the all-clear message:\n%s", out)
	}
}

func TestBuildHTMLPage_SeverityOrderAndGrade(t *testing.T) {
	mk := func(id string, sev rules.Severity, st actions.Status) engine.AuditResult {
		return engine.AuditResult{
			Rule:   rules.LoadedRule{Rule: rules.Rule{ID: id, Info: rules.Info{Severity: sev}}},
			Result: actions.DetectResult{Status: st},
		}
	}
	in := []engine.AuditResult{
		mk("c-low", rules.SeverityLow, actions.StatusFail),
		mk("a-crit", rules.SeverityCritical, actions.StatusFail),
		mk("b-err", rules.SeverityMedium, actions.StatusError),
		mk("p1", rules.SeverityHigh, actions.StatusPass),
	}
	page := buildHTMLPage(in, HTMLMeta{})

	var ids []string
	for _, f := range page.Findings {
		ids = append(ids, f.ID)
	}
	if got := strings.Join(ids, ","); got != "a-crit,b-err,c-low" {
		t.Fatalf("findings order = %s, want a-crit,b-err,c-low", got)
	}
	if in[0].Rule.ID != "c-low" {
		t.Fatalf("buildHTMLPage must not reorder the caller's slice")
	}
	if page.Summary.Grade != "bad" {
		t.Fatalf("a failing critical check must grade as bad, got %q", page.Summary.Grade)
	}
	if page.Summary.Err != 1 || page.Summary.Fail != 2 || page.Summary.Pass != 1 {
		t.Fatalf("unexpected counts: %+v", page.Summary)
	}
}
