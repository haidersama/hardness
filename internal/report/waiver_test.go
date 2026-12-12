package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

func waiverFixture(expired bool) []engine.AuditResult {
	w := &engine.Waiver{
		ID:         "waived-check",
		Reason:     "needed by the legacy deploy tool",
		ApprovedBy: "haider",
		Expires:    time.Date(2027, 3, 1, 0, 0, 0, 0, time.Local),
	}
	waived := stdResult("waived-check", actions.StatusFail, map[string][]string{"cis-ubuntu-24.04": {"5.1.20"}})
	waived.Waiver = w
	waived.WaiverExpired = expired
	waived.Rule.Info.Severity = rules.SeverityHigh
	return []engine.AuditResult{
		stdResult("passing-check", actions.StatusPass, nil),
		waived,
		stdResult("failing-check", actions.StatusFail, nil),
	}
}

func TestPrintAuditHuman_WaivedIsNotAFailure(t *testing.T) {
	var buf bytes.Buffer
	pass, fail, skip, errs := PrintAuditHuman(&buf, waiverFixture(false), false, false, false)
	if pass != 1 || fail != 1 || skip != 0 || errs != 0 {
		t.Fatalf("a waived failure must not count as a failure: pass=%d fail=%d skip=%d errs=%d", pass, fail, skip, errs)
	}
	out := buf.String()
	for _, want := range []string{
		"WAIVED", "waived-check",
		"-> waived by haider until 2027-03-01: needed by the legacy deploy tool",
		"1 passed, 1 failed, 1 waived, 0 skipped, 0 errored (of 3 checks)",
		"Findings: 0 critical, 0 high, 1 medium", // only the unwaived failure (medium by fixture) counts
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	// Silent output shows failures only, not accepted exceptions.
	buf.Reset()
	PrintAuditHuman(&buf, waiverFixture(false), false, true, false)
	if strings.Contains(buf.String(), "waived-check") || !strings.Contains(buf.String(), "failing-check") {
		t.Fatalf("silent output should list only the real failure:\n%s", buf.String())
	}

	// Without any waiver the summary line keeps its original shape.
	buf.Reset()
	PrintAuditHuman(&buf, sampleResults(), false, false, false)
	if strings.Contains(buf.String(), "waived") {
		t.Fatalf("no mention of waivers when none exist:\n%s", buf.String())
	}
}

func TestPrintAuditHuman_ExpiredWaiverIsAFailure(t *testing.T) {
	var buf bytes.Buffer
	_, fail, _, _ := PrintAuditHuman(&buf, waiverFixture(true), false, false, false)
	if fail != 2 {
		t.Fatalf("an expired waiver must fail again, fail=%d", fail)
	}
	if strings.Contains(buf.String(), "WAIVED") {
		t.Fatalf("expired waiver must not show as WAIVED:\n%s", buf.String())
	}
}

func TestToAuditJSON_WaiverStatus(t *testing.T) {
	active := toAuditJSON(waiverFixture(false)[1])
	if active.Status != "waived" || active.Waiver == nil || active.Waiver.Expired || active.Waiver.ApprovedBy != "haider" || active.Waiver.Expires != "2027-03-01" {
		t.Fatalf("active waiver JSON wrong: %+v %+v", active, active.Waiver)
	}
	lapsed := toAuditJSON(waiverFixture(true)[1])
	if lapsed.Status != "fail" || lapsed.Waiver == nil || !lapsed.Waiver.Expired {
		t.Fatalf("expired waiver must keep status fail and say so: %+v %+v", lapsed, lapsed.Waiver)
	}
	if plain := toAuditJSON(waiverFixture(false)[0]); plain.Waiver != nil || plain.Status != "pass" {
		t.Fatalf("unwaived result must have no waiver: %+v", plain)
	}

	var buf bytes.Buffer
	if err := PrintAuditJSONL(&buf, waiverFixture(false), true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "waived-check") || !strings.Contains(buf.String(), "failing-check") {
		t.Fatalf("silent JSONL lists only the real failure:\n%s", buf.String())
	}
}

func TestPrintAuditSARIF_WaivedBecomesAcceptedSuppression(t *testing.T) {
	var buf bytes.Buffer
	if err := PrintAuditSARIF(&buf, waiverFixture(false), RunMeta{Hostname: "h"}, []string{"cis-ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID       string `json:"ruleId"`
				Suppressions []struct {
					Kind, Status, Justification string
					Properties                  map[string]any
				} `json:"suppressions"`
			} `json:"results"`
			Properties struct {
				Checks    map[string]int   `json:"checks"`
				Standards []map[string]any `json:"standards"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if len(run.Results) != 2 {
		t.Fatalf("waived check stays in the log: want 2 results, got %d", len(run.Results))
	}
	for _, r := range run.Results {
		switch r.RuleID {
		case "waived-check":
			if len(r.Suppressions) != 1 || r.Suppressions[0].Kind != "external" || r.Suppressions[0].Status != "accepted" ||
				r.Suppressions[0].Justification != "needed by the legacy deploy tool" || r.Suppressions[0].Properties["approvedBy"] != "haider" {
				t.Fatalf("bad suppression: %+v", r.Suppressions)
			}
		case "failing-check":
			if len(r.Suppressions) != 0 {
				t.Fatalf("unwaived failure must not be suppressed: %+v", r.Suppressions)
			}
		}
	}
	if run.Properties.Checks["failed"] != 1 || run.Properties.Checks["waived"] != 1 {
		t.Fatalf("counts: %v", run.Properties.Checks)
	}
	if st := run.Properties.Standards; len(st) != 1 || st[0]["waived"] != 1.0 || st[0]["fail"] != 0.0 {
		t.Fatalf("standards summary must count the waived control separately: %v", st)
	}

	// A lapsed waiver is not a suppression.
	buf.Reset()
	if err := PrintAuditSARIF(&buf, waiverFixture(true), RunMeta{}, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"suppressions"`) || !strings.Contains(buf.String(), `"waiverExpired": true`) {
		t.Fatalf("expired waiver must not suppress and must be flagged:\n%s", buf.String())
	}
}

func TestPrintStandardsHuman_ShowsWaived(t *testing.T) {
	var buf bytes.Buffer
	PrintStandardsHuman(&buf, SummarizeStandards(waiverFixture(false), []string{"cis-ubuntu-24.04"}), false)
	if !strings.Contains(buf.String(), "1 waived") || !strings.Contains(buf.String(), "0 fail") {
		t.Fatalf("expected the waived control in the standards line:\n%s", buf.String())
	}
}

func TestPrintAuditHTML_WaivedSection(t *testing.T) {
	var buf bytes.Buffer
	if err := PrintAuditHTML(&buf, waiverFixture(false), HTMLMeta{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Waived checks (1)", "needed by the legacy deploy tool", "haider", "2027-03-01", `class="stat waived"`} {
		if !strings.Contains(out, want) {
			t.Errorf("html missing %q", want)
		}
	}
	page := buildHTMLPage(waiverFixture(false), HTMLMeta{})
	if page.Summary.Fail != 1 || page.Summary.Waived != 1 || len(page.Findings) != 1 {
		t.Fatalf("waived must not be a finding: %+v findings=%d", page.Summary, len(page.Findings))
	}
	// Score ignores waived checks: 1 pass, 1 fail => 50%.
	if page.Summary.Score != 50 {
		t.Fatalf("score should be computed without the waived check, got %d", page.Summary.Score)
	}
	var plain bytes.Buffer
	if err := PrintAuditHTML(&plain, sampleResults(), HTMLMeta{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "Waived checks") || strings.Contains(plain.String(), `class="stat waived"`) {
		t.Fatal("no waived section or tile when there are no waivers")
	}
}
