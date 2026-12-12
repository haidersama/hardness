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

func stdResult(id string, status actions.Status, class map[string][]string) engine.AuditResult {
	return engine.AuditResult{
		Rule: rules.LoadedRule{
			Rule: rules.Rule{
				ID:       id,
				Category: rules.CategoryFix,
				Info:     rules.Info{Name: id, Severity: rules.SeverityMedium, Classification: class},
			},
			Trust: rules.TrustBuiltin,
		},
		Result: actions.DetectResult{Status: status, Message: string(status)},
	}
}

func TestSummarizeStandards_PerControlOutcome(t *testing.T) {
	ub := func(ids ...string) map[string][]string { return map[string][]string{"cis-ubuntu-24.04": ids} }
	results := []engine.AuditResult{
		// 7.1.1: single passing check
		stdResult("a", actions.StatusPass, ub("7.1.1")),
		// 5.1.20: pass + fail on the same control -> the control fails
		stdResult("b1", actions.StatusPass, ub("5.1.20")),
		stdResult("b2", actions.StatusFail, ub("5.1.20")),
		// 3.3.1: pass + skip -> passes
		stdResult("c1", actions.StatusPass, ub("3.3.1")),
		stdResult("c2", actions.StatusSkip, ub("3.3.1")),
		// 1.1.1.1: only skipped
		stdResult("d", actions.StatusSkip, ub("1.1.1.1")),
		// 5.1.19: errored, nothing failed
		stdResult("e", actions.StatusError, ub("5.1.19")),
		// error + fail on one control -> fail wins
		stdResult("f1", actions.StatusError, ub("5.1.22")),
		stdResult("f2", actions.StatusFail, ub("5.1.22")),
		// one template mapped to two controls counts for both
		stdResult("g", actions.StatusPass, ub("6.2.3.8", "6.2.3.11")),
		// other standards and unmapped templates are not counted
		stdResult("h", actions.StatusFail, map[string][]string{"cis-debian-12": {"5.1.20"}, "cwe": {"CWE-1"}}),
		stdResult("i", actions.StatusFail, nil),
	}
	sums := SummarizeStandards(results, []string{"CIS-UBUNTU-24.04", "unknown-key"})
	if len(sums) != 1 {
		t.Fatalf("want exactly one summary (unknown keys ignored), got %d", len(sums))
	}
	s := sums[0]
	if s.Standard.Key != "cis-ubuntu-24.04" {
		t.Fatalf("wrong standard %q", s.Standard.Key)
	}
	// controls: 7.1.1 P, 5.1.20 F, 3.3.1 P, 1.1.1.1 S, 5.1.19 E, 5.1.22 F, 6.2.3.8 P, 6.2.3.11 P
	if s.Mapped != 8 || s.Pass != 4 || s.Fail != 2 || s.Skip != 1 || s.Error != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}

	both := SummarizeStandards(results, []string{"cis-debian-12", "cis-ubuntu-24.04"})
	if len(both) != 2 || both[0].Standard.Key != "cis-debian-12" || both[0].Mapped != 1 || both[0].Fail != 1 {
		t.Fatalf("summaries must follow the requested order: %+v", both)
	}
}

func TestPrintStandardsHuman(t *testing.T) {
	var buf bytes.Buffer
	PrintStandardsHuman(&buf, nil, false)
	if buf.Len() != 0 {
		t.Fatalf("nothing to print for no summaries, got %q", buf.String())
	}

	results := []engine.AuditResult{
		stdResult("a", actions.StatusPass, map[string][]string{"cis-ubuntu-24.04": {"7.1.1"}}),
		stdResult("b", actions.StatusFail, map[string][]string{"cis-ubuntu-24.04": {"5.1.20"}}),
	}
	PrintStandardsHuman(&buf, SummarizeStandards(results, []string{"cis-ubuntu-24.04"}), false)
	out := buf.String()
	for _, want := range []string{
		"Standards:",
		"CIS Ubuntu Linux 24.04 LTS Benchmark v",
		"2 of ",                         // mapped of automatable
		"1 pass", "1 fail", "0 skipped", // outcome split
		"not a benchmark assessment", // honest footer
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "errored") {
		t.Errorf("errored should only be printed when non-zero:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("no ANSI codes when color is off:\n%s", out)
	}
}

func TestPrintAuditSARIF_CarriesStandardsSummary(t *testing.T) {
	results := []engine.AuditResult{
		stdResult("a", actions.StatusPass, map[string][]string{"cis-ubuntu-24.04": {"7.1.1"}}),
		stdResult("b", actions.StatusFail, map[string][]string{"cis-ubuntu-24.04": {"5.1.20"}}),
	}
	var with, without bytes.Buffer
	if err := PrintAuditSARIF(&with, results, RunMeta{}, []string{"cis-ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	if err := PrintAuditSARIF(&without, results, RunMeta{}, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(without.String(), `"standards"`) {
		t.Fatal("standards must only appear when requested")
	}
	var doc struct {
		Runs []struct {
			Properties struct {
				Standards []map[string]any `json:"standards"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(with.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	st := doc.Runs[0].Properties.Standards
	if len(st) != 1 || st[0]["key"] != "cis-ubuntu-24.04" || st[0]["controlsWithChecks"] != 2.0 || st[0]["pass"] != 1.0 || st[0]["fail"] != 1.0 {
		t.Fatalf("unexpected standards properties: %v", st)
	}
	if st[0]["version"] == "" || st[0]["automatableControls"].(float64) < 100 {
		t.Fatalf("version and control count should come from the registry: %v", st[0])
	}
	// The classification entry also becomes a tag on the rule.
	if !strings.Contains(with.String(), `"external/cis-ubuntu-24.04/5.1.20"`) {
		t.Fatalf("expected classification tag in output:\n%s", with.String())
	}
}
