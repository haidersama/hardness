package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/standards"
)

// StandardSummary counts, for one benchmark, the controls that have at least
// one hardness check mapped to them in a run, and how those checks came out.
//
// It is a summary of mapped checks, not an assessment against the benchmark:
// a benchmark control can ask for more than the one setting a template checks,
// and most controls have no template at all.
type StandardSummary struct {
	Standard standards.Standard
	// Mapped is the number of distinct controls with at least one mapped
	// check in the run.
	Mapped int
	// Pass, Fail, Waived, Error and Skip split Mapped by outcome. A control
	// fails if any of its mapped checks failed (and was not waived), errors
	// if one errored and none failed, is waived if a failing check is covered
	// by a waiver in force, passes if at least one passed and none of the
	// above applies, and is skipped when every mapped check was skipped.
	Pass, Fail, Waived, Error, Skip int
}

// SummarizeStandards builds one summary per requested standard key, in the
// order given. Unknown keys are ignored.
func SummarizeStandards(results []engine.AuditResult, keys []string) []StandardSummary {
	var out []StandardSummary
	for _, key := range keys {
		std, ok := standards.Lookup(key)
		if !ok {
			continue
		}
		// per control: which statuses were seen
		type seen struct{ pass, fail, waived, err, skip bool }
		controls := map[string]*seen{}
		for _, r := range results {
			for k, ids := range r.Rule.Info.Classification {
				if strings.ToLower(strings.TrimSpace(k)) != std.Key {
					continue
				}
				for _, id := range ids {
					s := controls[id]
					if s == nil {
						s = &seen{}
						controls[id] = s
					}
					switch r.Result.Status {
					case actions.StatusPass:
						s.pass = true
					case actions.StatusFail:
						if r.Waived() {
							s.waived = true
						} else {
							s.fail = true
						}
					case actions.StatusSkip:
						s.skip = true
					default:
						s.err = true
					}
				}
			}
		}
		sum := StandardSummary{Standard: std, Mapped: len(controls)}
		for _, s := range controls {
			switch {
			case s.fail:
				sum.Fail++
			case s.err:
				sum.Error++
			case s.waived:
				sum.Waived++
			case s.pass:
				sum.Pass++
			default:
				sum.Skip++
			}
		}
		out = append(out, sum)
	}
	return out
}

// PrintStandardsHuman writes the per-standard summary block that follows the
// normal audit summary.
func PrintStandardsHuman(w io.Writer, sums []StandardSummary, color bool) {
	if len(sums) == 0 {
		return
	}
	bold := func(s string) string {
		if !color {
			return s
		}
		return colorBold + s + colorReset
	}
	dim := func(s string) string {
		if !color {
			return s
		}
		return colorGray + s + colorReset
	}
	fmt.Fprintf(w, "\n%s\n", bold("Standards:"))
	for _, s := range sums {
		fmt.Fprintf(w, "  %s\n", s.Standard.Label())
		fmt.Fprintf(w, "    %d of %d automatable controls have a hardness check in this run: %s, %s, %s",
			s.Mapped, s.Standard.Controls,
			formatFindingCount(s.Pass, "pass", colorGreen, color),
			formatFindingCount(s.Fail, "fail", colorRed, color),
			formatFindingCount(s.Skip, "skipped", colorGray, color))
		if s.Waived > 0 {
			fmt.Fprintf(w, ", %s", formatFindingCount(s.Waived, "waived", colorCyan, color))
		}
		if s.Error > 0 {
			fmt.Fprintf(w, ", %s", formatFindingCount(s.Error, "errored", colorYellow, color))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "  %s\n", dim("Mapped checks only: a control can ask for more than one setting, so this is not a benchmark assessment."))
}

// standardsProperties renders summaries for the SARIF run properties.
func standardsProperties(sums []StandardSummary) []map[string]any {
	out := make([]map[string]any, 0, len(sums))
	for _, s := range sums {
		out = append(out, map[string]any{
			"key":                 s.Standard.Key,
			"name":                s.Standard.Name,
			"version":             s.Standard.Version,
			"automatableControls": s.Standard.Controls,
			"controlsWithChecks":  s.Mapped,
			"pass":                s.Pass,
			"fail":                s.Fail,
			"waived":              s.Waived,
			"skipped":             s.Skip,
			"errored":             s.Error,
		})
	}
	return out
}
