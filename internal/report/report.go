// Package report formats engine results for display: a colored table for
// humans, or JSON / JSONL for scripting and CI integration.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

// UseColor decides whether ANSI colors should be emitted: on by default
// when writing to an interactive terminal, off if NO_COLOR is set
// (https://no-color.org), forceOff is passed (the --no-color / -nc flag),
// or stdout has been redirected/piped.
func UseColor(forceOff bool) bool {
	if forceOff {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}

const (
	colorReset  = "\x1b[0m"
	colorRed    = "\x1b[31m"
	colorGreen  = "\x1b[32m"
	colorYellow = "\x1b[33m"
	colorCyan   = "\x1b[36m"
	colorGray   = "\x1b[90m"
	colorBold   = "\x1b[1m"
)

func statusColor(s actions.Status, color bool) (string, string) {
	if !color {
		return "", ""
	}
	switch s {
	case actions.StatusPass:
		return colorGreen, colorReset
	case actions.StatusFail:
		return colorRed, colorReset
	case actions.StatusSkip:
		return colorGray, colorReset
	default:
		return colorYellow, colorReset
	}
}

func statusLabel(s actions.Status) string {
	switch s {
	case actions.StatusPass:
		return "PASS"
	case actions.StatusFail:
		return "FAIL"
	case actions.StatusSkip:
		return "SKIP"
	default:
		return "ERROR"
	}
}

func formatFindingCount(count int, label, activeColor string, color bool) string {
	text := fmt.Sprintf("%d %s", count, label)
	if !color {
		return text
	}
	if count == 0 {
		return colorGray + text + colorReset
	}
	return activeColor + text + colorReset
}

// PrintAuditHuman writes a readable report to w. When silent is true, only
// failing or errored checks are emitted and the summary footer is omitted.
// When verbose is true, technical Detail is printed under each check.
// Returns counts for exit code decisions.
func PrintAuditHuman(w io.Writer, results []engine.AuditResult, color, silent, verbose bool) (pass, fail, skip, errs int) {
	dim := func(s string) string {
		if !color {
			return s
		}
		return colorGray + s + colorReset
	}

	failBySeverity := map[rules.Severity]int{}
	waived := 0
	for _, r := range results {
		switch r.Result.Status {
		case actions.StatusPass:
			pass++
			if silent {
				continue
			}
		case actions.StatusFail:
			if r.Waived() {
				waived++
				if silent {
					continue
				}
				break
			}
			fail++
			failBySeverity[r.Rule.Info.Severity]++
		case actions.StatusSkip:
			skip++
			if silent {
				continue
			}
		default:
			errs++
		}

		c0, c1 := statusColor(r.Result.Status, color)
		label := statusLabel(r.Result.Status)
		if r.Waived() {
			label = "WAIVED"
			if color {
				c0, c1 = colorCyan, colorReset
			}
		}
		trust := ""
		if r.Rule.Trust == rules.TrustCommunity {
			trust = dim(" [community]")
		}
		fmt.Fprintf(w, "%s%-6s%s %-36s %-6s %-8s %s%s\n",
			c0, label, c1, r.Rule.ID, string(r.Rule.Category), string(r.Rule.Info.Severity), r.Result.Message, trust)

		if verbose && r.Result.Detail != "" {
			fmt.Fprintf(w, "       %s\n", dim("detail: "+r.Result.Detail))
		}
		if r.Waived() {
			fmt.Fprintf(w, "       %s\n", dim(fmt.Sprintf("-> waived by %s until %s: %s", r.Waiver.ApprovedBy, r.Waiver.ExpiresOn(), r.Waiver.Reason)))
		} else if r.Result.Status == actions.StatusFail {
			rem := strings.TrimSpace(r.Rule.Info.Remediation)
			if rem != "" {
				fmt.Fprintf(w, "       %s\n", dim("-> "+rem))
			}
		}
	}
	if silent {
		return
	}
	bold := func(s string) string {
		if !color {
			return s
		}
		return colorBold + s + colorReset
	}
	waivedNote := ""
	if waived > 0 {
		waivedNote = fmt.Sprintf(", %d waived", waived)
	}
	fmt.Fprintf(w, "\n%s %d passed, %d failed%s, %d skipped, %d errored (of %d checks)\n",
		bold("Summary:"), pass, fail, waivedNote, skip, errs, len(results))

	tiers := []struct {
		sev         rules.Severity
		label       string
		activeColor string
	}{
		{rules.SeverityCritical, "critical", colorBold + colorRed},
		{rules.SeverityHigh, "high", colorRed},
		{rules.SeverityMedium, "medium", colorYellow},
		{rules.SeverityLow, "low", colorCyan},
	}
	parts := make([]string, 0, len(tiers)+1)
	for _, t := range tiers {
		parts = append(parts, formatFindingCount(failBySeverity[t.sev], t.label, t.activeColor, color))
	}
	if infoCount := failBySeverity[rules.SeverityInfo]; infoCount > 0 {
		parts = append(parts, formatFindingCount(infoCount, "info", colorCyan, color))
	}
	fmt.Fprintf(w, "%s %s\n", bold("Findings:"), strings.Join(parts, ", "))
	return
}

// AuditJSON is the JSON-serializable shape of one audit result.
type AuditJSON struct {
	ID             string              `json:"id"`
	Category       string              `json:"category"`
	Name           string              `json:"name"`
	Author         string              `json:"author,omitempty"`
	Severity       string              `json:"severity"`
	Tags           []string            `json:"tags,omitempty"`
	Remediation    string              `json:"remediation,omitempty"`
	References     []string            `json:"references,omitempty"`
	Classification map[string][]string `json:"classification,omitempty"`
	Trust          string              `json:"trust"`
	Status         string              `json:"status"`
	Message        string              `json:"message"`
	Detail         string              `json:"detail,omitempty"`
	Waiver         *WaiverJSON         `json:"waiver,omitempty"`
}

// WaiverJSON describes the waiver attached to a failing check. The status of
// a check whose waiver is in force is "waived"; if the waiver has lapsed the
// status stays "fail" and Expired is true.
type WaiverJSON struct {
	Reason     string `json:"reason"`
	ApprovedBy string `json:"approved_by"`
	Expires    string `json:"expires"`
	Expired    bool   `json:"expired"`
}

func toAuditJSON(r engine.AuditResult) AuditJSON {
	status := string(r.Result.Status)
	var wv *WaiverJSON
	if r.Waiver != nil {
		wv = &WaiverJSON{
			Reason:     r.Waiver.Reason,
			ApprovedBy: r.Waiver.ApprovedBy,
			Expires:    r.Waiver.ExpiresOn(),
			Expired:    r.WaiverExpired,
		}
		if r.Waived() {
			status = "waived"
		}
	}
	return AuditJSON{
		ID:             r.Rule.ID,
		Category:       string(r.Rule.Category),
		Name:           r.Rule.Info.Name,
		Author:         r.Rule.Info.Author,
		Severity:       string(r.Rule.Info.Severity),
		Tags:           r.Rule.Info.Tags,
		Remediation:    strings.TrimSpace(r.Rule.Info.Remediation),
		References:     r.Rule.Info.References,
		Classification: r.Rule.Info.Classification,
		Trust:          string(r.Rule.Trust),
		Status:         status,
		Message:        r.Result.Message,
		Detail:         r.Result.Detail,
		Waiver:         wv,
	}
}

// PrintAuditJSON writes all results as an indented JSON array.
func PrintAuditJSON(w io.Writer, results []engine.AuditResult) error {
	out := make([]AuditJSON, 0, len(results))
	for _, r := range results {
		out = append(out, toAuditJSON(r))
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// PrintAuditJSONL writes one JSON object per line (Nuclei -jsonl style).
// When silent is true, passing and skipped results are omitted.
func PrintAuditJSONL(w io.Writer, results []engine.AuditResult, silent bool) error {
	enc := json.NewEncoder(w)
	for _, r := range results {
		if silent && (r.Result.Status == actions.StatusPass || r.Result.Status == actions.StatusSkip || r.Waived()) {
			continue
		}
		if err := enc.Encode(toAuditJSON(r)); err != nil {
			return err
		}
	}
	return nil
}

// Divider is a small helper used by list/fix output for section headers.
func Divider(title string, color bool) string {
	if !color {
		return title + "\n" + strings.Repeat("-", len(title))
	}
	return colorBold + title + colorReset + "\n" + strings.Repeat("-", len(title))
}
