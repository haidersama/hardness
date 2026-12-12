package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

// RunMeta describes the host and run a report was produced for. All fields
// are optional.
type RunMeta = HTMLMeta

const (
	sarifSchema      = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion     = "2.1.0"
	sarifToolURI     = "https://github.com/haidersama/hardness"
	sarifFingerprint = "hardnessRuleHost/v1"
)

// The types below are the subset of SARIF 2.1.0 that hardness emits.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      *sarifText     `json:"fullDescription,omitempty"`
	Help                 *sarifText     `json:"help,omitempty"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	StartTimeUTC               string              `json:"startTimeUtc,omitempty"`
	Machine                    string              `json:"machine,omitempty"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Message        sarifText     `json:"message"`
	Level          string        `json:"level"`
	AssociatedRule sarifRuleLink `json:"associatedRule"`
}

type sarifRuleLink struct {
	ID    string `json:"id"`
	Index int    `json:"index"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

// sarifSuppression marks a result as an accepted exception (a waiver).
type sarifSuppression struct {
	Kind          string         `json:"kind"`
	Status        string         `json:"status"`
	Justification string         `json:"justification"`
	Properties    map[string]any `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// sarifLevel maps a template severity onto a SARIF result level.
func sarifLevel(s rules.Severity) string {
	switch s {
	case rules.SeverityCritical, rules.SeverityHigh:
		return "error"
	case rules.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// sarifSecuritySeverity is the numeric 0-10 score GitHub code scanning (and
// other tools) read from a rule's "security-severity" property. Info-level
// templates get none, so those tools fall back to the result level.
func sarifSecuritySeverity(s rules.Severity) string {
	switch s {
	case rules.SeverityCritical:
		return "9.5"
	case rules.SeverityHigh:
		return "8.0"
	case rules.SeverityMedium:
		return "5.5"
	case rules.SeverityLow:
		return "3.0"
	default:
		return ""
	}
}

// sarifTags builds a rule's tag list: the template tags, the "security" tag
// that code-scanning consumers require before they show a severity, and one
// "external/<standard>/<id>" tag per classification entry (CWE ids follow
// GitHub's "external/cwe/cwe-NNN" form).
func sarifTags(info rules.Info) []string {
	seen := map[string]bool{"security": true}
	tags := []string{"security"}
	add := func(t string) {
		if t != "" && !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	for _, t := range info.Tags {
		add(t)
	}
	keys := make([]string, 0, len(info.Classification))
	for k := range info.Classification {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, id := range info.Classification[k] {
			add("external/" + strings.ToLower(k) + "/" + strings.ToLower(id))
		}
	}
	return tags
}

// sarifHelpURI returns the first http(s) reference of a template, if any.
func sarifHelpURI(info rules.Info) string {
	for _, ref := range info.References {
		ref = strings.TrimSpace(ref)
		if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
			return ref
		}
	}
	return ""
}

func buildSarifRule(r rules.LoadedRule) sarifRule {
	info := r.Info
	rule := sarifRule{
		ID:                   r.ID,
		Name:                 info.Name,
		ShortDescription:     sarifText{Text: info.Name},
		DefaultConfiguration: sarifConfig{Level: sarifLevel(info.Severity)},
		HelpURI:              sarifHelpURI(info),
	}
	if d := strings.TrimSpace(info.Description); d != "" {
		rule.FullDescription = &sarifText{Text: d}
	}
	help := strings.TrimSpace(info.Remediation)
	if help == "" {
		help = strings.TrimSpace(info.Description)
	}
	if help != "" {
		rule.Help = &sarifText{Text: help}
	}
	props := map[string]any{
		"tags":      sarifTags(info),
		"precision": "very-high",
		"category":  string(r.Category),
	}
	if ss := sarifSecuritySeverity(info.Severity); ss != "" {
		props["security-severity"] = ss
	}
	rule.Properties = props
	return rule
}

// detectFileURI returns a file:// URI for the file a template's detect step
// inspects, or "" when the template does not name one concrete absolute path.
func detectFileURI(r rules.Rule) string {
	act, ok := actions.Lookup(r.Detect.Type)
	if !ok || act.PathParam == "" {
		return ""
	}
	p, ok := r.Detect.Params[act.PathParam].(string)
	if !ok || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "*?[") {
		return ""
	}
	u := url.URL{Scheme: "file", Path: p}
	return u.String()
}

func sarifFingerprintFor(ruleID, host string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + host))
	return hex.EncodeToString(sum[:16])
}

// PrintAuditSARIF writes the audit results as a SARIF 2.1.0 log. When
// standardKeys names benchmarks hardness knows, the run properties also carry
// a per-benchmark summary (see StandardSummary).
//
// Only findings are reported as results: each failing check becomes one
// result. Passing and skipped checks are not findings, so they are counted
// in the run properties instead. A check that could not be evaluated is not
// a finding either; it is reported as a tool execution notification so it
// cannot be mistaken for a vulnerability. A failing check covered by a waiver
// in force stays in the log but carries an accepted suppression with the
// waiver's reason, so tools show it as dismissed rather than open.
func PrintAuditSARIF(w io.Writer, results []engine.AuditResult, meta RunMeta, standardKeys []string) error {
	var (
		sarifRules []sarifRule
		index      = map[string]int{}
		findings   = []sarifResult{}
		notes      []sarifNotification
		pass, fail int
		skip, errs int
		waived     int
	)
	ruleIndex := func(r rules.LoadedRule) int {
		if i, ok := index[r.ID]; ok {
			return i
		}
		index[r.ID] = len(sarifRules)
		sarifRules = append(sarifRules, buildSarifRule(r))
		return index[r.ID]
	}

	for _, ar := range results {
		r := ar.Rule
		switch ar.Result.Status {
		case actions.StatusPass:
			pass++
			continue
		case actions.StatusSkip:
			skip++
			continue
		case actions.StatusError:
			errs++
			text := r.Info.Name
			if m := strings.TrimSpace(ar.Result.Message); m != "" {
				text += ": " + m
			}
			i := ruleIndex(r)
			notes = append(notes, sarifNotification{
				Message:        sarifText{Text: text},
				Level:          "error",
				AssociatedRule: sarifRuleLink{ID: r.ID, Index: i},
			})
			continue
		}

		if ar.Waived() {
			waived++
		} else {
			fail++
		}
		text := r.Info.Name
		if m := strings.TrimSpace(ar.Result.Message); m != "" {
			text += ": " + m
		}
		loc := sarifLocation{}
		if uri := detectFileURI(r.Rule); uri != "" {
			loc.PhysicalLocation = &sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}
		}
		if meta.Hostname != "" {
			loc.LogicalLocations = []sarifLogicalLocation{{
				Name:               meta.Hostname,
				FullyQualifiedName: meta.Hostname,
				Kind:               "resource",
			}}
		}
		locations := []sarifLocation{}
		if loc.PhysicalLocation != nil || len(loc.LogicalLocations) > 0 {
			locations = append(locations, loc)
		}
		props := map[string]any{
			"severity": string(r.Info.Severity),
			"category": string(r.Category),
			"trust":    string(r.Trust),
		}
		if d := strings.TrimSpace(ar.Result.Detail); d != "" {
			props["detail"] = d
		}
		var suppressions []sarifSuppression
		if ar.Waiver != nil {
			props["waiverExpires"] = ar.Waiver.ExpiresOn()
			if ar.WaiverExpired {
				props["waiverExpired"] = true
			} else {
				suppressions = []sarifSuppression{{
					Kind:          "external",
					Status:        "accepted",
					Justification: ar.Waiver.Reason,
					Properties:    map[string]any{"approvedBy": ar.Waiver.ApprovedBy, "expires": ar.Waiver.ExpiresOn()},
				}}
			}
		}
		findings = append(findings, sarifResult{
			RuleID:              r.ID,
			RuleIndex:           ruleIndex(r),
			Level:               sarifLevel(r.Info.Severity),
			Message:             sarifText{Text: text},
			Locations:           locations,
			PartialFingerprints: map[string]string{sarifFingerprint: sarifFingerprintFor(r.ID, meta.Hostname)},
			Suppressions:        suppressions,
			Properties:          props,
		})
	}

	inv := sarifInvocation{
		ExecutionSuccessful:        true,
		Machine:                    meta.Hostname,
		ToolExecutionNotifications: notes,
	}
	if !meta.GeneratedAt.IsZero() {
		inv.StartTimeUTC = meta.GeneratedAt.UTC().Format(time.RFC3339)
	}

	runProps := map[string]any{
		"checks": map[string]int{
			"total": len(results), "passed": pass, "failed": fail, "skipped": skip, "errored": errs,
		},
	}
	if waived > 0 {
		runProps["checks"].(map[string]int)["waived"] = waived
	}
	if meta.TemplatesVersion != "" {
		runProps["templatesVersion"] = meta.TemplatesVersion
	}
	if meta.OS != "" {
		runProps["os"] = meta.OS
	}
	if sums := SummarizeStandards(results, standardKeys); len(sums) > 0 {
		runProps["standards"] = standardsProperties(sums)
	}

	if sarifRules == nil {
		sarifRules = []sarifRule{}
	}
	doc := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "hardness",
				Version:        meta.ToolVersion,
				InformationURI: sarifToolURI,
				Rules:          sarifRules,
			}},
			Invocations: []sarifInvocation{inv},
			Results:     findings,
			Properties:  runProps,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}
