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

func sarifRule1(id string, sev rules.Severity, detect rules.ActionSpec) rules.LoadedRule {
	return rules.LoadedRule{
		Rule: rules.Rule{
			ID:       id,
			Category: rules.CategoryFix,
			Info: rules.Info{
				Name:        "Name of " + id,
				Description: "Describes " + id,
				Severity:    sev,
				Remediation: "Fix " + id,
				References:  []string{"CIS Benchmark section 1", "https://example.com/" + id},
				Tags:        []string{"ssh", "linux"},
				Classification: map[string][]string{
					"cwe": {"CWE-732"},
					"cis": {"5.2.17"},
				},
			},
			Detect: detect,
		},
		Trust: rules.TrustBuiltin,
	}
}

func decodeSARIF(t *testing.T, results []engine.AuditResult, meta RunMeta) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if err := PrintAuditSARIF(&buf, results, meta, nil); err != nil {
		t.Fatalf("PrintAuditSARIF: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	return doc
}

func sarifRun0(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	runs, ok := doc["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected exactly one run, got %v", doc["runs"])
	}
	return runs[0].(map[string]any)
}

func TestPrintAuditSARIF_OnlyFailuresAreResults(t *testing.T) {
	pathDetect := rules.ActionSpec{Type: "file-permission", Params: map[string]any{"path": "/etc/shadow", "mode": "0640"}}
	results := []engine.AuditResult{
		{Rule: sarifRule1("r-pass", rules.SeverityHigh, pathDetect), Result: actions.DetectResult{Status: actions.StatusPass, Message: "ok"}},
		{Rule: sarifRule1("r-skip", rules.SeverityHigh, pathDetect), Result: actions.DetectResult{Status: actions.StatusSkip, Message: "n/a"}},
		{Rule: sarifRule1("r-crit", rules.SeverityCritical, pathDetect), Result: actions.DetectResult{Status: actions.StatusFail, Message: "mode 0644", Detail: "want 0640"}},
		{Rule: sarifRule1("r-med", rules.SeverityMedium, rules.ActionSpec{Type: "sysctl", Params: map[string]any{"key": "net.ipv4.ip_forward"}}), Result: actions.DetectResult{Status: actions.StatusFail, Message: "is 1"}},
		{Rule: sarifRule1("r-low", rules.SeverityLow, pathDetect), Result: actions.DetectResult{Status: actions.StatusFail, Message: "x"}},
		{Rule: sarifRule1("r-err", rules.SeverityHigh, pathDetect), Result: actions.DetectResult{Status: actions.StatusError, Message: "cannot read"}},
	}
	meta := RunMeta{
		ToolVersion:      "1.2.3",
		TemplatesVersion: "9.9.9",
		Hostname:         "host1",
		OS:               "Test OS",
		GeneratedAt:      time.Date(2026, 12, 12, 3, 4, 5, 0, time.UTC),
	}
	doc := decodeSARIF(t, results, meta)

	if doc["version"] != "2.1.0" || !strings.Contains(doc["$schema"].(string), "sarif-2.1.0") {
		t.Fatalf("bad version/schema: %v %v", doc["version"], doc["$schema"])
	}
	run := sarifRun0(t, doc)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "hardness" || driver["version"] != "1.2.3" {
		t.Fatalf("bad driver: %v", driver)
	}

	res := run["results"].([]any)
	if len(res) != 3 {
		t.Fatalf("want 3 results (fails only), got %d", len(res))
	}
	wantLevel := map[string]string{"r-crit": "error", "r-med": "warning", "r-low": "note"}
	ruleList := driver["rules"].([]any)
	for _, raw := range res {
		r := raw.(map[string]any)
		id := r["ruleId"].(string)
		if r["level"] != wantLevel[id] {
			t.Errorf("%s: level %v want %s", id, r["level"], wantLevel[id])
		}
		idx := int(r["ruleIndex"].(float64))
		if ruleList[idx].(map[string]any)["id"] != id {
			t.Errorf("%s: ruleIndex %d points at %v", id, idx, ruleList[idx].(map[string]any)["id"])
		}
		if fp := r["partialFingerprints"].(map[string]any)["hardnessRuleHost/v1"].(string); len(fp) != 32 {
			t.Errorf("%s: fingerprint %q", id, fp)
		}
	}

	// The errored check is a tool notification, never a finding, and its rule
	// is in the rules list so the notification can reference it.
	inv := run["invocations"].([]any)[0].(map[string]any)
	if inv["executionSuccessful"] != true || inv["machine"] != "host1" || inv["startTimeUtc"] != "2026-12-12T03:04:05Z" {
		t.Fatalf("bad invocation: %v", inv)
	}
	notes := inv["toolExecutionNotifications"].([]any)
	if len(notes) != 1 {
		t.Fatalf("want 1 notification, got %d", len(notes))
	}
	link := notes[0].(map[string]any)["associatedRule"].(map[string]any)
	if ruleList[int(link["index"].(float64))].(map[string]any)["id"] != "r-err" || link["id"] != "r-err" {
		t.Fatalf("notification does not reference r-err: %v", link)
	}
	for _, raw := range res {
		if raw.(map[string]any)["ruleId"] == "r-err" {
			t.Fatal("errored check must not be reported as a result")
		}
	}

	checks := run["properties"].(map[string]any)["checks"].(map[string]any)
	if checks["total"] != 6.0 || checks["passed"] != 1.0 || checks["failed"] != 3.0 || checks["skipped"] != 1.0 || checks["errored"] != 1.0 {
		t.Fatalf("bad check counts: %v", checks)
	}
}

func TestPrintAuditSARIF_RuleMetadataAndLocations(t *testing.T) {
	pathDetect := rules.ActionSpec{Type: "file-permission", Params: map[string]any{"path": "/etc/shadow", "mode": "0640"}}
	noPath := rules.ActionSpec{Type: "sysctl", Params: map[string]any{"key": "k"}}
	globPath := rules.ActionSpec{Type: "file-permission", Params: map[string]any{"path": "/etc/*.conf", "mode": "0644"}}
	results := []engine.AuditResult{
		{Rule: sarifRule1("with-path", rules.SeverityHigh, pathDetect), Result: actions.DetectResult{Status: actions.StatusFail, Message: "bad"}},
		{Rule: sarifRule1("no-path", rules.SeverityInfo, noPath), Result: actions.DetectResult{Status: actions.StatusFail, Message: "bad"}},
		{Rule: sarifRule1("glob-path", rules.SeverityHigh, globPath), Result: actions.DetectResult{Status: actions.StatusFail, Message: "bad"}},
	}
	doc := decodeSARIF(t, results, RunMeta{Hostname: "h"})
	run := sarifRun0(t, doc)
	res := run["results"].([]any)
	rl := run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)

	loc := func(i int) map[string]any { return res[i].(map[string]any)["locations"].([]any)[0].(map[string]any) }
	phys, ok := loc(0)["physicalLocation"].(map[string]any)
	if !ok || phys["artifactLocation"].(map[string]any)["uri"] != "file:///etc/shadow" {
		t.Fatalf("expected file:///etc/shadow physical location, got %v", loc(0))
	}
	if _, has := loc(1)["physicalLocation"]; has {
		t.Fatal("template without a path param must not get a physical location")
	}
	if _, has := loc(2)["physicalLocation"]; has {
		t.Fatal("a glob path is not one concrete file and must not become a location")
	}
	logical := loc(0)["logicalLocations"].([]any)[0].(map[string]any)
	if logical["name"] != "h" || logical["kind"] != "resource" {
		t.Fatalf("bad logical location: %v", logical)
	}

	first := rl[0].(map[string]any)
	if first["helpUri"] != "https://example.com/with-path" {
		t.Errorf("helpUri should be the first http(s) reference, got %v", first["helpUri"])
	}
	if first["help"].(map[string]any)["text"] != "Fix with-path" {
		t.Errorf("help should be the remediation, got %v", first["help"])
	}
	props := first["properties"].(map[string]any)
	if props["security-severity"] != "8.0" {
		t.Errorf("high severity should map to 8.0, got %v", props["security-severity"])
	}
	tags := map[string]bool{}
	for _, tg := range props["tags"].([]any) {
		tags[tg.(string)] = true
	}
	for _, want := range []string{"security", "ssh", "linux", "external/cwe/cwe-732", "external/cis/5.2.17"} {
		if !tags[want] {
			t.Errorf("missing tag %q in %v", want, props["tags"])
		}
	}
	// Info severity carries no numeric score so consumers fall back to level.
	if _, has := rl[1].(map[string]any)["properties"].(map[string]any)["security-severity"]; has {
		t.Error("info severity must not carry a security-severity")
	}
}

func TestPrintAuditSARIF_NoFindingsStillEmitsArrays(t *testing.T) {
	results := []engine.AuditResult{
		{Rule: sarifRule1("ok", rules.SeverityHigh, rules.ActionSpec{Type: "sysctl"}), Result: actions.DetectResult{Status: actions.StatusPass, Message: "ok"}},
	}
	var buf bytes.Buffer
	if err := PrintAuditSARIF(&buf, results, RunMeta{}, nil); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// SARIF validators require these to be arrays, never null.
	if !strings.Contains(out, `"results": []`) || !strings.Contains(out, `"rules": []`) {
		t.Fatalf("results and rules must be empty arrays, got:\n%s", out)
	}
	if strings.Contains(out, "null") {
		t.Fatalf("output must not contain null:\n%s", out)
	}
	if strings.Contains(out, `"machine"`) || strings.Contains(out, `"startTimeUtc"`) {
		t.Fatalf("empty meta fields must be omitted:\n%s", out)
	}
}

func TestPrintAuditSARIF_FingerprintIsStablePerRuleAndHost(t *testing.T) {
	a := sarifFingerprintFor("rule-a", "host1")
	if a != sarifFingerprintFor("rule-a", "host1") {
		t.Fatal("fingerprint must be deterministic")
	}
	if a == sarifFingerprintFor("rule-b", "host1") || a == sarifFingerprintFor("rule-a", "host2") {
		t.Fatal("fingerprint must differ by rule and by host")
	}
}

func TestSarifLevelMapping(t *testing.T) {
	for sev, want := range map[rules.Severity]string{
		rules.SeverityCritical: "error", rules.SeverityHigh: "error",
		rules.SeverityMedium: "warning", rules.SeverityLow: "note", rules.SeverityInfo: "note",
	} {
		if got := sarifLevel(sev); got != want {
			t.Errorf("sarifLevel(%s) = %s, want %s", sev, got, want)
		}
	}
}
