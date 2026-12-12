package report

import (
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
)

// HTMLMeta describes the host and run an HTML report was produced for. All
// fields are optional; empty ones are simply left out of the page.
type HTMLMeta struct {
	ToolVersion      string
	TemplatesVersion string
	Hostname         string
	OS               string
	GeneratedAt      time.Time
}

// htmlSummary holds the headline numbers shown at the top of the report.
type htmlSummary struct {
	Pass, Fail, Skip, Err, Waived, Total int
	// Score is the share of applicable checks (pass + fail + error) that
	// passed, 0-100. HasScore is false when nothing was applicable.
	Score    int
	HasScore bool
	// Grade drives the colour of the score ring: good, warn or bad.
	Grade string
	// BySeverity counts failing checks per severity, most severe first.
	BySeverity []htmlSeverityCount
}

type htmlSeverityCount struct {
	Severity string
	Count    int
}

type htmlCheck struct {
	ID          string
	Name        string
	Category    string
	Severity    string
	Status      string
	StatusClass string
	Message     string
	Detail      string
	Remediation string
	References  []string
	Community   bool
	// Waiver details, set only for a failing check covered by a waiver.
	WaiverReason string
	WaiverBy     string
	WaiverUntil  string
}

type htmlPage struct {
	Meta     HTMLMeta
	Time     string
	Summary  htmlSummary
	Findings []htmlCheck // failed and errored checks, most severe first
	Passed   []htmlCheck
	Skipped  []htmlCheck
	Waived   []htmlCheck // failing checks covered by a waiver in force
}

var htmlSeverityOrder = []rules.Severity{
	rules.SeverityCritical,
	rules.SeverityHigh,
	rules.SeverityMedium,
	rules.SeverityLow,
	rules.SeverityInfo,
}

func toHTMLCheck(r engine.AuditResult) htmlCheck {
	c := htmlCheck{
		ID:          r.Rule.ID,
		Name:        r.Rule.Info.Name,
		Category:    string(r.Rule.Category),
		Severity:    string(r.Rule.Info.Severity),
		Status:      statusLabel(r.Result.Status),
		StatusClass: strings.ToLower(statusLabel(r.Result.Status)),
		Message:     r.Result.Message,
		Detail:      r.Result.Detail,
		Remediation: strings.TrimSpace(r.Rule.Info.Remediation),
		References:  r.Rule.Info.References,
		Community:   r.Rule.Trust == rules.TrustCommunity,
	}
	if r.Waived() {
		c.Status, c.StatusClass = "WAIVED", "waived"
		c.WaiverReason, c.WaiverBy, c.WaiverUntil = r.Waiver.Reason, r.Waiver.ApprovedBy, r.Waiver.ExpiresOn()
	}
	return c
}

func buildHTMLPage(results []engine.AuditResult, meta HTMLMeta) htmlPage {
	page := htmlPage{Meta: meta}
	if !meta.GeneratedAt.IsZero() {
		page.Time = meta.GeneratedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	}

	// Sort a copy: most severe first, then by id, so the report is stable.
	sorted := make([]engine.AuditResult, len(results))
	copy(sorted, results)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := sorted[i].Rule.Info.Severity.Rank(), sorted[j].Rule.Info.Severity.Rank()
		if ri != rj {
			return ri < rj
		}
		return sorted[i].Rule.ID < sorted[j].Rule.ID
	})

	sum := &page.Summary
	failBySev := map[rules.Severity]int{}
	for _, r := range sorted {
		c := toHTMLCheck(r)
		switch r.Result.Status {
		case actions.StatusPass:
			sum.Pass++
			page.Passed = append(page.Passed, c)
		case actions.StatusFail:
			if r.Waived() {
				sum.Waived++
				page.Waived = append(page.Waived, c)
				break
			}
			sum.Fail++
			failBySev[r.Rule.Info.Severity]++
			page.Findings = append(page.Findings, c)
		case actions.StatusSkip:
			sum.Skip++
			page.Skipped = append(page.Skipped, c)
		default:
			sum.Err++
			page.Findings = append(page.Findings, c)
		}
	}
	sum.Total = len(sorted)

	if applicable := sum.Pass + sum.Fail + sum.Err; applicable > 0 {
		sum.HasScore = true
		sum.Score = sum.Pass * 100 / applicable
	}
	switch {
	case !sum.HasScore:
		sum.Grade = "none"
	case failBySev[rules.SeverityCritical] > 0 || sum.Score < 60:
		sum.Grade = "bad"
	case sum.Score < 90:
		sum.Grade = "warn"
	default:
		sum.Grade = "good"
	}

	for _, sev := range htmlSeverityOrder {
		if n := failBySev[sev]; n > 0 || sev != rules.SeverityInfo {
			sum.BySeverity = append(sum.BySeverity, htmlSeverityCount{Severity: string(sev), Count: n})
		}
	}
	return page
}

// PrintAuditHTML writes a self-contained HTML report (inline CSS, no
// scripts, no external requests) for the given audit results. Every value
// is escaped by html/template, and a restrictive Content-Security-Policy is
// embedded, so rule text or config contents can't inject markup.
func PrintAuditHTML(w io.Writer, results []engine.AuditResult, meta HTMLMeta) error {
	if err := htmlTmpl.Execute(w, buildHTMLPage(results, meta)); err != nil {
		return fmt.Errorf("render html report: %w", err)
	}
	return nil
}

var htmlTmpl = template.Must(template.New("report").Parse(htmlSource))

const htmlSource = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="color-scheme" content="light dark">
<title>hardness audit report{{if .Meta.Hostname}} - {{.Meta.Hostname}}{{end}}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--text:#1b1f24;--muted:#5d6672;--line:#e1e5ea;
--good:#1a7f37;--warn:#b7791f;--bad:#cf222e;--crit:#8e1119;--info:#0969da;--gray:#6e7781}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--text:#e6edf3;--muted:#9aa4af;--line:#2b323b;
--good:#3fb950;--warn:#d29922;--bad:#f85149;--crit:#ff7b72;--info:#58a6ff;--gray:#8b949e}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 48px}
h1{margin:0 0 4px;font-size:24px}
h2{margin:32px 0 12px;font-size:18px}
.sub{color:var(--muted);font-size:13px}
.sub span{margin-right:14px;white-space:nowrap}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.top{display:flex;gap:20px;align-items:center;flex-wrap:wrap;margin-top:20px}
.ring{width:112px;height:112px;border-radius:50%;display:grid;place-items:center;flex:none;
background:conic-gradient(var(--ring) calc(var(--pct)*1%),var(--line) 0)}
.ring div{width:84px;height:84px;border-radius:50%;background:var(--card);display:grid;place-items:center;
text-align:center;line-height:1.1;font-size:26px;font-weight:700}
.ring small{display:block;font-size:11px;font-weight:400;color:var(--muted)}
.ring.good{--ring:var(--good)}.ring.warn{--ring:var(--warn)}.ring.bad{--ring:var(--bad)}.ring.none{--ring:var(--gray)}
.stats{display:flex;gap:10px;flex-wrap:wrap;flex:1}
.stat{flex:1;min-width:96px;border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.stat b{display:block;font-size:22px}
.stat.waived b{color:var(--info)}.stat.pass b{color:var(--good)}.stat.fail b{color:var(--bad)}.stat.error b{color:var(--warn)}.stat.skip b{color:var(--gray)}
.sev{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
.badge{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;border:1px solid currentColor}
.badge.critical{color:var(--crit)}.badge.high{color:var(--bad)}.badge.medium{color:var(--warn)}
.badge.low{color:var(--info)}.badge.info,.badge.skip{color:var(--gray)}
.badge.waived{color:var(--info)}.badge.pass{color:var(--good)}.badge.fail{color:var(--bad)}.badge.error{color:var(--warn)}
.badge.zero{opacity:.45}
.finding{margin-bottom:12px;border-left:4px solid var(--gray)}
.finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--bad)}
.finding.medium{border-left-color:var(--warn)}.finding.low{border-left-color:var(--info)}
.finding header{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.finding h3{margin:0;font-size:15px}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.id{color:var(--muted)}
.fix{margin:10px 0 0;padding:8px 10px;border-radius:6px;background:var(--bg);white-space:pre-wrap}
.detail{margin:8px 0 0;color:var(--muted);white-space:pre-wrap;word-break:break-word}
.refs{margin:8px 0 0;padding-left:18px;font-size:13px}
a{color:var(--info)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}
details{margin-top:12px}
summary{cursor:pointer;font-weight:600;padding:4px 0}
.empty{color:var(--good);font-weight:600}
footer{margin-top:36px;color:var(--muted);font-size:12px}
@media print{body{background:#fff}.card{break-inside:avoid}}
</style>
</head>
<body>
<main>
<h1>hardness audit report</h1>
<div class="sub">
{{if .Meta.Hostname}}<span>Host: <b>{{.Meta.Hostname}}</b></span>{{end}}
{{if .Meta.OS}}<span>System: {{.Meta.OS}}</span>{{end}}
{{if .Time}}<span>Generated: {{.Time}}</span>{{end}}
{{if .Meta.ToolVersion}}<span>hardness {{.Meta.ToolVersion}}</span>{{end}}
{{if .Meta.TemplatesVersion}}<span>templates {{.Meta.TemplatesVersion}}</span>{{end}}
</div>

<section class="card top">
<div class="ring {{.Summary.Grade}}" style="--pct:{{.Summary.Score}}"><div><span>{{if .Summary.HasScore}}{{.Summary.Score}}%{{else}}n/a{{end}}<small>passing</small></span></div></div>
<div style="flex:1;min-width:240px">
<div class="stats">
<div class="stat pass"><b>{{.Summary.Pass}}</b>passed</div>
<div class="stat fail"><b>{{.Summary.Fail}}</b>failed</div>
<div class="stat error"><b>{{.Summary.Err}}</b>errored</div>
<div class="stat skip"><b>{{.Summary.Skip}}</b>skipped</div>
{{if .Summary.Waived}}<div class="stat waived"><b>{{.Summary.Waived}}</b>waived</div>{{end}}
</div>
<div class="sev">
{{range .Summary.BySeverity}}<span class="badge {{.Severity}}{{if eq .Count 0}} zero{{end}}">{{.Count}} {{.Severity}}</span>{{end}}
</div>
</div>
</section>

<h2>Findings ({{len .Findings}})</h2>
{{if not .Findings}}<p class="empty">No failing checks. Nothing to fix.</p>{{end}}
{{range .Findings}}
<article class="card finding {{.Severity}}">
<header>
<span class="badge {{.Severity}}">{{.Severity}}</span>
<span class="badge {{.StatusClass}}">{{.Status}}</span>
<h3>{{if .Name}}{{.Name}}{{else}}{{.ID}}{{end}}</h3>
{{if .Community}}<span class="badge info">community</span>{{end}}
</header>
<div class="id mono">{{.ID}} &middot; {{.Category}}</div>
<div>{{.Message}}</div>
{{if .Detail}}<div class="detail mono">{{.Detail}}</div>{{end}}
{{if .Remediation}}<div class="fix mono"><b>Fix:</b> {{.Remediation}}</div>{{end}}
{{if .References}}<ul class="refs">{{range .References}}<li><a href="{{.}}" rel="noopener noreferrer">{{.}}</a></li>{{end}}</ul>{{end}}
</article>
{{end}}

{{if .Waived}}
<details open>
<summary>Waived checks ({{len .Waived}}) - accepted exceptions, not counted as failures</summary>
<table>
<tr><th>Check</th><th>Severity</th><th>Result</th><th>Reason</th><th>Approved by</th><th>Until</th></tr>
{{range .Waived}}<tr><td class="mono">{{.ID}}</td><td>{{.Severity}}</td><td>{{.Message}}</td><td>{{.WaiverReason}}</td><td>{{.WaiverBy}}</td><td>{{.WaiverUntil}}</td></tr>
{{end}}</table>
</details>
{{end}}

{{if .Passed}}
<details>
<summary>Passed checks ({{len .Passed}})</summary>
<table>
<tr><th>Check</th><th>Category</th><th>Severity</th><th>Result</th></tr>
{{range .Passed}}<tr><td class="mono">{{.ID}}</td><td>{{.Category}}</td><td>{{.Severity}}</td><td>{{.Message}}</td></tr>
{{end}}</table>
</details>
{{end}}

{{if .Skipped}}
<details>
<summary>Skipped checks ({{len .Skipped}})</summary>
<table>
<tr><th>Check</th><th>Category</th><th>Severity</th><th>Reason</th></tr>
{{range .Skipped}}<tr><td class="mono">{{.ID}}</td><td>{{.Category}}</td><td>{{.Severity}}</td><td>{{.Message}}</td></tr>
{{end}}</table>
</details>
{{end}}

<footer>Generated by hardness. Read-only audit: no changes were made to this system. This file can contain details about the host's configuration, so share it carefully.</footer>
</main>
</body>
</html>
`
