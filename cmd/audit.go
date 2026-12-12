package cmd

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/banner"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/policy"
	"github.com/haidersama/hardness/internal/report"
	"github.com/haidersama/hardness/internal/tmplstore"
)

// writeHTMLReport renders the audit results to path as a self-contained HTML
// file. It writes to a temporary file in the same directory and renames it
// into place, so a partial report is never left behind and a pre-existing
// symlink at path is replaced rather than followed. The file is created with
// mode 0600 because a report describes the host's configuration.
func writeHTMLReport(path string, results []engine.AuditResult) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".hardness-report-*.html")
	if err != nil {
		return fmt.Errorf("create html report: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if err := report.PrintAuditHTML(tmp, results, reportMeta()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write html report: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("write html report: %w", err)
	}
	return nil
}

func reportMeta() report.HTMLMeta {
	host, _ := os.Hostname()
	return report.HTMLMeta{
		ToolVersion:      toolVersion,
		TemplatesVersion: tmplstore.Active().Version,
		Hostname:         host,
		OS:               osDescription(),
		GeneratedAt:      time.Now(),
	}
}

// osDescription returns the distribution's PRETTY_NAME from /etc/os-release
// (for example "Ubuntu 24.04.1 LTS"), or "<goos>/<goarch>" if unavailable.
func osDescription() string {
	fallback := runtime.GOOS + "/" + runtime.GOARCH
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return fallback
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			if v = strings.Trim(strings.TrimSpace(v), `"'`); v != "" {
				return v
			}
		}
	}
	return fallback
}

func Audit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	var tf templateFlags
	tf.registerPaths(fs)
	tf.registerFilters(fs, true)

	jsonFlag := fs.Bool("json", false, "output machine-readable JSON array instead of a table")
	jsonlFlag := fs.Bool("jsonl", false, "output one JSON object per line (Nuclei-style)")
	sarifFlag := fs.Bool("sarif", false, "output a SARIF 2.1.0 log (failing checks only) for code-scanning and CI tools")
	silentFlag := fs.Bool("silent", false, "only print failing/errored checks and omit the summary")
	verboseFlag := fs.Bool("verbose", false, "print technical detail lines under each check")
	htmlFlag := fs.String("html", "", "also write a self-contained HTML report to `file` (full results, regardless of --silent)")
	policyFlag := fs.String("policy", "", policyFlagHelp)
	noBannerFlag := fs.Bool("no-banner", false, "skip printing the startup banner")
	noUpdateCheck := registerUpdateCheckFlag(fs)
	var noColor bool
	bindColorFlag(fs, &noColor)

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: hardness audit [flags]

Runs every matching template's detect step (from templates/audit and
templates/fix) and reports pass/fail/skip. Never modifies the system.
With --policy, failing checks covered by a waiver in force are reported as
WAIVED and do not make the run fail.`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	if *sarifFlag && (*jsonFlag || *jsonlFlag) {
		return fmt.Errorf("--sarif cannot be combined with --json or --jsonl")
	}
	machine := *jsonFlag || *jsonlFlag || *sarifFlag

	filtered, err := tf.loadAndFilter()
	if err != nil {
		return err
	}
	pol, err := loadPolicy(*policyFlag, &tf, os.Stderr)
	if err != nil {
		return err
	}

	banner.PrintInteractive(os.Stdout, report.UseColor(noColor), *silentFlag || *noBannerFlag || machine)
	if !*silentFlag && !machine {
		printVersionStatus(os.Stderr, stderrColor(noColor), *noUpdateCheck)
	}

	results := engine.RunAudit(filtered)
	if pol != nil {
		var rep policy.Report
		now := time.Now()
		results, rep = pol.Apply(results, now)
		if !*silentFlag {
			printPolicyNotes(os.Stderr, rep, now)
		}
	}

	if *htmlFlag != "" {
		if err := writeHTMLReport(*htmlFlag, results); err != nil {
			return err
		}
		if !*silentFlag {
			fmt.Fprintf(os.Stderr, "HTML report written to %s\n", *htmlFlag)
		}
	}

	var fail, errs int
	for _, r := range results {
		switch {
		case r.Failing():
			fail++
		case r.Result.Status == actions.StatusError:
			errs++
		}
	}

	if *sarifFlag {
		if err := report.PrintAuditSARIF(os.Stdout, results, reportMeta(), tf.standardKeys()); err != nil {
			return err
		}
		if fail > 0 || errs > 0 {
			return ExitError{Code: 1}
		}
		return nil
	}
	if *jsonlFlag {
		if err := report.PrintAuditJSONL(os.Stdout, results, *silentFlag); err != nil {
			return err
		}
		if fail > 0 || errs > 0 {
			return ExitError{Code: 1}
		}
		return nil
	}
	if *jsonFlag {
		if err := report.PrintAuditJSON(os.Stdout, results); err != nil {
			return err
		}
		if fail > 0 || errs > 0 {
			return ExitError{Code: 1}
		}
		return nil
	}

	_, fail, _, errs = report.PrintAuditHuman(os.Stdout, results, report.UseColor(noColor), *silentFlag, *verboseFlag)
	if !*silentFlag {
		report.PrintStandardsHuman(os.Stdout, report.SummarizeStandards(results, tf.standardKeys()), report.UseColor(noColor))
		if errs > 0 {
			suggestBugReport(os.Stderr, fmt.Sprintf("%d check(s) could not run.", errs))
		}
	}
	if fail > 0 || errs > 0 {
		// Non-zero exit on any failing/errored check — skipped checks do NOT fail CI.
		return ExitError{Code: 1}
	}
	return nil
}
