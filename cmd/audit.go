package cmd

import (
	"flag"
	"fmt"
	"os"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/banner"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/report"
)

func Audit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	var tf templateFlags
	tf.registerPaths(fs)
	tf.registerFilters(fs, true)

	jsonFlag := fs.Bool("json", false, "output machine-readable JSON array instead of a table")
	jsonlFlag := fs.Bool("jsonl", false, "output one JSON object per line (Nuclei-style)")
	silentFlag := fs.Bool("silent", false, "only print failing/errored checks and omit the summary")
	verboseFlag := fs.Bool("verbose", false, "print technical detail lines under each check")
	noBannerFlag := fs.Bool("no-banner", false, "skip printing the startup banner")
	noUpdateCheck := registerUpdateCheckFlag(fs)
	var noColor bool
	bindColorFlag(fs, &noColor)

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: hardness audit [flags]

Runs every matching template's detect step (from templates/audit and
templates/fix) and reports pass/fail/skip. Never modifies the system.`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}

	filtered, err := tf.loadAndFilter()
	if err != nil {
		return err
	}

	banner.PrintInteractive(os.Stdout, report.UseColor(noColor), *silentFlag || *noBannerFlag || *jsonFlag || *jsonlFlag)
	if !*silentFlag && !*jsonFlag && !*jsonlFlag {
		printVersionStatus(os.Stderr, stderrColor(noColor), *noUpdateCheck)
	}

	results := engine.RunAudit(filtered)

	var fail, errs int
	for _, r := range results {
		switch r.Result.Status {
		case actions.StatusFail:
			fail++
		case actions.StatusError:
			errs++
		}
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
	if fail > 0 || errs > 0 {
		// Non-zero exit on any failing/errored check — skipped checks do NOT fail CI.
		return ExitError{Code: 1}
	}
	return nil
}
