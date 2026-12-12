package cmd

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/backup"
	"github.com/haidersama/hardness/internal/banner"
	"github.com/haidersama/hardness/internal/bugreport"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/paths"
	"github.com/haidersama/hardness/internal/report"
	"github.com/haidersama/hardness/internal/rules"
	"github.com/haidersama/hardness/internal/tmplstore"
)

func Fix(args []string) error {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	var tf templateFlags
	tf.registerPaths(fs)
	tf.registerFilters(fs, false)

	allFlag := fs.Bool("all", false, "fix every failing, fixable template matched by other filters (skips high-risk unless --include-high-risk)")
	dryRunFlag := fs.Bool("dry-run", false, "show what would change without touching the system")
	includeHighRiskFlag := fs.Bool("include-high-risk", false, "allow applying templates tagged high-risk (e.g. disabling SSH password auth)")
	var yesFlag bool
	fs.BoolVar(&yesFlag, "yes", false, "don't ask for confirmation before each fix (still skips already-passing and high-risk templates)")
	fs.BoolVar(&yesFlag, "y", false, "alias for --yes")
	policyFlag := fs.String("policy", "", policyFlagHelp+"; fix skips failing checks they cover")
	dataDirFlag := fs.String("data-dir", "", "override where run manifests are stored (default: /var/lib/hardness or ~/.local/share/hardness)")
	var noColor bool
	bindColorFlag(fs, &noColor)
	noBannerFlag := fs.Bool("no-banner", false, "skip the forging animation even if color is enabled")
	silentFlag := fs.Bool("silent", false, "suppress non-essential status lines (OK/SKIP/banner)")
	noUpdateCheck := registerUpdateCheckFlag(fs)

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: hardness fix (--id <id>[,<id>...] | --all | -t <path>) [flags]

Runs detect first; for every fixable template currently failing, applies
its fix, verifies compliance afterward, and records a rollback entry.
Audit-only and not-applicable (SKIP) templates are skipped automatically.`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}

	if tf.ids == "" && !*allFlag && tf.templates == "" {
		return fmt.Errorf("specify --id <template-id>, -t <path>, or --all (see 'hardness fix -h')")
	}

	candidates, err := tf.loadAndFilter()
	if err != nil {
		return err
	}

	pol, err := loadPolicy(*policyFlag, &tf, os.Stderr)
	if err != nil {
		return err
	}

	banner.PrintInteractive(os.Stdout, report.UseColor(noColor), *silentFlag || *noBannerFlag)
	if !*silentFlag {
		printVersionStatus(os.Stderr, stderrColor(noColor), *noUpdateCheck)
	}

	dataDir := paths.DataDir(*dataDirFlag)
	if !*dryRunFlag {
		if err := paths.EnsureDir(dataDir); err != nil {
			return fmt.Errorf("preparing data directory %s: %w", dataDir, err)
		}
	}

	var manifest *backup.Manifest
	reader := bufio.NewReader(os.Stdin)
	appliedCount, skippedCount, failedCount := 0, 0, 0
	// problems feeds `hardness bug-report`; see recordFixProblems.
	var problems []bugreport.Problem
	problem := func(id, stage, msg string) {
		problems = append(problems, bugreport.Problem{TemplateID: id, Stage: stage, Message: msg})
	}

	for _, r := range candidates {
		if !engine.Fixable(r.Rule) {
			if !*silentFlag {
				fmt.Printf("SKIP    %-38s audit-only template (no fix action)\n", r.ID)
			}
			skippedCount++
			continue
		}

		det := engine.Detect(r.Rule)
		switch det.Status {
		case actions.StatusPass:
			if !*silentFlag {
				fmt.Printf("OK      %-38s already compliant\n", r.ID)
			}
			continue
		case actions.StatusSkip:
			if !*silentFlag {
				fmt.Printf("SKIP    %-38s not applicable (%s)\n", r.ID, det.Message)
			}
			skippedCount++
			continue
		case actions.StatusError:
			fmt.Printf("ERROR   %-38s %s (skipped: cannot safely fix what can't be checked)\n", r.ID, det.Message)
			problems = append(problems, bugreport.Problem{TemplateID: r.ID, Stage: bugreport.StageCheck, Message: det.Message, Detail: det.Detail})
			failedCount++
			continue
		}

		if w, ok := pol.WaiverFor(r.ID); ok && w.ActiveAt(time.Now()) {
			if !*silentFlag {
				fmt.Printf("SKIP    %-38s waived until %s by %s: %s\n", r.ID, w.ExpiresOn(), w.ApprovedBy, w.Reason)
			}
			skippedCount++
			continue
		}

		if r.HasTag("high-risk") && !*includeHighRiskFlag {
			if !*silentFlag {
				fmt.Printf("SKIP    %-38s high-risk rule skipped (pass --include-high-risk to apply)\n", r.ID)
			}
			skippedCount++
			continue
		}

		if !*dryRunFlag && !yesFlag {
			if r.HasTag("high-risk") {
				fmt.Printf("\n%s\n", det.Message)
			}
			fmt.Printf("Apply fix for %s (%s, severity=%s)? [y/N] ", r.ID, r.Info.Name, r.Info.Severity)
			line, _ := reader.ReadString('\n')
			answer := strings.ToLower(strings.TrimSpace(line))
			if answer != "y" && answer != "yes" {
				if !*silentFlag {
					fmt.Printf("SKIP    %-38s not confirmed\n", r.ID)
				}
				skippedCount++
				continue
			}
		}

		res, err := engine.Fix(r.Rule, *dryRunFlag)
		if err != nil {
			fmt.Printf("ERROR   %-38s %v\n", r.ID, err)
			problem(r.ID, bugreport.StageFix, err.Error())
			failedCount++
			continue
		}

		if *dryRunFlag {
			fmt.Printf("DRY-RUN %-38s %s\n", r.ID, res.Message)
			continue
		}

		if !res.Changed {
			if res.NoOp {
				if !*silentFlag {
					fmt.Printf("OK      %-38s %s\n", r.ID, res.Message)
				}
				continue
			}
			fmt.Printf("ERROR   %-38s %s\n", r.ID, res.Message)
			problem(r.ID, bugreport.StageFix, res.Message)
			failedCount++
			continue
		}

		if manifest == nil {
			manifest, err = backup.NewRun(dataDir)
			if err != nil {
				return fmt.Errorf("starting fix run: %w", err)
			}
			if !*noBannerFlag && !*silentFlag {
				banner.PlayForge(os.Stdout, report.UseColor(noColor))
			}
			if !*silentFlag {
				fmt.Printf("Run ID: %s (rollback with: hardness rollback --run %s)\n", manifest.RunID, manifest.RunID)
			}
		}

		entry := backup.Entry{
			RuleID:    r.ID,
			Applied:   true,
			Message:   res.Message,
			Backup:    res.Backup,
			Timestamp: time.Now().UTC(),
		}
		recorded := true
		if err := manifest.Add(entry); err != nil {
			recorded = false
			fmt.Fprintf(os.Stderr, "WARNING: fix for %s applied but FAILED TO RECORD in manifest: %v\n", r.ID, err)
			problem(r.ID, bugreport.StageRecord, err.Error())
		}

		if p := verifyAndRevertIfNeeded(r.Rule, res.Backup, manifest, recorded); p != nil {
			problems = append(problems, *p)
			failedCount++
			continue
		}

		fmt.Printf("FIXED   %-38s %s\n", r.ID, res.Message)
		if r.PostFixNote != "" && !*silentFlag {
			fmt.Printf("        note: %s\n", r.PostFixNote)
		}
		appliedCount++
	}

	if !*silentFlag {
		fmt.Printf("\n%d fixed, %d skipped, %d failed (of %d candidates)\n", appliedCount, skippedCount, failedCount, len(candidates))
	}
	if len(problems) > 0 {
		if !*dryRunFlag {
			recordFixProblems(dataDir, args, problems)
		}
		if !*silentFlag {
			suggestBugReport(os.Stderr, fmt.Sprintf("%d template(s) had problems.", len(problems)))
		}
	}
	if failedCount > 0 {
		return ExitError{Code: 1}
	}
	return nil
}

// recordFixProblems saves this run's problems so `hardness bug-report` can
// include them. Dry runs don't call it: they must not create the data
// directory, and bug-report re-runs the checks anyway. A failure to save is
// only a warning; the fix run itself already finished.
func recordFixProblems(dataDir string, args []string, problems []bugreport.Problem) {
	err := bugreport.SaveLastFix(dataDir, bugreport.FixRun{
		Time:             time.Now().UTC(),
		Args:             args,
		ToolVersion:      toolVersion,
		TemplatesVersion: tmplstore.Active().Version,
		Problems:         problems,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: could not save this run's problems for 'hardness bug-report': %v\n", err)
	}
}

// verifyAndRevertIfNeeded re-runs Detect after applying a fix; if the
// system still does not report StatusPass, it immediately rolls back the
// fix and marks the manifest entry as reverted. It returns nil when the fix
// verified, and otherwise the problem (for `hardness bug-report`).
func verifyAndRevertIfNeeded(r rules.Rule, b *actions.Backup, manifest *backup.Manifest, recorded bool) *bugreport.Problem {
	postDet := engine.Detect(r)
	if postDet.Status == actions.StatusPass {
		return nil
	}
	if b == nil {
		fmt.Printf("ERROR   %-38s post-fix verification failed (%s) and no backup available\n", r.ID, postDet.Message)
		return &bugreport.Problem{TemplateID: r.ID, Stage: bugreport.StageRollback,
			Message: "post-fix verification failed (" + postDet.Message + ") and no backup was available"}
	}
	if err := engine.Rollback(r, *b, false); err != nil {
		fmt.Printf("ERROR   %-38s post-fix verification failed (%s) AND auto-rollback failed: %v\n", r.ID, postDet.Message, err)
		return &bugreport.Problem{TemplateID: r.ID, Stage: bugreport.StageRollback,
			Message: "post-fix verification failed (" + postDet.Message + ") and auto-rollback failed: " + err.Error()}
	}
	if recorded && manifest != nil {
		if err := manifest.MarkLastReverted(); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: auto-reverted %s but failed to update manifest: %v\n", r.ID, err)
		}
	}
	fmt.Printf("REVERTED %-37s verification failed (%s)\n", r.ID, postDet.Message)
	return &bugreport.Problem{TemplateID: r.ID, Stage: bugreport.StageVerify,
		Message: "the check still failed after the fix, so it was rolled back: " + postDet.Message, Detail: postDet.Detail}
}
