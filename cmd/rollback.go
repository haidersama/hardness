package cmd

import (
	"flag"
	"fmt"
	"os"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/backup"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/paths"
	"github.com/haidersama/hardness/internal/rules"
)

func Rollback(args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ExitOnError)
	var tf templateFlags
	tf.registerPaths(fs)

	runFlag := fs.String("run", "", "run ID to roll back (see 'hardness fix' output, or use --last)")
	lastFlag := fs.Bool("last", false, "roll back the most recent fix run")
	idFlag := fs.String("id", "", "comma-separated template IDs to roll back (default: every template in the run)")
	dataDirFlag := fs.String("data-dir", "", "override where run manifests are stored")
	forceFlag := fs.Bool("force", false, "overwrite target files even if they changed since the fix was applied")
	noUpdateCheck := registerUpdateCheckFlag(fs)

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: hardness rollback (--run <id> | --last) [--id <template-id>,...] [flags]

Restores whatever a fix run changed, using the exact backup data
recorded at fix time. Rolls back in reverse order of application.`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}

	printVersionStatus(os.Stderr, stderrColor(false), *noUpdateCheck)

	if *runFlag == "" && !*lastFlag {
		return fmt.Errorf("specify --run <run-id> or --last (see 'hardness rollback -h')")
	}

	dataDir := paths.DataDir(*dataDirFlag)
	runID := *runFlag
	if *lastFlag {
		latest, err := backup.LatestRunID(dataDir)
		if err != nil {
			return fmt.Errorf("finding latest run: %w", err)
		}
		if latest == "" {
			return fmt.Errorf("no fix runs found under %s", dataDir)
		}
		runID = latest
	}

	manifest, err := backup.Load(dataDir, runID)
	if err != nil {
		return fmt.Errorf("loading run %s: %w", runID, err)
	}

	set, err := tf.loadSet()
	if err != nil {
		return err
	}

	targetIDs := commaList(*idFlag)
	wantAll := len(targetIDs) == 0
	targetSet := map[string]bool{}
	for _, id := range targetIDs {
		targetSet[id] = true
	}

	restored, skipped, failed := 0, 0, 0

	// Roll back in reverse order of application: if two fixes touched
	// related state, undoing the most recent change first is the safer
	// default.
	for i := len(manifest.Entries) - 1; i >= 0; i-- {
		e := manifest.Entries[i]
		if !wantAll && !targetSet[e.RuleID] {
			continue
		}
		if e.Reverted {
			fmt.Printf("SKIP    %-38s already auto-reverted during fix\n", e.RuleID)
			skipped++
			continue
		}
		if e.RolledBack {
			fmt.Printf("SKIP    %-38s already rolled back\n", e.RuleID)
			skipped++
			continue
		}
		if e.Backup == nil {
			fmt.Printf("SKIP    %-38s no backup recorded (fix was a no-op)\n", e.RuleID)
			skipped++
			continue
		}

		var rbErr error
		if loaded, ok := set.Get(e.RuleID); ok {
			rbErr = rollbackOne(loaded.Rule, *e.Backup, *forceFlag)
		} else if act, ok := actions.Lookup(e.Backup.ActionType); ok && act.Rollback != nil {
			// Fall back directly to Backup.ActionType so rollbacks of `-t`
			// custom template runs work even if `-t` was omitted.
			rbErr = act.Rollback(nil, *e.Backup, *forceFlag)
		} else {
			rbErr = fmt.Errorf("template %q not loaded and backup action %q unavailable", e.RuleID, e.Backup.ActionType)
		}

		if rbErr != nil {
			fmt.Printf("ERROR   %-38s %v\n", e.RuleID, rbErr)
			failed++
			continue
		}
		if err := manifest.MarkRolledBack(i); err != nil {
			fmt.Fprintf(os.Stderr, "WARNING: rolled back %s but failed to update manifest: %v\n", e.RuleID, err)
		}
		fmt.Printf("RESTORED %-37s\n", e.RuleID)
		restored++
	}

	fmt.Printf("\n%d restored, %d skipped, %d failed (run %s)\n", restored, skipped, failed, runID)
	if failed > 0 {
		return ExitError{Code: 1}
	}
	return nil
}

func rollbackOne(r rules.Rule, b actions.Backup, force bool) error {
	return engine.Rollback(r, b, force)
}
