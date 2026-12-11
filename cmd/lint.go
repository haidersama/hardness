package cmd

import (
	"flag"
	"fmt"
	"os"

	"github.com/haidersama/hardness/internal/lint"
)

func Lint(args []string) error {
	return runLint("lint", args)
}

func runLint(cmdName string, args []string) error {
	fs := flag.NewFlagSet(cmdName, flag.ExitOnError)
	var tf templateFlags
	tf.registerPaths(fs)
	strictFlag := fs.Bool("strict", false, "treat lint warnings as errors")
	silentFlag := fs.Bool("silent", false, "suppress per-template valid output")
	noUpdateCheck := registerUpdateCheckFlag(fs)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: hardness %s [flags]

Validates YAML syntax, strict schema fields, audit/fix folder rules,
fix-requires-rollback invariants, action parameter schemas, metadata,
and inline examples: self-tests.
`, cmdName)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}

	if !*silentFlag {
		printVersionStatus(os.Stderr, stderrColor(false), *noUpdateCheck)
	}

	set, err := tf.loadSet()
	if err != nil {
		return err
	}
	if len(set.All()) == 0 {
		return fmt.Errorf("no templates found")
	}

	rep := lint.Set(set)

	if !*silentFlag && !rep.Failed(*strictFlag) {
		for _, r := range set.All() {
			fmt.Printf("VALID   %-36s %-6s %s\n", r.ID, string(r.Category), r.Source)
		}
	}

	for _, w := range rep.Warnings {
		prefix := "WARN   "
		if *strictFlag {
			prefix = "ERROR  "
		}
		fmt.Fprintf(os.Stderr, "%s %s\n", prefix, w)
	}
	for _, e := range rep.Errors {
		fmt.Fprintf(os.Stderr, "ERROR   %s\n", e)
	}

	if rep.Failed(*strictFlag) {
		return fmt.Errorf("lint failed: %d error(s), %d warning(s)", len(rep.Errors), len(rep.Warnings))
	}

	if !*silentFlag {
		fmt.Printf("\nLinted %d template(s) (%d audit, %d fix): 0 error(s), %d warning(s).\n",
			rep.Total, rep.AuditCount, rep.FixCount, len(rep.Warnings))
	}
	return nil
}
