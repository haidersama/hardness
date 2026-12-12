package cmd

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/bugreport"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/paths"
	"github.com/haidersama/hardness/internal/tmplstore"
)

// BugReport writes a report the user can review and attach to a GitHub
// issue. It never sends anything and never changes the system.
func BugReport(args []string) error {
	fs := flag.NewFlagSet("bug-report", flag.ExitOnError)
	var tf templateFlags
	tf.registerPaths(fs)
	outFlag := fs.String("o", "", "write the report to `file` (default: hardness-bug-report-<time>.md in the current directory; - for stdout)")
	fs.StringVar(outFlag, "output", "", "alias for -o")
	noChecks := fs.Bool("no-checks", false, "don't run the checks to find ones that cannot run")
	dataDirFlag := fs.String("data-dir", "", "override where the last fix run's problems are read from (default: /var/lib/hardness or ~/.local/share/hardness)")

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: hardness bug-report [flags]

Writes a Markdown report for a bug report: the hardness and template
versions, the OS, the problems of the last fix run, and the checks that
cannot run on this machine. Host names, IP addresses, user names, home
directories and e-mail addresses are removed. Nothing is sent: review the
file, then attach it to a new issue at
`+bugreport.NewIssueURL+`

Run it with sudo so it can read the last fix run and run every check.`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}

	rep := buildBugReport(&tf, paths.DataDir(*dataDirFlag), !*noChecks)

	out := *outFlag
	if out == "-" {
		return rep.Write(os.Stdout, bugreport.ForThisHost())
	}
	if out == "" {
		out = "hardness-bug-report-" + rep.Generated.Format("20060102-150405") + ".md"
	}
	if err := writeBugReportFile(out, rep); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Bug report written to %s\n\n", out)
	fmt.Fprintln(os.Stderr, "Nothing has been sent. To report the problem:")
	fmt.Fprintln(os.Stderr, "  1. Open the file and check it: remove anything you don't want to publish.")
	fmt.Fprintln(os.Stderr, "  2. Open a new issue and attach the file or paste its contents:")
	fmt.Fprintf(os.Stderr, "     %s\n", bugreport.NewIssueURL)
	if !rep.Env.Root {
		fmt.Fprintln(os.Stderr, "\nTip: run 'sudo hardness bug-report' to include the last fix run and the checks that need root.")
	}
	return nil
}

func buildBugReport(tf *templateFlags, dataDir string, runChecks bool) bugreport.Report {
	src := tmplstore.Active()
	env := bugreport.DetectEnvironment()
	env.ToolVersion = toolVersion
	env.TemplatesVersion = src.Version
	env.TemplatesSource = src.Label()
	rep := bugreport.Report{Generated: time.Now(), Env: env}

	last, err := bugreport.LoadLastFix(dataDir)
	switch {
	case err != nil:
		rep.LastFixNote = "The record of the last fix run could not be read: " + err.Error()
	case last != nil:
		rep.LastFix = last
	case !env.Root:
		rep.LastFixNote = "Not checked: fix runs made with sudo are recorded in a folder only root can read. Run `sudo hardness bug-report` to include them."
	}

	if !runChecks {
		rep.CheckNote = "Checks were not run (--no-checks)."
		return rep
	}
	set, err := tf.loadSet()
	if err != nil {
		rep.CheckNote = "The templates could not be loaded, so no checks were run: " + err.Error()
		return rep
	}
	all := set.All()
	rep.ChecksRun = len(all)
	rep.CheckErrors = []bugreport.Problem{}
	for _, res := range engine.RunAudit(all) {
		if res.Result.Status == actions.StatusError {
			rep.CheckErrors = append(rep.CheckErrors, bugreport.Problem{
				TemplateID: res.Rule.ID,
				Stage:      bugreport.StageCheck,
				Message:    res.Result.Message,
				Detail:     res.Result.Detail,
			})
		}
	}
	if !env.Root {
		rep.CheckNote = "These checks ran without root, so some may have failed only because they could not read root-only files. Run `sudo hardness bug-report` for an accurate list."
	}
	return rep
}

// writeBugReportFile writes the report through a temporary file and a rename,
// so a symlink at path is replaced rather than followed. The file is mode
// 0600; under sudo it is given to the invoking user so they can open it.
func writeBugReportFile(path string, rep bugreport.Report) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hardness-bug-report-*.md")
	if err != nil {
		return fmt.Errorf("create bug report: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if err := rep.Write(tmp, bugreport.ForThisHost()); err != nil {
		tmp.Close()
		return fmt.Errorf("write bug report: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write bug report: %w", err)
	}
	if err := os.Chmod(tmpName, 0600); err != nil {
		return fmt.Errorf("write bug report: %w", err)
	}
	chownToSudoUser(tmpName)
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("write bug report: %w", err)
	}
	return nil
}

// chownToSudoUser hands a file created under sudo to the user who ran sudo.
// Errors are ignored: the file is still readable by root.
func chownToSudoUser(path string) {
	if os.Geteuid() != 0 {
		return
	}
	uid, errU := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, errG := strconv.Atoi(os.Getenv("SUDO_GID"))
	if errU != nil || errG != nil || uid == 0 {
		return
	}
	_ = os.Chown(path, uid, gid)
}

// suggestBugReport tells the user how to report problems hardness ran into.
// It is printed to w (stderr), never into machine-readable output.
func suggestBugReport(w io.Writer, what string) {
	fmt.Fprintf(w, "\n%s If you think this is a bug in hardness, run 'sudo hardness bug-report'.\n", what)
	fmt.Fprintln(w, "It writes a file you can review and attach to a new issue; nothing is sent automatically.")
}
