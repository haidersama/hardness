package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/lint"
	"github.com/haidersama/hardness/internal/paths"
	"github.com/haidersama/hardness/internal/report"
	"github.com/haidersama/hardness/internal/rules"
	"github.com/haidersama/hardness/internal/tmplstore"
	"github.com/haidersama/hardness/internal/update"
)

// toolVersion is set by main from its build-time version.
var toolVersion = "0.0.0-dev"

// SetVersion records the binary's version for version reporting and checks.
func SetVersion(v string) {
	if strings.TrimSpace(v) != "" {
		toolVersion = strings.TrimSpace(v)
	}
}

// registerUpdateCheckFlag adds --no-update-check to a command.
func registerUpdateCheckFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("no-update-check", false, "don't check GitHub for newer hardness or template versions (or set HARDNESS_NO_UPDATE_CHECK=1)")
}

// printVersionStatus prints one line for the tool and one for the templates,
// saying whether each is up to date. It writes to w (stderr in commands), so
// it never mixes into JSON or piped stdout. The online check is cached and
// bounded by a short timeout; offline hosts just see "could not check".
func printVersionStatus(w io.Writer, color, noCheck bool) {
	printVersionStatusWith(w, color, noCheck, false)
}

func printVersionStatusWith(w io.Writer, color, noCheck, force bool) {
	src := tmplstore.Active()
	if src.Note != "" {
		fmt.Fprintln(w, tag("WRN", color)+" "+src.Note)
	}

	disabled := noCheck || update.Disabled()
	var latest update.Latest
	if !disabled {
		latest = update.Check(context.Background(), update.CheckOptions{
			ToolVersion:      toolVersion,
			TemplatesVersion: src.Version,
			CacheFile:        paths.UpdateCacheFile(),
			Force:            force,
		})
	}

	fmt.Fprintln(w, statusLine("hardness", toolVersion, latest.Tool, latest.Failed, disabled, color,
		"download it from "+update.ReleaseURL+"v"+latest.Tool))
	fmt.Fprintln(w, statusLine("templates", src.Version, latest.Templates, latest.Failed, disabled, color,
		"run 'sudo hardness update-templates'"))
}

func statusLine(what, current, latest string, failed, disabled, color bool, howToUpdate string) string {
	head := fmt.Sprintf("%s version %s", what, current)
	switch {
	case disabled:
		return tag("INF", color) + " " + head + " (update check disabled)"
	case failed:
		return tag("INF", color) + " " + head + " (could not check for updates)"
	}
	switch update.Compare(current, latest) {
	case update.StatusUpToDate:
		return tag("INF", color) + " " + head + " " + paint("(up to date)", "32", color)
	case update.StatusOutdated:
		return tag("WRN", color) + " " + head + " " + paint(fmt.Sprintf("is outdated: %s is available", latest), "33", color) + ", " + howToUpdate
	case update.StatusAhead:
		return tag("INF", color) + " " + head + fmt.Sprintf(" (newer than the latest release, %s)", latest)
	}
	return tag("INF", color) + " " + head + " (no published release to compare with)"
}

func tag(level string, color bool) string {
	code := "34"
	if level == "WRN" {
		code = "33"
	}
	return paint("["+level+"]", code, color)
}

func paint(s, code string, color bool) string {
	if !color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

// stderrColor reports whether colored output suits stderr.
func stderrColor(noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	st, err := os.Stderr.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// Version implements `hardness version`: plain versions on stdout (for
// scripts), then the update status on stderr.
func Version(args []string) error {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	noCheck := registerUpdateCheckFlag(fs)
	var noColor bool
	bindColorFlag(fs, &noColor)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	src := tmplstore.Active()
	fmt.Println("hardness " + toolVersion)
	fmt.Printf("templates %s (%s)\n", src.Version, src.Label())
	printVersionStatusWith(os.Stderr, stderrColor(noColor), *noCheck, true)
	return nil
}

// Help implements `hardness help` (and running hardness with no command):
// usage on stdout, then the version status on stderr.
func Help() {
	PrintUsage(os.Stdout)
	printVersionStatus(os.Stderr, stderrColor(false), false)
}

// UpdateTemplates implements `hardness update-templates`.
func UpdateTemplates(args []string) error {
	fs := flag.NewFlagSet("update-templates", flag.ExitOnError)
	force := fs.Bool("force", false, "reinstall the latest template release even if it is not newer")
	check := fs.Bool("check", false, "only report whether newer templates exist; don't install")
	noUpdateCheck := registerUpdateCheckFlag(fs)
	var noColor bool
	bindColorFlag(fs, &noColor)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: hardness update-templates [flags]

Downloads the newest official template release from GitHub, verifies its
SHA-256 checksum, validates every template, and installs it. Run it with
sudo so the templates are used by 'sudo hardness ...' (they are stored in
/var/lib/hardness/templates for root, ~/.local/share/hardness/templates
otherwise). The previous set is kept next to it with a .prev suffix.`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	color := stderrColor(noColor)
	src := tmplstore.Active()
	if src.Note != "" {
		fmt.Fprintln(os.Stderr, tag("WRN", color)+" "+src.Note)
	}

	if *check {
		printVersionStatusWith(os.Stdout, report.UseColor(noColor), *noUpdateCheck, true)
		return nil
	}
	printVersionStatus(os.Stderr, color, *noUpdateCheck)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dir := paths.TemplatesDir()
	fmt.Printf("Checking for template updates (installed: %s, %s)...\n", src.Version, src.Label())
	res, err := update.InstallTemplates(ctx, update.InstallOptions{
		Dir:            dir,
		CurrentVersion: src.Version,
		ToolVersion:    toolVersion,
		Force:          *force,
		Validate:       validateTemplateDir,
	})
	if errors.Is(err, update.ErrNoTemplateRelease) {
		fmt.Printf("No template release has been published yet; templates %s are the newest.\n", src.Version)
		return nil
	}
	if err != nil {
		return err
	}
	if !res.Updated {
		fmt.Printf("Templates are up to date (%s).\n", src.Version)
		return nil
	}
	fmt.Printf("Templates updated %s -> %s (%d templates) in %s\n", res.From, res.To, res.Templates, dir)
	if os.Geteuid() != 0 {
		fmt.Println("Note: installed for your user only. Run 'sudo hardness update-templates' to update the templates used by 'sudo hardness'.")
	}
	return nil
}

// validateTemplateDir loads and lints a downloaded template set; any lint
// error (including actions this binary doesn't know) blocks the install.
func validateTemplateDir(dir string) (int, error) {
	set, err := rules.LoadTemplates([]string{dir}, nil)
	if err != nil {
		return 0, err
	}
	rep := lint.Set(set)
	if len(rep.Errors) > 0 {
		var b strings.Builder
		for i, e := range rep.Errors {
			if i == 5 {
				fmt.Fprintf(&b, "; and %d more", len(rep.Errors)-5)
				break
			}
			if i > 0 {
				b.WriteString("; ")
			}
			fmt.Fprintf(&b, "%s: %s", e.RuleID, e.Detail)
		}
		return 0, fmt.Errorf("%d lint error(s): %s", len(rep.Errors), b.String())
	}
	return rep.Total, nil
}
