// Package cmd implements hardness's subcommands.
package cmd

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/haidersama/hardness/internal/banner"
	"github.com/haidersama/hardness/internal/report"
	"github.com/haidersama/hardness/internal/rules"
	"github.com/haidersama/hardness/internal/standards"
)

const usageText = `hardness — template-driven Linux server hardening: audit, fix, and roll back.

USAGE:
  hardness <command> [flags]

COMMANDS:
  audit             Run template detect checks against the system (read-only)
  fix               Apply fixes from templates/fix (safe by default: confirms + backs up)
  rollback          Undo a previous fix run
  list              List loaded templates (from templates/audit and templates/fix)
  lint              Validate templates, action params, metadata, and inline examples
  banner            Preview hardness's logo / forge animation
  update-templates  Download and install the newest official templates
  version           Print the hardness and template versions and check for updates
  bug-report        Write a report to review and attach to a GitHub issue (sends nothing)
  help              Show this help

Run 'hardness <command> -h' for flags specific to that command.

EXAMPLES:
  hardness audit                                    # run all audit + fix detect checks
  hardness audit --verbose                          # show technical detail per check
  hardness audit -tags ssh -jsonl                   # SSH templates in JSONL (Nuclei-style)
  hardness audit -t ./templates/audit               # run only audit-folder templates
  hardness fix --all --yes                         # fix failing non-high-risk templates
  hardness fix --all --include-high-risk --yes     # also apply high-risk templates
  hardness fix -id ssh-root-login-disabled --dry-run
  hardness rollback --last                          # undo the most recent fix run
  hardness lint --strict                            # strict check + run template examples
  hardness lint -t ./my-templates                   # lint custom templates before use
  sudo hardness update-templates                    # install the newest official templates
  sudo hardness bug-report                          # write a bug report file to review and share
`

func PrintUsage(w io.Writer) {
	fmt.Fprint(w, banner.Static(report.UseColor(false)))
	fmt.Fprint(w, usageText)
}

// templateFlags captures the Nuclei-style template selection and filtering
// flags shared across audit, fix, list, and validate.
type templateFlags struct {
	templates   string
	rulesDir    string
	tags        string
	excludeTags string
	severity    string
	severityMin string
	ids         string
	category    string
	standards   string
}

func (tf *templateFlags) registerPaths(fs *flag.FlagSet) {
	fs.StringVar(&tf.templates, "t", "", "comma-separated template file(s) or directory(ies) to run (default: built-in templates)")
	fs.StringVar(&tf.templates, "templates", "", "alias for -t")
	fs.StringVar(&tf.rulesDir, "rules-dir", "", "comma-separated extra community template directories to append to built-ins")
}

func (tf *templateFlags) registerFilters(fs *flag.FlagSet, includeCategory bool) {
	fs.StringVar(&tf.tags, "tags", "", "comma-separated tags to include (e.g. ssh,cis)")
	fs.StringVar(&tf.excludeTags, "etags", "", "comma-separated tags to exclude (e.g. high-risk)")
	fs.StringVar(&tf.excludeTags, "exclude-tags", "", "alias for -etags")
	fs.StringVar(&tf.severity, "s", "", "comma-separated severities to match (critical,high,medium,low,info)")
	fs.StringVar(&tf.severity, "severity", "", "alias for -s")
	fs.StringVar(&tf.severityMin, "severity-min", "", "only include templates at or above this severity")
	fs.StringVar(&tf.ids, "id", "", "comma-separated template IDs to run")
	fs.StringVar(&tf.standards, "standard", "", "only templates mapped to these standards, comma-separated (e.g. cis-ubuntu-24.04); also prints a per-standard summary")
	if includeCategory {
		fs.StringVar(&tf.category, "category", "", "filter by template folder category: audit or fix")
		fs.StringVar(&tf.category, "type", "", "alias for --category")
	}
}

func (tf *templateFlags) loadSet() (*rules.Set, error) {
	return rules.LoadTemplates(commaList(tf.templates), commaList(tf.rulesDir))
}

func (tf *templateFlags) filterOptions() (rules.FilterOptions, error) {
	var opts rules.FilterOptions
	opts.Tags = commaList(tf.tags)
	opts.ExcludeTags = commaList(tf.excludeTags)
	opts.IDs = commaList(tf.ids)
	opts.Standards = commaList(tf.standards)

	minSev, err := parseSeverity(tf.severityMin)
	if err != nil {
		return opts, err
	}
	opts.MinSeverity = minSev

	sevs, err := parseSeverities(tf.severity)
	if err != nil {
		return opts, err
	}
	opts.Severities = sevs

	if tf.category != "" {
		cat := rules.Category(strings.ToLower(strings.TrimSpace(tf.category)))
		if !cat.Valid() {
			return opts, fmt.Errorf("invalid --category %q (must be audit or fix)", tf.category)
		}
		opts.Category = cat
	}
	return opts, nil
}

func (tf *templateFlags) loadAndFilter() ([]rules.LoadedRule, error) {
	opts, err := tf.filterOptions()
	if err != nil {
		return nil, err
	}
	set, err := tf.loadSet()
	if err != nil {
		return nil, err
	}
	matched := set.FilterWithOptions(opts)
	if len(matched) == 0 {
		if len(opts.Standards) > 0 {
			return nil, fmt.Errorf("no templates matched the given filters (built-in standards: %s)", strings.Join(standards.Keys(), ", "))
		}
		return nil, fmt.Errorf("no templates matched the given filters")
	}
	return matched, nil
}

func bindColorFlag(fs *flag.FlagSet, target *bool) {
	fs.BoolVar(target, "no-color", false, "disable ANSI colors in output")
	fs.BoolVar(target, "nc", false, "alias for --no-color")
}

// ExitError allows subcommands to signal a specific exit status cleanly to
// main without calling os.Exit directly (keeping cmd packages testable).
type ExitError struct {
	Code int
	Err  error
}

func (e ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e ExitError) Unwrap() error { return e.Err }

func rejectExtraArgs(fs *flag.FlagSet) error {
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument(s): %s (did you forget '--' or a flag name?)", strings.Join(fs.Args(), " "))
	}
	return nil
}

// commaList splits a comma-separated flag value into a trimmed, non-empty
// slice. Returns nil for an empty string so callers can treat "no filter"
// uniformly.
func commaList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseSeverity(s string) (rules.Severity, error) {
	if strings.TrimSpace(s) == "" {
		return "", nil
	}
	sev, err := rules.ParseSeverity(s)
	if err != nil {
		return "", fmt.Errorf("invalid --severity-min %q (must be one of critical/high/medium/low/info)", s)
	}
	return sev, nil
}

func parseSeverities(s string) ([]rules.Severity, error) {
	items := commaList(s)
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]rules.Severity, 0, len(items))
	for _, item := range items {
		sev, err := rules.ParseSeverity(item)
		if err != nil {
			return nil, fmt.Errorf("invalid -s/--severity %q (must be one of critical/high/medium/low/info)", item)
		}
		out = append(out, sev)
	}
	return out, nil
}

// standardKeys returns the lower-cased --standard keys that hardness has a
// registered benchmark for, in the order given and without duplicates. Keys
// without a registered benchmark still filter templates but get no summary.
func (tf *templateFlags) standardKeys() []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range commaList(tf.standards) {
		s, ok := standards.Lookup(k)
		if ok && !seen[s.Key] {
			seen[s.Key] = true
			out = append(out, s.Key)
		}
	}
	return out
}
