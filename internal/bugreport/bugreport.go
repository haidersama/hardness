// Package bugreport builds the report written by `hardness bug-report`: the
// hardness and template versions, the OS, the problems of the last fix run
// and the checks that cannot run, with identifying details removed. Nothing
// is sent anywhere: the user reviews the file and attaches it to an issue.
package bugreport

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// NewIssueURL is where users open a bug report. It carries no report data.
const NewIssueURL = "https://github.com/haidersama/hardness/issues/new?template=bug_report.yml"

// lastFixFile holds the problems of the most recent fix run that had any,
// inside the data directory (root-only /var/lib/hardness when run as root).
const lastFixFile = "last-fix-problems.json"

// Stages at which a fix can go wrong.
const (
	StageCheck    = "check"         // the detect step could not be evaluated, so the fix was not attempted
	StageFix      = "fix"           // the fix action returned an error or changed nothing
	StageRecord   = "record"        // the fix was applied but could not be written to the run manifest
	StageVerify   = "verify"        // the check still failed after the fix, so it was rolled back
	StageRollback = "auto-rollback" // the check still failed after the fix and rolling it back failed too
)

// Problem is one thing that went wrong with one template.
type Problem struct {
	TemplateID string `json:"template_id"`
	Stage      string `json:"stage"`
	Message    string `json:"message"`
	Detail     string `json:"detail,omitempty"`
}

// FixRun is the record a fix run with problems leaves behind. It is stored
// unredacted in the root-only data directory and redacted when a report is
// written, so a later report on the same host redacts with current names.
type FixRun struct {
	Time             time.Time `json:"time"`
	Args             []string  `json:"args"`
	ToolVersion      string    `json:"tool_version"`
	TemplatesVersion string    `json:"templates_version"`
	Problems         []Problem `json:"problems"`
}

// SaveLastFix records run as the most recent fix run with problems. The file
// is written to a temporary name and renamed, with mode 0600.
func SaveLastFix(dataDir string, run FixRun) error {
	data, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, ".last-fix-problems-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0600); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(dataDir, lastFixFile))
}

// LoadLastFix returns the most recent fix run with problems, or nil if there
// is none.
func LoadLastFix(dataDir string) (*FixRun, error) {
	data, err := os.ReadFile(filepath.Join(dataDir, lastFixFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var run FixRun
	if err := json.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("reading %s: %w", lastFixFile, err)
	}
	return &run, nil
}

// Environment describes the machine and the hardness build.
type Environment struct {
	ToolVersion      string
	TemplatesVersion string
	TemplatesSource  string // "built-in" or "updated"
	OS               string // PRETTY_NAME, e.g. "Ubuntu 24.04.1 LTS"
	OSID             string // ID and VERSION_ID, e.g. "ubuntu 24.04"
	Kernel           string
	Arch             string
	Root             bool
	Binary           string
}

// DetectEnvironment fills in what can be read from the machine. The caller
// sets the version fields.
func DetectEnvironment() Environment {
	env := Environment{Arch: runtime.GOARCH, Root: os.Geteuid() == 0}
	osr := readOSRelease("/etc/os-release")
	env.OS = osr["PRETTY_NAME"]
	if env.OS == "" {
		env.OS = runtime.GOOS
	}
	env.OSID = strings.TrimSpace(osr["ID"] + " " + osr["VERSION_ID"])
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		env.Kernel = strings.TrimSpace(string(data))
	}
	if exe, err := os.Executable(); err == nil {
		env.Binary = exe
	}
	return env
}

func readOSRelease(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

// Report is everything a bug report contains.
type Report struct {
	Generated time.Time
	Env       Environment
	LastFix   *FixRun
	// LastFixNote explains why LastFix is missing, when it may exist but
	// could not be read (for example without root).
	LastFixNote string
	// CheckErrors are templates whose detect step could not be evaluated
	// when the report was made. Nil means checks were not run.
	CheckErrors []Problem
	ChecksRun   int
	// CheckNote explains why checks were not run or are incomplete.
	CheckNote string
}

// Write renders r as Markdown, redacting free text with red.
func (r Report) Write(w io.Writer, red *Redactor) error {
	b := &strings.Builder{}
	p := func(format string, a ...interface{}) { fmt.Fprintf(b, format, a...) }

	p("# hardness bug report\n\n")
	p("Generated %s. Review this file before you share it; edit or remove anything you don't want to publish.\n\n", r.Generated.UTC().Format(time.RFC3339))

	e := r.Env
	p("## Environment\n\n")
	p("| | |\n|---|---|\n")
	p("| hardness | %s |\n", cell(e.ToolVersion))
	p("| templates | %s (%s) |\n", cell(e.TemplatesVersion), cell(e.TemplatesSource))
	p("| OS | %s |\n", cell(e.OS))
	if e.OSID != "" {
		p("| OS ID | %s |\n", cell(e.OSID))
	}
	if e.Kernel != "" {
		p("| kernel | %s |\n", cell(e.Kernel))
	}
	p("| architecture | %s |\n", cell(e.Arch))
	p("| running as root | %s |\n", yesNo(e.Root))
	if e.Binary != "" {
		p("| binary | `%s` |\n", cell(red.Redact(e.Binary)))
	}
	p("\n")

	p("## Last fix run with problems\n\n")
	switch {
	case r.LastFix != nil:
		f := r.LastFix
		p("- When: %s\n", f.Time.UTC().Format(time.RFC3339))
		p("- Command: `hardness fix %s`\n", red.Redact(strings.Join(f.Args, " ")))
		p("- Versions at the time: hardness %s, templates %s\n\n", f.ToolVersion, f.TemplatesVersion)
		writeProblems(b, f.Problems, red)
	case r.LastFixNote != "":
		p("%s\n\n", red.Redact(r.LastFixNote))
	default:
		p("No fix run with problems is recorded on this machine.\n\n")
	}

	p("## Checks that could not run\n\n")
	switch {
	case r.CheckErrors == nil:
		p("%s\n\n", red.Redact(nonEmpty(r.CheckNote, "Checks were not run for this report.")))
	case len(r.CheckErrors) == 0:
		p("All %d checks could run.\n\n", r.ChecksRun)
		if r.CheckNote != "" {
			p("%s\n\n", red.Redact(r.CheckNote))
		}
	default:
		p("%d of %d checks could not run:\n\n", len(r.CheckErrors), r.ChecksRun)
		writeProblems(b, r.CheckErrors, red)
		if r.CheckNote != "" {
			p("%s\n\n", red.Redact(r.CheckNote))
		}
	}

	p("## What was removed\n\n")
	p("Host names, IP addresses (other than loopback and 0.0.0.0), e-mail addresses, home directories and the names of user accounts with UID 1000 or above were replaced by placeholders such as `<hostname>` and `<user>`. ")
	p("The report lists only problems: it has no audit results (which settings pass or fail) and copies no files.\n\n")
	p("## Your notes\n\n")
	p("What did you run, what did you expect, and what happened instead?\n\n")

	_, err := io.WriteString(w, b.String())
	return err
}

func writeProblems(b *strings.Builder, ps []Problem, red *Redactor) {
	for _, pr := range ps {
		fmt.Fprintf(b, "- `%s` (%s): %s\n", pr.TemplateID, pr.Stage, oneLine(red.Redact(pr.Message)))
		if pr.Detail != "" && pr.Detail != pr.Message {
			fmt.Fprintf(b, "  - detail: %s\n", oneLine(red.Redact(pr.Detail)))
		}
	}
	b.WriteString("\n")
}

// oneLine keeps a message on a single Markdown list line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// cell makes s safe inside a Markdown table cell.
func cell(s string) string {
	return strings.ReplaceAll(oneLine(s), "|", `\|`)
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func nonEmpty(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
