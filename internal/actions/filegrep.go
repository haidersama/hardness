package actions

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// file-grep is a pure, read-only detection action: it checks whether a
// regex matches (or doesn't match) anywhere in a file or set of files. It has
// no Fix — it's meant for checks where automated remediation isn't safe or
// sensible (e.g. "warn if a legacy package is installed"), or as the detect
// step of a template whose fix writes its own drop-in file.
//
// Params:
//
//	path        (string, required) - file to search; may be a glob such as
//	                                  /etc/modprobe.d/*.conf
//	extra_paths (list, optional)   - more files or globs scanned together with
//	                                  path, e.g. /etc/sudoers.d/*
//	pattern     (string, required) - RE2 regex (Go regexp syntax)
//	match       (string, optional) - "present" (default) or "absent":
//	                                  what result counts as a PASS.
//
// With several files, "present" passes if the pattern matches in any of them
// and "absent" fails if it matches in any of them. The target counts as
// missing (and if_missing applies) only when no file at all was found.
// Directories and names that are not regular files are ignored.
func init() {
	Register("file-grep", Action{
		Detect:         fileGrepDetect,
		PathParam:      "path",
		HostPathParams: []string{"extra_paths"},
		Params: []ParamSpec{
			{Name: "path", Required: true, Kind: KindString},
			{Name: "extra_paths", Kind: KindStringList},
			{Name: "pattern", Required: true, Kind: KindString},
			{Name: "match", Kind: KindString},
		},
		Validate: func(phase string, p Params) error {
			mode := p.StringOr("match", "present")
			if mode != "present" && mode != "absent" {
				return fmt.Errorf("match must be \"present\" or \"absent\", got %q", mode)
			}
			pat, err := p.String("pattern")
			if err != nil {
				return err
			}
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("invalid pattern: %w", err)
			}
			path, err := p.String("path")
			if err != nil {
				return err
			}
			extra, err := p.StringListOr("extra_paths")
			if err != nil {
				return err
			}
			for _, g := range append([]string{path}, extra...) {
				if _, err := filepath.Match(g, ""); err != nil {
					return fmt.Errorf("invalid glob %q: %w", g, err)
				}
			}
			return nil
		},
	})
}

// expandGrepTargets resolves path and extra_paths into the sorted, de-duplicated
// list of existing regular files to scan.
func expandGrepTargets(patterns []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, pat := range patterns {
		var candidates []string
		if strings.ContainsAny(pat, "*?[") {
			m, err := filepath.Glob(pat)
			if err != nil {
				return nil, fmt.Errorf("invalid glob %q: %w", pat, err)
			}
			sort.Strings(m)
			candidates = m
		} else {
			candidates = []string{pat}
		}
		for _, c := range candidates {
			if seen[c] {
				continue
			}
			fi, err := os.Stat(c)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return nil, fmt.Errorf("checking %s: %v", c, err)
			}
			if !fi.Mode().IsRegular() {
				continue
			}
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, nil
}

func fileGrepDetect(p Params) DetectResult {
	path, err := p.String("path")
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}
	pattern, err := p.String("pattern")
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}
	extra, err := p.StringListOr("extra_paths")
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}
	mode := p.StringOr("match", "present")
	if mode != "present" && mode != "absent" {
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("match must be \"present\" or \"absent\", got %q", mode)}
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("invalid pattern: %v", err)}
	}

	targets := append([]string{path}, extra...)
	label := strings.Join(targets, ", ")
	files, err := expandGrepTargets(targets)
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}
	if len(files) == 0 {
		defMissing := "fail"
		msg := fmt.Sprintf("%s does not exist", label)
		if mode == "absent" {
			defMissing = "pass"
			msg = fmt.Sprintf("%s does not exist (pattern correctly absent)", label)
		}
		return ResolveMissing(p, defMissing, msg, fmt.Sprintf("%s: file not found", label))
	}

	var hits []string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return DetectResult{Status: StatusError, Message: fmt.Sprintf("reading %s: %v", f, err)}
		}
		if re.Match(data) {
			hits = append(hits, f)
		}
	}
	scanned := strings.Join(files, ", ")
	found := len(hits) > 0
	switch {
	case mode == "present" && found:
		return DetectResult{Status: StatusPass, Message: "pattern found", Detail: fmt.Sprintf("pattern %q matched in %s", pattern, strings.Join(hits, ", "))}
	case mode == "present" && !found:
		return DetectResult{Status: StatusFail, Message: fmt.Sprintf("pattern %q not found in %s", pattern, scanned), Detail: fmt.Sprintf("pattern %q did not match in %s", pattern, scanned)}
	case mode == "absent" && !found:
		return DetectResult{Status: StatusPass, Message: "pattern correctly absent", Detail: fmt.Sprintf("pattern %q absent from %s", pattern, scanned)}
	default: // absent && found
		return DetectResult{Status: StatusFail, Message: fmt.Sprintf("pattern %q found in %s but should be absent", pattern, strings.Join(hits, ", ")), Detail: fmt.Sprintf("pattern %q matched in %s", pattern, strings.Join(hits, ", "))}
	}
}
