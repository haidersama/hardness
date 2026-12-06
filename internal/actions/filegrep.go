package actions

import (
	"fmt"
	"os"
	"regexp"
)

// file-grep is a pure, read-only detection action: it checks whether a
// regex matches (or doesn't match) anywhere in a file. It has no Fix —
// it's meant for checks where automated remediation isn't safe or
// sensible (e.g. "warn if a legacy package is installed"), or as a
// building block inside a bigger community template.
//
// Params:
//
//	path    (string, required) - file to search
//	pattern (string, required) - RE2 regex (Go regexp syntax)
//	match   (string, optional) - "present" (default) or "absent":
//	                              what result counts as a PASS.
func init() {
	Register("file-grep", Action{
		Detect:    fileGrepDetect,
		PathParam: "path",
		Params: []ParamSpec{
			{Name: "path", Required: true, Kind: KindString},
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
			return nil
		},
	})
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
	mode := p.StringOr("match", "present")
	if mode != "present" && mode != "absent" {
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("match must be \"present\" or \"absent\", got %q", mode)}
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("invalid pattern: %v", err)}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			defMissing := "fail"
			msg := fmt.Sprintf("%s does not exist", path)
			if mode == "absent" {
				defMissing = "pass"
				msg = fmt.Sprintf("%s does not exist (pattern correctly absent)", path)
			}
			return ResolveMissing(p, defMissing, msg, fmt.Sprintf("%s: file not found", path))
		}
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("reading %s: %v", path, err)}
	}

	found := re.Match(data)
	switch {
	case mode == "present" && found:
		return DetectResult{Status: StatusPass, Message: "pattern found", Detail: fmt.Sprintf("pattern %q matched in %s", pattern, path)}
	case mode == "present" && !found:
		return DetectResult{Status: StatusFail, Message: fmt.Sprintf("pattern %q not found in %s", pattern, path), Detail: fmt.Sprintf("pattern %q did not match in %s", pattern, path)}
	case mode == "absent" && !found:
		return DetectResult{Status: StatusPass, Message: "pattern correctly absent", Detail: fmt.Sprintf("pattern %q absent from %s", pattern, path)}
	default: // absent && found
		return DetectResult{Status: StatusFail, Message: fmt.Sprintf("pattern %q found in %s but should be absent", pattern, path), Detail: fmt.Sprintf("pattern %q matched in %s", pattern, path)}
	}
}
