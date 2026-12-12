package actions

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// file-set-line hardens a single directive in a line-oriented config file
// (sshd_config-style: "Key Value", one directive per line, "#" comments).
func init() {
	Register("file-set-line", Action{
		Detect:    fileSetLineDetect,
		Fix:       fileSetLineFix,
		Rollback:  fileSetLineRollback,
		PathParam: "path",
		Params: []ParamSpec{
			{Name: "path", Required: true, Kind: KindString},
			{Name: "match_pattern", Required: true, Kind: KindString},
			{Name: "desired_line", Required: true, Kind: KindString},
			{Name: "create_if_missing", Kind: KindBool},
		},
		Validate: func(phase string, p Params) error {
			if phase == "rollback" {
				return nil
			}
			pat, err := p.String("match_pattern")
			if err != nil {
				return err
			}
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("invalid match_pattern: %w", err)
			}
			return nil
		},
	})
}

func fileSetLineParams(p Params) (path, pattern, desired string, createIfMissing bool, re *regexp.Regexp, err error) {
	path, err = p.String("path")
	if err != nil {
		return
	}
	pattern, err = p.String("match_pattern")
	if err != nil {
		return
	}
	desired, err = p.String("desired_line")
	if err != nil {
		return
	}
	createIfMissing = p.BoolOr("create_if_missing", true)
	re, err = regexp.Compile(pattern)
	if err != nil {
		err = fmt.Errorf("invalid match_pattern: %w", err)
	}
	return
}

// activeMatches returns the indices of lines that are uncommented and
// match re.
func activeMatches(lines []string, re *regexp.Regexp) []int {
	var idx []int
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			continue
		}
		if re.MatchString(line) {
			idx = append(idx, i)
		}
	}
	return idx
}

func fileSetLineDetect(p Params) DetectResult {
	path, _, desired, createIfMissing, re, err := fileSetLineParams(p)
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			defMissing := "error"
			msg := fmt.Sprintf("%s does not exist", path)
			if createIfMissing {
				defMissing = "fail"
				msg = fmt.Sprintf("%s does not exist (would be created)", path)
				// If the parent directory is absent too, the component this
				// file belongs to is not installed (e.g. no /etc/modprobe.d
				// on a minimal container): not applicable, not a finding.
				if _, derr := os.Stat(filepath.Dir(path)); os.IsNotExist(derr) {
					defMissing = "skip"
					msg = fmt.Sprintf("%s does not exist and neither does its directory", path)
				}
			}
			return ResolveMissing(p, defMissing, msg, fmt.Sprintf("%s: file not found", path))
		}
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("reading %s: %v", path, err)}
	}

	lines := splitLines(string(data))
	matches := activeMatches(lines, re)

	if len(matches) == 1 && strings.TrimSpace(lines[matches[0]]) == strings.TrimSpace(desired) {
		msg := fmt.Sprintf("%s is set correctly", strings.TrimSpace(desired))
		return DetectResult{Status: StatusPass, Message: msg, Detail: msg}
	}
	if len(matches) == 0 {
		msg := fmt.Sprintf("no active directive found; expected %q", desired)
		return DetectResult{Status: StatusFail, Message: msg, Detail: fmt.Sprintf("%s: %s", path, msg)}
	}
	current := strings.TrimSpace(lines[matches[len(matches)-1]])
	extra := ""
	if len(matches) > 1 {
		extra = fmt.Sprintf(" (%d conflicting active lines found)", len(matches))
	}
	msg := fmt.Sprintf("current value %q does not match expected %q%s", current, desired, extra)
	return DetectResult{Status: StatusFail, Message: msg, Detail: fmt.Sprintf("%s: %s", path, msg)}
}

func fileSetLineFix(p Params, dryRun bool) FixResult {
	path, _, desired, createIfMissing, re, err := fileSetLineParams(p)
	if err != nil {
		return FixResult{Message: err.Error()}
	}

	snap, err := takeSnap(path)
	if err != nil {
		return FixResult{Message: fmt.Sprintf("reading %s: %v", path, err)}
	}
	if !snap.Existed && !createIfMissing {
		return FixResult{Message: fmt.Sprintf("%s does not exist and create_if_missing is false", path)}
	}

	lines := splitLines(string(snap.Content))
	matches := activeMatches(lines, re)

	if len(matches) == 1 && strings.TrimSpace(lines[matches[0]]) == strings.TrimSpace(desired) {
		return FixResult{Changed: false, NoOp: true, Message: "already compliant"}
	}

	newLines := append([]string(nil), lines...)
	for _, i := range matches {
		newLines[i] = "# " + newLines[i] + "  # disabled by hardness"
	}
	newLines = append(newLines, desired)
	newContent := joinLines(newLines)

	if dryRun {
		msg := fmt.Sprintf("would set %q in %s (commenting out %d conflicting line(s))", desired, path, len(matches))
		if !snap.Existed {
			if _, derr := os.Stat(filepath.Dir(path)); os.IsNotExist(derr) {
				msg = fmt.Sprintf("would create %s and set %q in %s", filepath.Dir(path), desired, path)
			}
		}
		return FixResult{Changed: true, Message: msg}
	}

	mode := os.FileMode(0644)
	if snap.Existed {
		mode = os.FileMode(snap.Mode)
	} else {
		created, err := ensureParentDir(path)
		if err != nil {
			return FixResult{Message: fmt.Sprintf("preparing %s: %v", path, err)}
		}
		snap.CreatedDirs = created
	}
	if err := atomicWrite(path, []byte(newContent), mode); err != nil {
		removeCreatedDirs(snap.CreatedDirs)
		return FixResult{Message: fmt.Sprintf("writing %s: %v", path, err)}
	}
	snap.AfterSHA = sha([]byte(newContent))

	msg := fmt.Sprintf("set %q in %s", desired, path)
	if len(snap.CreatedDirs) > 0 {
		msg += fmt.Sprintf(" (created %s)", strings.Join(snap.CreatedDirs, ", "))
	}
	return FixResult{Changed: true, Message: msg, Backup: snapBackup("file-set-line", []fileSnap{snap})}
}

func fileSetLineRollback(p Params, b Backup, force bool) error {
	snaps, err := decodeSnaps(b)
	if err != nil {
		return err
	}
	return restoreSnaps(snaps, force)
}
