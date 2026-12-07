package actions

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/haidersama/hardness/internal/sshconf"
)

// validateSSHDConfig validates a modified sshd_config via `sshd -t -f`.
// Package-level variable so unit tests can stub it deterministically.
var validateSSHDConfig = defaultValidateSSHDConfig

func defaultValidateSSHDConfig(configPath string) error {
	sshdPath := ""
	for _, cand := range []string{"/usr/sbin/sshd", "/sbin/sshd"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			sshdPath = cand
			break
		}
	}
	if sshdPath == "" {
		if p, err := exec.LookPath("sshd"); err == nil {
			sshdPath = p
		}
	}
	if sshdPath == "" {
		return nil
	}
	out, err := exec.Command(sshdPath, "-t", "-f", configPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ssh-directive audits and fixes a single sshd_config keyword using its
// EFFECTIVE value (Include-aware, first-value-wins, Match-block-excluded,
// OpenSSH-default-aware). Supports comparison operators: eq, le, ge,
// between, and in.
func init() {
	Register("ssh-directive", Action{
		Detect:    sshDirectiveDetect,
		Fix:       sshDirectiveFix,
		Rollback:  sshDirectiveRollback,
		PathParam: "config_path",
		Params: []ParamSpec{
			{Name: "key", Required: true, Kind: KindString},
			{Name: "desired", Required: true, Kind: KindStringList},
			{Name: "op", Kind: KindString},
			{Name: "fix_value", Kind: KindString},
			{Name: "config_path", Kind: KindString},
		},
		Validate: validateSSHDirectiveParams,
	})
}

type sshDirectiveSpec struct {
	key         string
	op          string
	desired     string
	desiredList []string
	fixValue    string
	configPath  string
}

func validateSSHDirectiveParams(phase string, p Params) error {
	if phase == "rollback" {
		return nil
	}
	spec, err := parseSSHDirectiveParams(p)
	if err != nil {
		return err
	}
	if phase == "fix" && spec.fixValue == "" {
		return fmt.Errorf("ssh-directive with op %q requires \"fix_value\" in fix phase", spec.op)
	}
	return nil
}

func parseSSHNum(s string) (int64, bool) {
	n, ok := sshconf.ParseNumber(s)
	return int64(n), ok
}

func parseSSHDirectiveParams(p Params) (sshDirectiveSpec, error) {
	var spec sshDirectiveSpec
	var err error
	spec.key, err = p.String("key")
	if err != nil {
		return spec, err
	}
	spec.op = strings.ToLower(strings.TrimSpace(p.StringOr("op", "eq")))
	spec.configPath = p.StringOr("config_path", "/etc/ssh/sshd_config")
	explicitFix := p.StringOr("fix_value", "")

	switch spec.op {
	case "eq":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		spec.fixValue = spec.desired
	case "in":
		spec.desiredList, err = p.StringList("desired")
		if err != nil {
			return spec, err
		}
		spec.fixValue = spec.desiredList[0]
	case "le", "ge":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		if _, ok := parseSSHNum(spec.desired); !ok {
			return spec, fmt.Errorf("invalid numeric desired value %q for op %q", spec.desired, spec.op)
		}
		spec.fixValue = spec.desired
	case "between":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		if _, _, err := parseBetween(spec.desired, parseSSHNum); err != nil {
			return spec, err
		}
		spec.fixValue = "" // required explicitly for fix
	default:
		return spec, fmt.Errorf("unsupported ssh-directive op %q (must be eq, le, ge, between, or in)", spec.op)
	}

	if explicitFix != "" {
		spec.fixValue = explicitFix
	}
	return spec, nil
}

func evalSSHDirective(eff sshconf.Effective, spec sshDirectiveSpec) (Status, string, string) {
	if !eff.Known {
		msg := fmt.Sprintf("unknown keyword %q (no value set and no known default recorded)", spec.key)
		return StatusError, msg, msg
	}

	sourceLabel := "OpenSSH default, not explicitly set"
	if !eff.IsDefault && eff.Source != nil {
		sourceLabel = "set in " + eff.Source.File
	}

	var matched bool
	var expectedDesc string

	switch spec.op {
	case "eq":
		matched = sshconf.Normalize(eff.Value) == sshconf.Normalize(spec.desired)
		expectedDesc = fmt.Sprintf("%q", spec.desired)
	case "in":
		normCur := sshconf.Normalize(eff.Value)
		for _, allowed := range spec.desiredList {
			if normCur == sshconf.Normalize(allowed) {
				matched = true
				break
			}
		}
		expectedDesc = fmt.Sprintf("one of %v", spec.desiredList)
	case "le", "ge", "between":
		num, ok := parseSSHNum(eff.Value)
		if !ok {
			msg := fmt.Sprintf("%s = %q (%s) is not numeric for op %q", spec.key, eff.Value, sourceLabel, spec.op)
			return StatusError, msg, msg
		}
		var err error
		matched, expectedDesc, err = evalNumericOp(num, spec.op, spec.desired, parseSSHNum)
		if err != nil {
			return StatusError, err.Error(), err.Error()
		}
	}

	detail := fmt.Sprintf("%s = %s (%s); expected %s", spec.key, eff.Value, sourceLabel, expectedDesc)
	if matched {
		if eff.IsDefault {
			return StatusPass, fmt.Sprintf("%s = %s (OpenSSH default, not explicitly set)", spec.key, eff.Value), detail
		}
		return StatusPass, fmt.Sprintf("%s = %s (set in %s)", spec.key, eff.Value, eff.Source.File), detail
	}

	if eff.IsDefault {
		return StatusFail, fmt.Sprintf("%s defaults to %q, expected %s — no explicit setting found", spec.key, eff.Value, expectedDesc), detail
	}
	return StatusFail, fmt.Sprintf("%s is %q in %s, expected %s", spec.key, eff.Value, eff.Source.File, expectedDesc), detail
}

func sshDirectiveDetect(p Params) DetectResult {
	spec, err := parseSSHDirectiveParams(p)
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}
	cfg, err := sshconf.Parse(spec.configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return ResolveMissing(p, "skip", "sshd not installed / config not found", fmt.Sprintf("%s does not exist", spec.configPath))
		}
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("parsing %s: %v", spec.configPath, err)}
	}

	eff := cfg.Effective(spec.key)
	status, msg, detail := evalSSHDirective(eff, spec)
	return DetectResult{Status: status, Message: msg, Detail: detail}
}

func sshDirectiveFix(p Params, dryRun bool) FixResult {
	spec, err := parseSSHDirectiveParams(p)
	if err != nil {
		return FixResult{Message: err.Error()}
	}
	if spec.fixValue == "" {
		return FixResult{Message: fmt.Sprintf("ssh-directive with op %q requires fix_value", spec.op)}
	}

	cfg, err := sshconf.Parse(spec.configPath)
	if err != nil {
		return FixResult{Message: fmt.Sprintf("parsing %s: %v", spec.configPath, err)}
	}

	eff := cfg.Effective(spec.key)
	status, msg, _ := evalSSHDirective(eff, spec)
	switch status {
	case StatusPass:
		if eff.IsDefault {
			return FixResult{Changed: false, NoOp: true, Message: "already compliant (matches OpenSSH default)"}
		}
		return FixResult{Changed: false, NoOp: true, Message: "already compliant"}
	case StatusError:
		return FixResult{Message: msg}
	}

	occ := cfg.Occurrences(spec.key)
	byFile := map[string][]int{}
	for _, o := range occ {
		byFile[o.File] = append(byFile[o.File], o.Line)
	}
	if _, ok := byFile[spec.configPath]; !ok {
		byFile[spec.configPath] = nil
	}

	desiredLine := fmt.Sprintf("%s %s", spec.key, spec.fixValue)

	firstMatchLine, hasMatch := cfg.FirstMatch[spec.configPath]
	if dryRun {
		where := "appending to"
		if hasMatch {
			where = "inserting before Match in"
		}
		return FixResult{
			Changed: true,
			Message: fmt.Sprintf("would set %q across %d file(s), %s %s", desiredLine, len(byFile), where, spec.configPath),
		}
	}

	files := make([]string, 0, len(byFile))
	for file := range byFile {
		files = append(files, file)
	}
	sort.Strings(files)

	var snaps []fileSnap
	keyRE := regexp.MustCompile(`(?i)^\s*` + regexp.QuoteMeta(spec.key) + `\b`)
	for _, file := range files {
		commentLines := byFile[file]
		snap, err := takeSnap(file)
		if err != nil {
			_ = restoreSnaps(snaps, true)
			return FixResult{Message: fmt.Sprintf("reading %s: %v", file, err)}
		}
		lines := splitLines(string(snap.Content))
		toComment := map[int]bool{}
		for _, i := range commentLines {
			toComment[i] = true
		}
		newLines := make([]string, 0, len(lines)+1)
		inserted := false
		for i, l := range lines {
			if file == spec.configPath && hasMatch && i == firstMatchLine && !inserted {
				newLines = append(newLines, desiredLine)
				inserted = true
			}
			if toComment[i] && keyRE.MatchString(l) {
				newLines = append(newLines, "# "+l+"  # disabled by hardness")
			} else {
				newLines = append(newLines, l)
			}
		}
		if file == spec.configPath && !inserted {
			newLines = append(newLines, desiredLine)
		}
		newContent := joinLines(newLines)

		mode := os.FileMode(0644)
		if snap.Existed {
			mode = os.FileMode(snap.Mode)
		} else {
			if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
				_ = restoreSnaps(snaps, true)
				return FixResult{Message: fmt.Sprintf("creating %s: %v", filepath.Dir(file), err)}
			}
		}
		if err := atomicWrite(file, []byte(newContent), mode); err != nil {
			_ = restoreSnaps(snaps, true)
			return FixResult{Message: fmt.Sprintf("writing %s: %v", file, err)}
		}
		snap.AfterSHA = sha([]byte(newContent))
		snaps = append(snaps, snap)
	}

	if err := validateSSHDConfig(spec.configPath); err != nil {
		_ = restoreSnaps(snaps, true)
		return FixResult{Message: fmt.Sprintf("sshd -t rejected updated config (reverted): %v", err)}
	}

	return FixResult{
		Changed: true,
		Message: fmt.Sprintf("set %q (%d file(s) touched: %s)", desiredLine, len(snaps), strings.Join(fileList(snaps), ", ")),
		Backup:  snapBackup("ssh-directive", snaps),
	}
}

func fileList(snaps []fileSnap) []string {
	out := make([]string, len(snaps))
	for i, s := range snaps {
		out[i] = s.Path
	}
	return out
}

func sshDirectiveRollback(p Params, b Backup, force bool) error {
	snaps, err := decodeSnaps(b)
	if err != nil {
		return err
	}
	return restoreSnaps(snaps, force)
}
