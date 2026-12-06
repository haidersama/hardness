package actions

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// passwd-check inspects colon-delimited passwd files safely without complex
// regexes. Currently supports check: uid0_only_root.
func init() {
	Register("passwd-check", Action{
		Detect:    passwdCheckDetect,
		PathParam: "path",
		Params: []ParamSpec{
			{Name: "path", Kind: KindString},
			{Name: "check", Required: true, Kind: KindString},
		},
		Validate: func(phase string, p Params) error {
			check, err := p.String("check")
			if err != nil {
				return err
			}
			if check != "uid0_only_root" {
				return fmt.Errorf("unsupported passwd-check %q (must be uid0_only_root)", check)
			}
			return nil
		},
	})
}

func passwdCheckDetect(p Params) DetectResult {
	path := p.StringOr("path", "/etc/passwd")
	check, err := p.String("check")
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}
	if check != "uid0_only_root" {
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("unsupported check %q", check)}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ResolveMissing(p, "error", fmt.Sprintf("%s does not exist", path), fmt.Sprintf("%s: file not found", path))
		}
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("reading %s: %v", path, err)}
	}

	var offenders []string
	var warnings []string
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for idx, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			warnings = append(warnings, fmt.Sprintf("warning: line %d has %d field(s) (expected 7)", idx+1, len(fields)))
		}
		if len(fields) >= 3 {
			uid, convErr := strconv.Atoi(strings.TrimSpace(fields[2]))
			if convErr == nil && uid == 0 && fields[0] != "root" {
				offenders = append(offenders, fields[0])
			}
		}
	}

	detailParts := make([]string, 0, 2)
	if len(offenders) > 0 {
		detailParts = append(detailParts, "non-root UID 0 accounts: "+strings.Join(offenders, ", "))
	}
	if len(warnings) > 0 {
		detailParts = append(detailParts, strings.Join(warnings, "; "))
	}
	detail := strings.Join(detailParts, "; ")

	if len(offenders) > 0 {
		return DetectResult{
			Status:  StatusFail,
			Message: fmt.Sprintf("non-root UID 0 account(s) in %s: %s", path, strings.Join(offenders, ", ")),
			Detail:  detail,
		}
	}
	if detail == "" {
		detail = fmt.Sprintf("only root has UID 0 in %s", path)
	}
	return DetectResult{
		Status:  StatusPass,
		Message: fmt.Sprintf("only root has UID 0 in %s", path),
		Detail:  detail,
	}
}
