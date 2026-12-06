package actions

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// config-value parses generic "KEY value" or "KEY=value" configuration files
// (such as /etc/login.defs) cleanly without brittle numeric regexes.
func init() {
	Register("config-value", Action{
		Detect:    configValueDetect,
		PathParam: "path",
		Params: []ParamSpec{
			{Name: "path", Required: true, Kind: KindString},
			{Name: "key", Required: true, Kind: KindString},
			{Name: "op", Kind: KindString},
			{Name: "desired", Required: true, Kind: KindStringList},
			{Name: "if_unset", Kind: KindString},
		},
		Validate: func(phase string, p Params) error {
			_, err := parseConfigValueParams(p)
			return err
		},
	})
}

type configValueSpec struct {
	path        string
	key         string
	op          string
	desired     string
	desiredList []string
	desiredMask uint64
	ifUnset     string
}

var kvLineRE = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+)\s*(?:=\s*|\s+)(.*?)\s*$`)

func parseInt64(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n, err == nil
}

func parseConfigValueParams(p Params) (configValueSpec, error) {
	var spec configValueSpec
	var err error
	spec.path, err = p.String("path")
	if err != nil {
		return spec, err
	}
	spec.key, err = p.String("key")
	if err != nil {
		return spec, err
	}
	spec.op = strings.ToLower(strings.TrimSpace(p.StringOr("op", "eq")))
	spec.ifUnset = strings.ToLower(strings.TrimSpace(p.StringOr("if_unset", "fail")))
	switch spec.ifUnset {
	case "fail", "skip", "pass":
	default:
		return spec, fmt.Errorf("invalid if_unset %q (must be fail, skip, or pass)", spec.ifUnset)
	}

	switch spec.op {
	case "eq":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
	case "in":
		spec.desiredList, err = p.StringList("desired")
		if err != nil {
			return spec, err
		}
	case "le", "ge":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		if _, ok := parseInt64(spec.desired); !ok {
			return spec, fmt.Errorf("invalid integer desired value %q for op %q", spec.desired, spec.op)
		}
	case "between":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		if _, _, err := parseBetween(spec.desired, parseInt64); err != nil {
			return spec, err
		}
	case "mask_covers":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		m, err := strconv.ParseUint(strings.TrimSpace(spec.desired), 8, 32)
		if err != nil {
			return spec, fmt.Errorf("invalid octal mask %q for mask_covers: %w", spec.desired, err)
		}
		spec.desiredMask = m
	default:
		return spec, fmt.Errorf("unsupported config-value op %q (must be eq, le, ge, between, in, or mask_covers)", spec.op)
	}
	return spec, nil
}

func stripInlineComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func unquoteKV(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func configValueDetect(p Params) DetectResult {
	spec, err := parseConfigValueParams(p)
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}

	data, err := os.ReadFile(spec.path)
	if err != nil {
		if os.IsNotExist(err) {
			return ResolveMissing(p, "error", fmt.Sprintf("%s does not exist", spec.path), fmt.Sprintf("%s: file not found", spec.path))
		}
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("reading %s: %v", spec.path, err)}
	}

	var values []string
	for _, rawLine := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		clean := strings.TrimSpace(stripInlineComment(rawLine))
		if clean == "" {
			continue
		}
		m := kvLineRE.FindStringSubmatch(clean)
		if m == nil {
			continue
		}
		if m[1] == spec.key {
			values = append(values, unquoteKV(m[2]))
		}
	}

	if len(values) == 0 {
		msg := fmt.Sprintf("%s is not set in %s", spec.key, spec.path)
		switch spec.ifUnset {
		case "skip":
			return DetectResult{Status: StatusSkip, Message: msg, Detail: msg}
		case "pass":
			return DetectResult{Status: StatusPass, Message: msg, Detail: msg}
		default:
			return DetectResult{Status: StatusFail, Message: msg, Detail: msg}
		}
	}

	first := values[0]
	for _, v := range values[1:] {
		if v != first {
			return DetectResult{
				Status:  StatusFail,
				Message: fmt.Sprintf("%s has conflicting definitions in %s", spec.key, spec.path),
				Detail:  fmt.Sprintf("conflicting duplicate definitions for %s: %v", spec.key, values),
			}
		}
	}

	var matched bool
	var expectedDesc string
	switch spec.op {
	case "eq":
		matched = first == spec.desired
		expectedDesc = fmt.Sprintf("%q", spec.desired)
	case "in":
		for _, candidate := range spec.desiredList {
			if first == candidate {
				matched = true
				break
			}
		}
		expectedDesc = fmt.Sprintf("one of %v", spec.desiredList)
	case "le", "ge", "between":
		num, ok := parseInt64(first)
		if !ok {
			msg := fmt.Sprintf("%s = %q in %s is not numeric", spec.key, first, spec.path)
			return DetectResult{Status: StatusError, Message: msg, Detail: msg}
		}
		matched, expectedDesc, err = evalNumericOp(num, spec.op, spec.desired, parseInt64)
		if err != nil {
			return DetectResult{Status: StatusError, Message: err.Error()}
		}
	case "mask_covers":
		val, err := strconv.ParseUint(strings.TrimSpace(first), 8, 32)
		if err != nil {
			msg := fmt.Sprintf("%s = %q in %s is not valid octal", spec.key, first, spec.path)
			return DetectResult{Status: StatusError, Message: msg, Detail: msg}
		}
		matched = (val & spec.desiredMask) == spec.desiredMask
		expectedDesc = fmt.Sprintf("octal mask covering %s", spec.desired)
	}

	detail := fmt.Sprintf("%s = %q in %s; expected %s", spec.key, first, spec.path, expectedDesc)
	if matched {
		return DetectResult{Status: StatusPass, Message: fmt.Sprintf("%s = %s (%s)", spec.key, first, spec.path), Detail: detail}
	}
	return DetectResult{Status: StatusFail, Message: fmt.Sprintf("%s is %q in %s, expected %s", spec.key, first, spec.path, expectedDesc), Detail: detail}
}
