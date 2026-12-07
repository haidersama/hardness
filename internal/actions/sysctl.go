package actions

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	sysctlProcRoot   = "/proc/sys"
	sysctlPersistDir = "/etc/sysctl.d"
	sysctlMainConf   = "/etc/sysctl.conf"
	validSysctlKeyRE = regexp.MustCompile(`^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_-]+)+$`)
)

// sysctl audits and fixes one or more Linux kernel parameters via /proc/sys
// and persists changes atomically under /etc/sysctl.d/99-hardness-*.conf.
// Supports comparison operators (eq, le, ge, between, in) and fix_value.
func init() {
	Register("sysctl", Action{
		Detect:   sysctlDetect,
		Fix:      sysctlFix,
		Rollback: sysctlRollback,
		Params: []ParamSpec{
			{Name: "key", Kind: KindString},
			{Name: "keys", Kind: KindStringList},
			{Name: "op", Kind: KindString},
			{Name: "desired", Required: true, Kind: KindStringList},
			{Name: "fix_value", Kind: KindString},
		},
		Validate: validateSysctlParams,
	})
}

type sysctlSpec struct {
	keys        []string
	op          string
	desired     string
	desiredList []string
	fixValue    string
}

func validateSysctlParams(phase string, p Params) error {
	if phase == "rollback" {
		return nil
	}
	spec, err := parseSysctlParams(p)
	if err != nil {
		return err
	}
	if phase == "fix" && spec.fixValue == "" {
		return fmt.Errorf("sysctl with op %q requires \"fix_value\" in fix phase", spec.op)
	}
	return nil
}

func sysctlKeys(p Params) ([]string, error) {
	_, hasKey := p["key"]
	_, hasKeys := p["keys"]
	if hasKey && hasKeys {
		return nil, fmt.Errorf("sysctl cannot specify both \"key\" and \"keys\"")
	}
	var keys []string
	if hasKeys {
		var err error
		keys, err = p.StringList("keys")
		if err != nil {
			return nil, err
		}
	} else {
		k, err := p.String("key")
		if err != nil {
			return nil, err
		}
		keys = []string{k}
	}
	for _, k := range keys {
		if err := validateSysctlKey(k); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

func validateSysctlKey(key string) error {
	if strings.Contains(key, "/") || strings.Contains(key, `\`) || strings.Contains(key, "..") {
		return fmt.Errorf("invalid sysctl key %q: path separators and '..' are disallowed", key)
	}
	if !validSysctlKeyRE.MatchString(key) {
		return fmt.Errorf("invalid sysctl key %q", key)
	}
	return nil
}

func parseSysctlParams(p Params) (sysctlSpec, error) {
	var spec sysctlSpec
	keys, err := sysctlKeys(p)
	if err != nil {
		return spec, err
	}
	spec.keys = keys
	spec.op = strings.ToLower(strings.TrimSpace(p.StringOr("op", "eq")))
	explicitFix := strings.TrimSpace(p.StringOr("fix_value", ""))

	switch spec.op {
	case "eq":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		spec.desired = strings.TrimSpace(spec.desired)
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
		spec.desired = strings.TrimSpace(spec.desired)
		if _, ok := parseInt64(spec.desired); !ok {
			return spec, fmt.Errorf("invalid integer desired value %q for op %q", spec.desired, spec.op)
		}
		spec.fixValue = spec.desired
	case "between":
		spec.desired, err = p.String("desired")
		if err != nil {
			return spec, err
		}
		spec.desired = strings.TrimSpace(spec.desired)
		if _, _, err := parseBetween(spec.desired, parseInt64); err != nil {
			return spec, err
		}
		spec.fixValue = ""
	default:
		return spec, fmt.Errorf("unsupported sysctl op %q (must be eq, le, ge, between, or in)", spec.op)
	}

	if explicitFix != "" {
		spec.fixValue = explicitFix
	}
	return spec, nil
}

func evalSysctlValue(current string, spec sysctlSpec) (bool, string, error) {
	switch spec.op {
	case "eq":
		return current == spec.desired, fmt.Sprintf("%q", spec.desired), nil
	case "in":
		for _, allowed := range spec.desiredList {
			if current == allowed {
				return true, fmt.Sprintf("one of %v", spec.desiredList), nil
			}
		}
		return false, fmt.Sprintf("one of %v", spec.desiredList), nil
	case "le", "ge", "between":
		num, ok := parseInt64(current)
		if !ok {
			return false, "", fmt.Errorf("non-numeric sysctl value %q for op %q", current, spec.op)
		}
		return evalNumericOp(num, spec.op, spec.desired, parseInt64)
	default:
		return false, "", fmt.Errorf("unsupported sysctl op %q", spec.op)
	}
}

func sysctlProcPath(key string) string {
	return filepath.Join(sysctlProcRoot, strings.ReplaceAll(key, ".", "/"))
}

func sysctlPersistPath(key string) string {
	safe := strings.ReplaceAll(key, ".", "_")
	return filepath.Join(sysctlPersistDir, "99-hardness-"+safe+".conf")
}

func readSysctl(key string) (string, error) {
	data, err := os.ReadFile(sysctlProcPath(key))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func sysctlDetect(p Params) DetectResult {
	spec, err := parseSysctlParams(p)
	if err != nil {
		return DetectResult{Status: StatusError, Message: err.Error()}
	}

	var mismatches []string
	var missingKeys []string
	var details []string
	for _, key := range spec.keys {
		current, err := readSysctl(key)
		if err != nil {
			if os.IsNotExist(err) {
				missingKeys = append(missingKeys, key)
				details = append(details, fmt.Sprintf("%s=MISSING", key))
				continue
			}
			return DetectResult{Status: StatusError, Message: fmt.Sprintf("reading %s: %v", key, err)}
		}
		details = append(details, fmt.Sprintf("%s=%s", key, current))
		matched, expectedDesc, evalErr := evalSysctlValue(current, spec)
		if evalErr != nil {
			return DetectResult{Status: StatusError, Message: fmt.Sprintf("%s: %v", key, evalErr)}
		}
		if !matched {
			mismatches = append(mismatches, fmt.Sprintf("%s is %q, expected %s", key, current, expectedDesc))
		}
	}

	detail := strings.Join(details, ", ")
	if len(mismatches) > 0 {
		return DetectResult{Status: StatusFail, Message: strings.Join(mismatches, "; "), Detail: detail}
	}
	if len(missingKeys) > 0 {
		msg := fmt.Sprintf("kernel parameter(s) %s do not exist on this system", strings.Join(missingKeys, ", "))
		return ResolveMissing(p, "error", msg, detail)
	}
	if len(spec.keys) == 1 {
		return DetectResult{Status: StatusPass, Message: fmt.Sprintf("%s compliant", spec.keys[0]), Detail: detail}
	}
	return DetectResult{Status: StatusPass, Message: fmt.Sprintf("%d kernel parameters compliant", len(spec.keys)), Detail: detail}
}

type sysctlBackupEntry struct {
	Key             string `json:"key"`
	PrevLiveValue   string `json:"prev_live_value"`
	PersistPath     string `json:"persist_path"`
	PersistExisted  bool   `json:"persist_existed"`
	PersistPrev     string `json:"persist_prev"`
	PersistMode     uint32 `json:"persist_mode"`
	PersistAfterSHA string `json:"persist_after_sha"`
}

func sysctlFix(p Params, dryRun bool) FixResult {
	spec, err := parseSysctlParams(p)
	if err != nil {
		return FixResult{Message: err.Error()}
	}
	if spec.fixValue == "" {
		return FixResult{Message: fmt.Sprintf("sysctl with op %q requires fix_value", spec.op)}
	}

	type pendingKey struct {
		key            string
		prevLive       string
		persistPath    string
		persistExisted bool
		persistPrev    []byte
		persistMode    uint32
	}
	var toChange []pendingKey
	skipMissing := p.StringOr("if_missing", "error") == "skip"
	for _, key := range spec.keys {
		prevLive, err := readSysctl(key)
		if err != nil {
			if os.IsNotExist(err) && skipMissing {
				continue
			}
			return FixResult{Message: fmt.Sprintf("reading current value of %s: %v", key, err)}
		}
		matched, _, evalErr := evalSysctlValue(prevLive, spec)
		if evalErr != nil {
			return FixResult{Message: fmt.Sprintf("%s: %v", key, evalErr)}
		}
		if matched {
			continue
		}
		persistPath := sysctlPersistPath(key)
		var persistPrev []byte
		var persistMode uint32 = 0644
		persistExisted := false
		if st, statErr := os.Stat(persistPath); statErr == nil {
			persistExisted = true
			persistMode = toPOSIXMode(st.Mode())
			persistPrev, err = os.ReadFile(persistPath)
			if err != nil {
				return FixResult{Message: fmt.Sprintf("reading %s: %v", persistPath, err)}
			}
		}
		toChange = append(toChange, pendingKey{
			key:            key,
			prevLive:       prevLive,
			persistPath:    persistPath,
			persistExisted: persistExisted,
			persistPrev:    persistPrev,
			persistMode:    persistMode,
		})
	}

	if len(toChange) == 0 {
		return FixResult{Changed: false, NoOp: true, Message: "already compliant"}
	}

	if dryRun {
		names := make([]string, len(toChange))
		for i, c := range toChange {
			names[i] = c.key
		}
		return FixResult{
			Changed: true,
			Message: fmt.Sprintf("would set %s = %s (live + %s)", strings.Join(names, ", "), spec.fixValue, sysctlPersistDir),
		}
	}

	var entries []sysctlBackupEntry
	var summary []string
	var warnings []string
	for _, c := range toChange {
		if err := os.WriteFile(sysctlProcPath(c.key), []byte(spec.fixValue+"\n"), 0644); err != nil {
			_ = restoreSysctlEntries(entries, true)
			return FixResult{Message: fmt.Sprintf("writing live value for %s: %v", c.key, err)}
		}
		if err := os.MkdirAll(filepath.Dir(c.persistPath), 0755); err != nil {
			_ = os.WriteFile(sysctlProcPath(c.key), []byte(c.prevLive+"\n"), 0644)
			_ = restoreSysctlEntries(entries, true)
			return FixResult{Message: fmt.Sprintf("creating %s: %v", filepath.Dir(c.persistPath), err)}
		}
		content := fmt.Sprintf("# managed by hardness -- do not edit by hand, run `hardness rollback` instead\n%s = %s\n", c.key, spec.fixValue)
		if err := atomicWrite(c.persistPath, []byte(content), os.FileMode(c.persistMode)); err != nil {
			_ = os.WriteFile(sysctlProcPath(c.key), []byte(c.prevLive+"\n"), 0644)
			_ = restoreSysctlEntries(entries, true)
			return FixResult{Message: fmt.Sprintf("writing %s: %v", c.persistPath, err)}
		}
		entries = append(entries, sysctlBackupEntry{
			Key:             c.key,
			PrevLiveValue:   c.prevLive,
			PersistPath:     c.persistPath,
			PersistExisted:  c.persistExisted,
			PersistPrev:     string(c.persistPrev),
			PersistMode:     c.persistMode,
			PersistAfterSHA: sha([]byte(content)),
		})
		summary = append(summary, fmt.Sprintf("%s = %s (live + %s)", c.key, spec.fixValue, c.persistPath))
		if conflicts := findConflictingSysctlConfigs(c.key, spec.fixValue, c.persistPath); len(conflicts) > 0 {
			warnings = append(warnings, fmt.Sprintf("WARNING: %s may be overridden on reboot by %s", c.key, strings.Join(conflicts, ", ")))
		}
	}

	msg := "set " + strings.Join(summary, "; ")
	if len(warnings) > 0 {
		msg += " (" + strings.Join(warnings, "; ") + ")"
	}
	return FixResult{
		Changed: true,
		Message: msg,
		Backup: &Backup{
			ActionType: "sysctl",
			Data:       map[string]interface{}{"entries": entries},
		},
	}
}

func findConflictingSysctlConfigs(key, desired, selfPath string) []string {
	var paths []string
	if matches, err := filepath.Glob(filepath.Join(sysctlPersistDir, "*.conf")); err == nil {
		sort.Strings(matches)
		selfBase := filepath.Base(selfPath)
		for _, m := range matches {
			base := filepath.Base(m)
			if m == selfPath || base <= selfBase {
				continue
			}
			paths = append(paths, m)
		}
	}
	if _, err := os.Stat(sysctlMainConf); err == nil {
		paths = append(paths, sysctlMainConf)
	}

	var conflicts []string
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			clean := strings.TrimSpace(stripInlineComment(raw))
			if clean == "" {
				continue
			}
			m := kvLineRE.FindStringSubmatch(clean)
			if m != nil && m[1] == key && strings.TrimSpace(m[2]) != desired {
				conflicts = append(conflicts, fmt.Sprintf("%s (%s=%s)", path, key, strings.TrimSpace(m[2])))
			}
		}
	}
	return conflicts
}

func sysctlRollback(p Params, b Backup, force bool) error {
	if rawEntries, ok := b.Data["entries"]; ok {
		raw, err := json.Marshal(rawEntries)
		if err != nil {
			return err
		}
		var entries []sysctlBackupEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return fmt.Errorf("corrupt sysctl rollback data: %w", err)
		}
		if len(entries) == 0 {
			return fmt.Errorf("rollback data contains no sysctl entries")
		}
		return restoreSysctlEntries(entries, force)
	}

	key, _ := b.Data["key"].(string)
	prevLive, _ := b.Data["prev_live_value"].(string)
	persistPath, _ := b.Data["persist_path"].(string)
	persistExisted, _ := b.Data["persist_existed"].(bool)
	persistPrev, _ := b.Data["persist_prev"].(string)

	if key == "" || persistPath == "" {
		return fmt.Errorf("rollback data incomplete")
	}
	return restoreSysctlEntries([]sysctlBackupEntry{{
		Key:            key,
		PrevLiveValue:  prevLive,
		PersistPath:    persistPath,
		PersistExisted: persistExisted,
		PersistPrev:    persistPrev,
		PersistMode:    0644,
	}}, force)
}

func restoreSysctlEntries(entries []sysctlBackupEntry, force bool) error {
	if !force {
		var problems []string
		for _, e := range entries {
			if e.PersistAfterSHA == "" {
				continue
			}
			cur, err := os.ReadFile(e.PersistPath)
			switch {
			case err == nil:
				if sha(cur) != e.PersistAfterSHA {
					problems = append(problems, e.PersistPath+" was modified after hardness changed it")
				}
			case os.IsNotExist(err):
			default:
				problems = append(problems, fmt.Sprintf("%s: %v", e.PersistPath, err))
			}
		}
		if len(problems) > 0 {
			return fmt.Errorf("refusing to roll back (%s); re-run with --force to overwrite anyway", strings.Join(problems, "; "))
		}
	}

	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if err := validateSysctlKey(e.Key); err != nil {
			return err
		}
		if err := os.WriteFile(sysctlProcPath(e.Key), []byte(e.PrevLiveValue+"\n"), 0644); err != nil {
			return fmt.Errorf("restoring live value for %s: %w", e.Key, err)
		}
		if e.PersistExisted {
			mode := os.FileMode(0644)
			if e.PersistMode != 0 {
				mode = toGoFileMode(e.PersistMode)
			}
			if err := atomicWrite(e.PersistPath, []byte(e.PersistPrev), mode); err != nil {
				return fmt.Errorf("restoring %s: %w", e.PersistPath, err)
			}
		} else {
			if err := os.Remove(e.PersistPath); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("removing %s: %w", e.PersistPath, err)
			}
		}
	}
	return nil
}
