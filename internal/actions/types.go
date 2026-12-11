// Package actions implements the small, typed set of operations that
// templates are built from (file-grep, file-set-line, file-permission,
// sysctl, ssh-directive, config-value, passwd-check). Deliberately, there
// is no "run arbitrary shell command" action: every action is a narrow,
// auditable Go function so that a community-contributed template can only
// ever do one of a fixed set of well-understood things to a system.
package actions

import (
	"fmt"
	"sort"
	"strings"
)

// Status is the outcome of a detect check.
type Status string

const (
	StatusPass  Status = "pass"  // system already matches the hardened state
	StatusFail  Status = "fail"  // system does not match; a fix is available/needed
	StatusSkip  Status = "skip"  // check is not applicable on this system (e.g. service not installed)
	StatusError Status = "error" // the check itself could not be evaluated
)

// DetectResult is what a detect action reports.
type DetectResult struct {
	Status  Status
	Message string
	Detail  string // technical detail (e.g. current vs expected), shown with --verbose and in JSON
}

// Backup is an opaque record a Fix action returns describing how to undo
// itself. It is persisted by the backup manager and handed back verbatim
// to the matching Rollback action later — actions decide their own backup
// shape via the Data map, so new action types don't need engine changes.
type Backup struct {
	ActionType string                 `json:"action_type"`
	Data       map[string]interface{} `json:"data"`
}

// FixResult is what a fix action reports after attempting a change.
type FixResult struct {
	Changed bool // false means no modification was applied
	NoOp    bool // true when system was already compliant and nothing changed
	Message string
	Backup  *Backup // nil if nothing needs to be (or could be) recorded for rollback
}

// Params is the raw per-action argument map decoded from a template's YAML.
type Params map[string]interface{}

func (p Params) String(key string) (string, error) {
	v, ok := p[key]
	if !ok {
		return "", fmt.Errorf("missing required parameter %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("parameter %q must be a string, got %T", key, v)
	}
	return s, nil
}

func (p Params) StringOr(key, def string) string {
	if v, ok := p[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

func (p Params) BoolOr(key string, def bool) bool {
	if v, ok := p[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return def
}

// StringList parses a required parameter that may be a YAML list of strings
// or a comma-separated string.
func (p Params) StringList(key string) ([]string, error) {
	v, ok := p[key]
	if !ok {
		return nil, fmt.Errorf("missing required parameter %q", key)
	}
	return parseStringListValue(key, v)
}

// StringListOr parses an optional list/comma-separated parameter; returns
// (nil, nil) if the key is omitted.
func (p Params) StringListOr(key string) ([]string, error) {
	v, ok := p[key]
	if !ok {
		return nil, nil
	}
	return parseStringListValue(key, v)
}

func parseStringListValue(key string, v interface{}) ([]string, error) {
	switch val := v.(type) {
	case string:
		var out []string
		for _, part := range strings.Split(val, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("parameter %q must not be empty", key)
		}
		return out, nil
	case []string:
		var out []string
		for _, s := range val {
			s = strings.TrimSpace(s)
			if s != "" {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("parameter %q must not be empty", key)
		}
		return out, nil
	case []interface{}:
		out := make([]string, 0, len(val))
		for i, item := range val {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("parameter %q[%d] must be a string, got %T", key, i, item)
			}
			s = strings.TrimSpace(s)
			if s != "" {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("parameter %q must not be empty", key)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("parameter %q must be a string or list of strings, got %T", key, v)
	}
}

// ParamKind describes the expected YAML value kind of an action parameter.
type ParamKind string

const (
	KindString     ParamKind = "string"
	KindBool       ParamKind = "bool"
	KindStringList ParamKind = "string_or_list"
)

// ParamSpec declares one valid parameter for an Action.
type ParamSpec struct {
	Name     string
	Required bool
	Kind     ParamKind
}

// CommonParams are accepted by every action type.
var CommonParams = []ParamSpec{
	{Name: "pass_message", Kind: KindString},
	{Name: "fail_message", Kind: KindString},
	{Name: "if_missing", Kind: KindString},
}

// Action bundles an action type's capabilities, parameter schema, and
// optional PathParam (used by `hardness lint` to run self-test `examples`).
type Action struct {
	Detect    func(p Params) DetectResult
	Fix       func(p Params, dryRun bool) FixResult
	Rollback  func(p Params, b Backup, force bool) error
	PathParam string
	// HostPathParams name optional params that point at further real system
	// paths (e.g. file-grep's extra_paths). `hardness lint` drops them when
	// running examples so fixtures are never mixed with files from the host.
	HostPathParams []string
	Params         []ParamSpec
	Validate       func(phase string, p Params) error
}

var registry = map[string]Action{}

// Register adds an action type to the global registry. Called from each
// action implementation's init().
func Register(name string, a Action) {
	if _, exists := registry[name]; exists {
		panic(fmt.Sprintf("actions: duplicate registration for %q", name))
	}
	registry[name] = a
}

// Lookup returns the action implementation for a type name.
func Lookup(name string) (Action, bool) {
	a, ok := registry[name]
	return a, ok
}

// Names returns all registered action type names sorted alphabetically.
func Names() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ValidateParams validates action type, phase support, parameter names (with
// typo suggestions), parameter types, and action-specific constraints.
func ValidateParams(actionType, phase string, p Params) error {
	act, ok := Lookup(actionType)
	if !ok {
		return fmt.Errorf("unknown action type %q (did you mean %q?)", actionType, closestMatch(actionType, Names()))
	}
	switch phase {
	case "detect":
		if act.Detect == nil {
			return fmt.Errorf("action type %q does not support detect", actionType)
		}
	case "fix":
		if act.Fix == nil {
			return fmt.Errorf("action type %q does not support fix", actionType)
		}
	case "rollback":
		if act.Rollback == nil {
			return fmt.Errorf("action type %q does not support rollback", actionType)
		}
	}

	allowed := make(map[string]ParamSpec, len(act.Params)+len(CommonParams))
	validNames := make([]string, 0, len(act.Params)+len(CommonParams))
	for _, s := range act.Params {
		allowed[s.Name] = s
		validNames = append(validNames, s.Name)
	}
	for _, s := range CommonParams {
		allowed[s.Name] = s
		validNames = append(validNames, s.Name)
	}

	for k, v := range p {
		spec, exists := allowed[k]
		if !exists {
			if suggestion := closestMatch(k, validNames); suggestion != "" {
				return fmt.Errorf("unknown parameter %q for %s (did you mean %q?)", k, actionType, suggestion)
			}
			return fmt.Errorf("unknown parameter %q for %s", k, actionType)
		}
		if err := validateParamKind(k, v, spec.Kind); err != nil {
			return err
		}
	}

	if v, ok := p["if_missing"]; ok {
		mode, _ := v.(string)
		switch mode {
		case "skip", "pass", "fail", "error":
		default:
			return fmt.Errorf("invalid if_missing %q (must be skip, pass, fail, or error)", mode)
		}
	}

	if phase != "rollback" {
		for _, spec := range act.Params {
			if spec.Required {
				if _, exists := p[spec.Name]; !exists {
					return fmt.Errorf("%s missing required parameter %q", actionType, spec.Name)
				}
			}
		}
	}

	if act.Validate != nil {
		if err := act.Validate(phase, p); err != nil {
			return err
		}
	}
	return nil
}

func validateParamKind(key string, v interface{}, kind ParamKind) error {
	switch kind {
	case KindString:
		if _, ok := v.(string); !ok {
			return fmt.Errorf("parameter %q must be a string, got %T", key, v)
		}
	case KindBool:
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("parameter %q must be a bool, got %T", key, v)
		}
	case KindStringList:
		if _, err := parseStringListValue(key, v); err != nil {
			return err
		}
	}
	return nil
}

// ResolveMissing builds the DetectResult when a target file/path is absent,
// honoring `if_missing` or the action's default behavior.
func ResolveMissing(p Params, defaultMode, msg, detail string) DetectResult {
	mode := p.StringOr("if_missing", defaultMode)
	switch mode {
	case "skip":
		return DetectResult{Status: StatusSkip, Message: msg, Detail: detail}
	case "pass":
		return DetectResult{Status: StatusPass, Message: msg, Detail: detail}
	case "fail":
		return DetectResult{Status: StatusFail, Message: msg, Detail: detail}
	case "error":
		return DetectResult{Status: StatusError, Message: msg, Detail: detail}
	default:
		return DetectResult{Status: StatusError, Message: fmt.Sprintf("invalid if_missing %q", mode)}
	}
}

func closestMatch(target string, candidates []string) string {
	best := ""
	bestDist := 999
	for _, c := range candidates {
		d := levenshtein(strings.ToLower(target), strings.ToLower(c))
		if d < bestDist {
			bestDist = d
			best = c
		}
	}
	if best != "" && bestDist <= max(3, len(target)/2) {
		return best
	}
	return ""
}

func levenshtein(a, b string) int {
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			m := prev[j] + 1
			if curr[j-1]+1 < m {
				m = curr[j-1] + 1
			}
			if prev[j-1]+cost < m {
				m = prev[j-1] + cost
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}
