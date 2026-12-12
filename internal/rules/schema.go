// Package rules defines the schema for hardening template definitions and
// loads them from YAML files (both built-in and user/community supplied).
package rules

import (
	"fmt"
	"strings"

	"github.com/haidersama/hardness/internal/actions"
)

// Severity levels a template can be tagged with. Used for filtering and
// for sorting audit output so the most important findings surface first.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

var severityOrder = map[Severity]int{
	SeverityCritical: 0,
	SeverityHigh:     1,
	SeverityMedium:   2,
	SeverityLow:      3,
	SeverityInfo:     4,
}

// Rank returns a sort weight for severity (lower = more severe). Unknown
// severities sort last so a typo in a community template doesn't silently
// bury a critical check.
func (s Severity) Rank() int {
	if r, ok := severityOrder[s]; ok {
		return r
	}
	return 99
}

func (s Severity) Valid() bool {
	_, ok := severityOrder[s]
	return ok
}

// Category classifies a template as read-only audit or remediation-capable fix.
type Category string

const (
	CategoryAudit Category = "audit"
	CategoryFix   Category = "fix"
)

func (c Category) Valid() bool {
	return c == CategoryAudit || c == CategoryFix
}

// Example is a self-test fixture embedded inside a template so `hardness lint`
// can verify its detect pattern/parser against realistic pass/fail inputs.
type Example struct {
	Name    string `yaml:"name"`
	Content string `yaml:"content"`
	Expect  string `yaml:"expect"`            // pass | fail | skip
	Missing bool   `yaml:"missing,omitempty"` // test absent target path without writing a file
}

// Info holds the human-facing metadata about a template: what it is, who
// wrote it, why it matters, and what it maps to in published benchmarks.
type Info struct {
	Name           string              `yaml:"name"`
	Author         string              `yaml:"author,omitempty"`
	Description    string              `yaml:"description"`
	Severity       Severity            `yaml:"severity"`
	Remediation    string              `yaml:"remediation,omitempty"`
	References     []string            `yaml:"references"`
	Classification map[string][]string `yaml:"classification,omitempty"`
	Tags           []string            `yaml:"tags"`
	// OS restricts which platforms this template applies to. Empty means
	// "linux" is assumed, since that's all the current action set targets.
	OS []string `yaml:"os"`
}

// ActionSpec is one step (detect / fix / rollback) of a template. Type
// selects which action implementation runs it; Params holds that action's
// own arguments as a raw map.
type ActionSpec struct {
	Type   string                 `yaml:"type"`
	Params map[string]interface{} `yaml:",inline"`
}

func (a ActionSpec) IsZero() bool {
	return a.Type == ""
}

// Rule represents one hardening template: how to detect its current state,
// how to fix it, and how to undo that fix. Fix and Rollback are omitted in
// templates under templates/audit/ (pure audit checks) and required in
// templates under templates/fix/.
type Rule struct {
	ID       string     `yaml:"id"`
	Info     Info       `yaml:"info"`
	Detect   ActionSpec `yaml:"detect"`
	Fix      ActionSpec `yaml:"fix"`
	Rollback ActionSpec `yaml:"rollback"`

	// PostFixNote is shown to the user after a successful fix — for
	// anything the action itself can't do safely on its own, most
	// commonly "you need to reload/restart a service for this to take
	// effect." Left empty when there's nothing to add.
	PostFixNote string `yaml:"post_fix_note"`

	// Examples holds inline self-test fixtures checked by `hardness lint`.
	Examples []Example `yaml:"examples,omitempty"`

	// Category indicates whether this template is audit-only or fix-capable.
	Category Category `yaml:"-"`

	// Source records where this template was loaded from (builtin, or a file
	// path for user/community templates), for audit trail and trust display.
	Source string `yaml:"-"`
}

// Validate checks that a template is well-formed enough to be safe to load.
// This is deliberately strict: unknown action parameters, missing required
// parameters, invalid severities, and fix-without-rollback are all rejected
// at load time.
func (r Rule) Validate() error {
	if r.ID == "" {
		return fmt.Errorf("template is missing required field: id")
	}
	if r.Info.Name == "" {
		return fmt.Errorf("template %q: info.name is required", r.ID)
	}
	if !r.Info.Severity.Valid() {
		return fmt.Errorf("template %q: invalid severity %q (must be one of critical/high/medium/low/info)", r.ID, r.Info.Severity)
	}
	if r.Detect.IsZero() {
		return fmt.Errorf("template %q: detect action is required", r.ID)
	}
	if err := actions.ValidateParams(r.Detect.Type, "detect", actions.Params(r.Detect.Params)); err != nil {
		return fmt.Errorf("template %q detect: %w", r.ID, err)
	}
	// A template that can fix must be able to be rolled back. This is
	// enforced at load time, not just as a style guideline, because it's
	// the single most important safety property of the whole tool.
	if !r.Fix.IsZero() && r.Rollback.IsZero() {
		return fmt.Errorf("template %q: has a fix action but no rollback action (every fix must define a rollback)", r.ID)
	}
	if r.Fix.IsZero() && !r.Rollback.IsZero() {
		return fmt.Errorf("template %q: has a rollback action without a fix action", r.ID)
	}
	if !r.Fix.IsZero() {
		if err := actions.ValidateParams(r.Fix.Type, "fix", actions.Params(r.Fix.Params)); err != nil {
			return fmt.Errorf("template %q fix: %w", r.ID, err)
		}
		if err := actions.ValidateParams(r.Rollback.Type, "rollback", actions.Params(r.Rollback.Params)); err != nil {
			return fmt.Errorf("template %q rollback: %w", r.ID, err)
		}
		if r.Rollback.Type != r.Fix.Type {
			return fmt.Errorf("template %q: rollback action type %q does not match fix action type %q", r.ID, r.Rollback.Type, r.Fix.Type)
		}
	}
	return nil
}

// HasTag reports whether the template carries the given tag (case-sensitive,
// exact match — tags are meant to be short slugs like "ssh" or "cis").
func (r Rule) HasTag(tag string) bool {
	for _, t := range r.Info.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// HasAnyTag reports whether the template carries at least one tag in tags.
func (r Rule) HasAnyTag(tags []string) bool {
	for _, t := range tags {
		if r.HasTag(t) {
			return true
		}
	}
	return false
}

// MapsToStandard reports whether the template's classification has at least
// one ID under key (case-insensitive), for example "cis-ubuntu-24.04" or "cwe".
func (r Rule) MapsToStandard(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	for k, ids := range r.Info.Classification {
		if strings.ToLower(strings.TrimSpace(k)) == key && len(ids) > 0 {
			return true
		}
	}
	return false
}

// MapsToAnyStandard reports whether the template maps to at least one of keys.
func (r Rule) MapsToAnyStandard(keys []string) bool {
	for _, k := range keys {
		if r.MapsToStandard(k) {
			return true
		}
	}
	return false
}

// ParseSeverity normalizes and validates a single severity string.
func ParseSeverity(s string) (Severity, error) {
	sev := Severity(strings.ToLower(strings.TrimSpace(s)))
	if !sev.Valid() {
		return "", fmt.Errorf("invalid severity %q (must be one of critical/high/medium/low/info)", s)
	}
	return sev, nil
}
