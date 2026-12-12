// Package engine runs templates by dispatching their detect/fix/rollback
// ActionSpecs to the registered action implementations. It has no
// knowledge of what any action actually does to the system — that
// separation is deliberate, so the engine itself never needs to change
// when new action types are added.
package engine

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/rules"
)

// AuditResult pairs a loaded template with its detect outcome, for reporting.
type AuditResult struct {
	Rule   rules.LoadedRule
	Result actions.DetectResult
	// Waiver is set when a policy file has a waiver for this template and the
	// check failed. WaiverExpired reports whether that waiver has lapsed, in
	// which case the failure counts as a normal failure.
	Waiver        *Waiver
	WaiverExpired bool
}

// Waived reports whether this result is a failing check covered by a waiver
// that is still in force. A waived failure is an accepted exception: it is
// still reported, but it does not count as a failure.
func (r AuditResult) Waived() bool {
	return r.Waiver != nil && !r.WaiverExpired && r.Result.Status == actions.StatusFail
}

// Failing reports whether this result counts as a failure: a failed check
// that no waiver in force covers.
func (r AuditResult) Failing() bool {
	return r.Result.Status == actions.StatusFail && !r.Waived()
}

// Waiver is a recorded, time-limited exception for one template.
type Waiver struct {
	ID         string
	Reason     string
	ApprovedBy string
	// Expires is the last calendar day (local time) the waiver is in force.
	Expires time.Time
}

// ActiveAt reports whether the waiver is still in force at t. It stays in
// force through the whole of its Expires day.
func (w Waiver) ActiveAt(t time.Time) bool {
	return t.Before(w.Expires.AddDate(0, 0, 1))
}

// ExpiresOn formats the expiry day as YYYY-MM-DD.
func (w Waiver) ExpiresOn() string { return w.Expires.Format("2006-01-02") }

// ValidateRule verifies that every action type and parameter referenced by a
// template is valid and supports the phase (detect/fix/rollback) it is used in.
func ValidateRule(r rules.Rule) error {
	if err := actions.ValidateParams(r.Detect.Type, "detect", actions.Params(r.Detect.Params)); err != nil {
		return fmt.Errorf("template %q detect: %w", r.ID, err)
	}
	if !r.Fix.IsZero() {
		if err := actions.ValidateParams(r.Fix.Type, "fix", actions.Params(r.Fix.Params)); err != nil {
			return fmt.Errorf("template %q fix: %w", r.ID, err)
		}
	}
	if !r.Rollback.IsZero() {
		if err := actions.ValidateParams(r.Rollback.Type, "rollback", actions.Params(r.Rollback.Params)); err != nil {
			return fmt.Errorf("template %q rollback: %w", r.ID, err)
		}
	}
	return nil
}

// RunAudit runs Detect for every given template and returns the results in
// the same order.
func RunAudit(rs []rules.LoadedRule) []AuditResult {
	out := make([]AuditResult, 0, len(rs))
	for _, r := range rs {
		out = append(out, AuditResult{Rule: r, Result: Detect(r.Rule)})
	}
	return out
}

// Detect runs a template's detect action (respecting info.os restrictions)
// and applies common engine-level message overrides (pass_message /
// fail_message), preserving the raw technical output in Detail.
func Detect(r rules.Rule) actions.DetectResult {
	if len(r.Info.OS) > 0 && !matchesOS(r.Info.OS, runtime.GOOS) {
		return actions.DetectResult{
			Status:  actions.StatusSkip,
			Message: fmt.Sprintf("not applicable on %s (requires %s)", runtime.GOOS, strings.Join(r.Info.OS, ",")),
		}
	}
	return DetectWithParams(r.Detect.Type, actions.Params(r.Detect.Params))
}

func matchesOS(allowed []string, current string) bool {
	for _, osName := range allowed {
		if strings.EqualFold(strings.TrimSpace(osName), current) {
			return true
		}
	}
	return false
}

// DetectWithParams runs an action's Detect directly with custom params (used
// by `hardness lint` when running `examples:` against temp files).
func DetectWithParams(actionType string, params actions.Params) actions.DetectResult {
	act, ok := actions.Lookup(actionType)
	if !ok {
		return actions.DetectResult{Status: actions.StatusError, Message: fmt.Sprintf("unknown action type %q", actionType)}
	}
	if act.Detect == nil {
		return actions.DetectResult{Status: actions.StatusError, Message: fmt.Sprintf("action type %q does not support detect", actionType)}
	}
	res := act.Detect(params)
	switch res.Status {
	case actions.StatusPass:
		if custom := params.StringOr("pass_message", ""); custom != "" {
			if res.Detail == "" {
				res.Detail = res.Message
			}
			res.Message = custom
		}
	case actions.StatusFail:
		if custom := params.StringOr("fail_message", ""); custom != "" {
			if res.Detail == "" {
				res.Detail = res.Message
			}
			res.Message = custom
		}
	}
	return res
}

// Fixable reports whether a template has a fix action at all.
func Fixable(r rules.Rule) bool {
	return !r.Fix.IsZero()
}

// Fix runs a template's fix action. The caller (cmd/fix.go) is responsible
// for having already checked Detect == Fail, persisting the returned Backup,
// and running post-fix verification.
func Fix(r rules.Rule, dryRun bool) (actions.FixResult, error) {
	if r.Fix.IsZero() {
		return actions.FixResult{}, fmt.Errorf("template %q has no fix action", r.ID)
	}
	act, ok := actions.Lookup(r.Fix.Type)
	if !ok {
		return actions.FixResult{}, fmt.Errorf("unknown action type %q", r.Fix.Type)
	}
	if act.Fix == nil {
		return actions.FixResult{}, fmt.Errorf("action type %q does not support fix", r.Fix.Type)
	}
	return act.Fix(actions.Params(r.Fix.Params), dryRun), nil
}

// Rollback runs a template's rollback action against a previously recorded
// Backup. force, when true, tells the action to overwrite even if the
// target has changed since the fix was applied.
func Rollback(r rules.Rule, b actions.Backup, force bool) error {
	if r.Rollback.IsZero() {
		return fmt.Errorf("template %q has no rollback action", r.ID)
	}
	act, ok := actions.Lookup(r.Rollback.Type)
	if !ok {
		return fmt.Errorf("unknown action type %q", r.Rollback.Type)
	}
	if act.Rollback == nil {
		return fmt.Errorf("action type %q does not support rollback", r.Rollback.Type)
	}
	return act.Rollback(actions.Params(r.Rollback.Params), b, force)
}
