// Package lint validates hardness YAML templates for schema correctness,
// safety invariants, metadata completeness, and inline `examples:` tests.
package lint

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
	"github.com/haidersama/hardness/internal/rules"
	"github.com/haidersama/hardness/internal/standards"
)

// Issue represents one lint error or warning tied to a template.
type Issue struct {
	RuleID string
	Source string
	Detail string
}

func (i Issue) String() string {
	if i.RuleID != "" {
		return fmt.Sprintf("%s (%s): %s", i.RuleID, i.Source, i.Detail)
	}
	return fmt.Sprintf("%s: %s", i.Source, i.Detail)
}

// Report aggregates lint results across a loaded template set.
type Report struct {
	Total      int
	AuditCount int
	FixCount   int
	Errors     []Issue
	Warnings   []Issue
}

// Failed reports whether linting failed (any Errors, or any Warnings in strict mode).
func (r Report) Failed(strict bool) bool {
	if len(r.Errors) > 0 {
		return true
	}
	return strict && len(r.Warnings) > 0
}

var exampleRequiredActions = map[string]bool{
	"file-grep":     true,
	"file-set-line": true,
	"config-value":  true,
	"passwd-check":  true,
	"ssh-directive": true,
}

// Set runs all structural, metadata, and self-test checks on every template in s.
func Set(s *rules.Set) Report {
	all := s.All()
	rep := Report{Total: len(all)}
	for _, lr := range all {
		if lr.Category == rules.CategoryAudit {
			rep.AuditCount++
		} else {
			rep.FixCount++
		}
		lintOne(lr, &rep)
	}
	return rep
}

func lintOne(lr rules.LoadedRule, rep *Report) {
	r := lr.Rule
	addErr := func(msg string) {
		rep.Errors = append(rep.Errors, Issue{RuleID: r.ID, Source: lr.Source, Detail: msg})
	}
	addWarn := func(msg string) {
		rep.Warnings = append(rep.Warnings, Issue{RuleID: r.ID, Source: lr.Source, Detail: msg})
	}

	if err := engine.ValidateRule(r); err != nil {
		addErr(err.Error())
	}

	if !r.Fix.IsZero() && r.Rollback.IsZero() {
		addErr("fix action defined without rollback")
	}
	if !r.Fix.IsZero() && r.Rollback.Type != r.Fix.Type {
		addErr(fmt.Sprintf("rollback action type %q does not match fix action type %q", r.Rollback.Type, r.Fix.Type))
	}
	if lr.Category == rules.CategoryAudit && !r.Fix.IsZero() {
		addErr("audit template must not define a fix action")
	}
	if lr.Category == rules.CategoryFix && r.Fix.IsZero() {
		addErr("fix template must define a fix action")
	}

	if stem := sourceStem(lr.Source); stem != "" && stem != r.ID {
		addErr(fmt.Sprintf("template id %q does not match filename stem %q", r.ID, stem))
	}

	if strings.TrimSpace(r.Info.Description) == "" {
		addErr("info.description must not be empty")
	}
	if len(r.Info.References) == 0 {
		addErr("info.references must contain at least one reference")
	}
	if r.Fix.IsZero() && strings.TrimSpace(r.Info.Remediation) == "" {
		addErr("audit-only template must define info.remediation")
	}

	for key, ids := range r.Info.Classification {
		for _, id := range ids {
			if err := standards.ValidateID(key, id); err != nil {
				addErr(err.Error())
			}
		}
	}

	// Strict-mode warnings.
	if len(r.Info.References) > 0 && len(r.Info.Classification) == 0 {
		addWarn("info.references provided without info.classification")
	}
	detParams := actions.Params(r.Detect.Params)
	if strings.TrimSpace(detParams.StringOr("pass_message", "")) == "" || strings.TrimSpace(detParams.StringOr("fail_message", "")) == "" {
		addWarn("detect should define both pass_message and fail_message")
	}
	if r.HasTag("high-risk") && !r.Fix.IsZero() && strings.TrimSpace(r.PostFixNote) == "" {
		addWarn("high-risk fix template must define post_fix_note")
	}
	if strings.TrimSpace(r.Info.Author) == "" {
		addWarn("info.author is missing")
	}
	if r.HasTag("unverified-ref") {
		addWarn("template is tagged unverified-ref")
	}

	// Self-testing examples.
	checkExamples(r, addErr)
}

func checkExamples(r rules.Rule, addErr func(string)) {
	act, ok := actions.Lookup(r.Detect.Type)
	if !ok {
		return
	}
	hasPass, hasFail := false, false
	for _, ex := range r.Examples {
		exp := strings.ToLower(strings.TrimSpace(ex.Expect))
		switch exp {
		case "pass":
			hasPass = true
		case "fail":
			hasFail = true
		case "skip":
		default:
			addErr(fmt.Sprintf("example %q has invalid expect %q (must be pass, fail, or skip)", ex.Name, ex.Expect))
			continue
		}
		if act.PathParam == "" {
			addErr(fmt.Sprintf("example %q specified, but action %q has no PathParam", ex.Name, r.Detect.Type))
			continue
		}
		if err := runExample(r, act, ex); err != nil {
			addErr(err.Error())
		}
	}

	if exampleRequiredActions[r.Detect.Type] {
		if !hasPass {
			addErr(fmt.Sprintf("action %q requires at least one pass example under examples:", r.Detect.Type))
		}
		if !hasFail {
			addErr(fmt.Sprintf("action %q requires at least one fail example under examples:", r.Detect.Type))
		}
	}
}

func runExample(r rules.Rule, act actions.Action, ex rules.Example) error {
	pathParam := act.PathParam
	dir, err := os.MkdirTemp("", "hardness-lint-*")
	if err != nil {
		return fmt.Errorf("creating temp dir for example %q: %w", ex.Name, err)
	}
	defer os.RemoveAll(dir)

	target := filepath.Join(dir, "fixture")
	if !ex.Missing {
		if err := os.WriteFile(target, []byte(ex.Content), 0644); err != nil {
			return fmt.Errorf("writing fixture for example %q: %w", ex.Name, err)
		}
	}

	cloned := make(actions.Params, len(r.Detect.Params)+1)
	for k, v := range r.Detect.Params {
		cloned[k] = v
	}
	cloned[pathParam] = target
	for _, hp := range act.HostPathParams {
		delete(cloned, hp)
	}

	res := engine.DetectWithParams(r.Detect.Type, cloned)
	if string(res.Status) != strings.ToLower(strings.TrimSpace(ex.Expect)) {
		return fmt.Errorf("example %q expected %s, got %s (%s)", ex.Name, ex.Expect, res.Status, res.Message)
	}
	return nil
}

func sourceStem(src string) string {
	clean := strings.TrimPrefix(strings.TrimPrefix(src, "builtin:"), rules.UpdatedSourcePrefix)
	base := path.Base(filepath.ToSlash(clean))
	if base == "." || base == "/" {
		return ""
	}
	ext := path.Ext(base)
	return strings.TrimSuffix(base, ext)
}
