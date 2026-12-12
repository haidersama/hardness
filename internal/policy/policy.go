// Package policy loads a hardness policy file: the place where a team records
// decisions about its own servers, starting with waivers (accepted risks).
//
// A waiver says "this check fails on purpose": it needs a reason, the person
// who approved it and an expiry date, so an exception cannot quietly become
// permanent. A waived failure is still reported, but it no longer fails the
// run, and hardness fix leaves it alone.
//
// File format (YAML):
//
//	version: 1
//	waivers:
//	  - id: ssh-password-auth-disabled
//	    reason: Legacy deploy tool needs password login until the key migration (OPS-123)
//	    approved_by: haider
//	    expires: 2027-03-01
package policy

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/engine"
)

// Policy is a validated policy file.
type Policy struct {
	// Path is where the policy was loaded from.
	Path    string
	Waivers []engine.Waiver
	byID    map[string]engine.Waiver
}

type fileDoc struct {
	Version int         `yaml:"version"`
	Waivers []waiverDoc `yaml:"waivers"`
}

type waiverDoc struct {
	ID         string `yaml:"id"`
	Reason     string `yaml:"reason"`
	ApprovedBy string `yaml:"approved_by"`
	Expires    string `yaml:"expires"`
}

// Load reads and validates the policy file at path. It refuses a file that
// group or others can write to: anyone who can edit it could hide findings.
func Load(path string) (*Policy, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("policy %s: not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("policy %s is writable by group or others (mode %04o); anyone who can edit it can hide findings, run: chmod go-w %s",
			path, info.Mode().Perm(), path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	p, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	p.Path = path
	return p, nil
}

// Parse validates policy YAML. Unknown fields are errors, so a typo such as
// "expiry:" cannot silently produce a waiver that never expires.
func Parse(data []byte) (*Policy, error) {
	var doc fileDoc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && err != io.EOF {
		return nil, err
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("version: 1 is required (found %d)", doc.Version)
	}

	p := &Policy{byID: map[string]engine.Waiver{}}
	for i, w := range doc.Waivers {
		at := fmt.Sprintf("waivers[%d]", i)
		if id := strings.TrimSpace(w.ID); id != "" {
			at = fmt.Sprintf("waiver %q", id)
		}
		id := strings.TrimSpace(w.ID)
		switch {
		case id == "":
			return nil, fmt.Errorf("%s: id is required", at)
		case strings.TrimSpace(w.Reason) == "":
			return nil, fmt.Errorf("%s: reason is required", at)
		case strings.TrimSpace(w.ApprovedBy) == "":
			return nil, fmt.Errorf("%s: approved_by is required", at)
		case strings.TrimSpace(w.Expires) == "":
			return nil, fmt.Errorf("%s: expires is required (a waiver must end; use YYYY-MM-DD)", at)
		}
		exp, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(w.Expires), time.Local)
		if err != nil {
			return nil, fmt.Errorf("%s: expires %q is not a date of the form YYYY-MM-DD", at, w.Expires)
		}
		if _, dup := p.byID[id]; dup {
			return nil, fmt.Errorf("%s: more than one waiver for the same template", at)
		}
		wv := engine.Waiver{
			ID:         id,
			Reason:     strings.TrimSpace(w.Reason),
			ApprovedBy: strings.TrimSpace(w.ApprovedBy),
			Expires:    exp,
		}
		p.byID[id] = wv
		p.Waivers = append(p.Waivers, wv)
	}
	return p, nil
}

// WaiverFor returns the waiver for a template ID, if the policy has one.
func (p *Policy) WaiverFor(id string) (engine.Waiver, bool) {
	if p == nil {
		return engine.Waiver{}, false
	}
	w, ok := p.byID[id]
	return w, ok
}

// UnknownIDs returns the waiver IDs that do not match any of the known
// template IDs (a typo would otherwise leave the check failing with no hint
// why the waiver does nothing). Result is sorted.
func (p *Policy) UnknownIDs(known map[string]bool) []string {
	var out []string
	for _, w := range p.Waivers {
		if !known[w.ID] {
			out = append(out, w.ID)
		}
	}
	sort.Strings(out)
	return out
}

// Report describes what applying a policy did, for the user to review.
type Report struct {
	// Applied are waivers that covered a failing check.
	Applied []engine.Waiver
	// Expired are waivers that lapsed while their check still fails.
	Expired []engine.Waiver
	// Unused are waivers whose check ran and no longer fails, so the waiver
	// can be removed.
	Unused []engine.Waiver
}

// Apply attaches waivers to the failing checks they cover, at time now. It
// returns a new slice and leaves results untouched. Only a failing check can
// be waived: a passing, skipped or errored check is never hidden.
func (p *Policy) Apply(results []engine.AuditResult, now time.Time) ([]engine.AuditResult, Report) {
	var rep Report
	out := make([]engine.AuditResult, len(results))
	copy(out, results)
	for i := range out {
		w, ok := p.WaiverFor(out[i].Rule.ID)
		if !ok {
			continue
		}
		switch out[i].Result.Status {
		case actions.StatusFail:
			w := w
			out[i].Waiver = &w
			if w.ActiveAt(now) {
				rep.Applied = append(rep.Applied, w)
			} else {
				out[i].WaiverExpired = true
				out[i].Result.Message += fmt.Sprintf(" (waiver expired on %s)", w.ExpiresOn())
				rep.Expired = append(rep.Expired, w)
			}
		case actions.StatusPass:
			rep.Unused = append(rep.Unused, w)
		}
	}
	return out, rep
}
