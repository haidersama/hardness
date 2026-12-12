// Package standards describes the published benchmarks that template
// classification entries can point at, so IDs can be validated and a run can
// be summarised per benchmark.
//
// A benchmark is identified by the key used in a template's
// info.classification map (for example "cis-ubuntu-24.04"). The key names the
// benchmark and the OS release it targets; its version is recorded here, so
// the same control number never silently means different things.
//
// The registry only knows control IDs, never titles or text. Control numbers
// come from the open ComplianceAsCode project (see scripts/gen-standards.py).
package standards

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type control struct {
	id        string
	automated bool
}

// Standard is one benchmark hardness can map templates to.
type Standard struct {
	// Key is the classification key templates use, lower case.
	Key string
	// Name is the human-readable benchmark name.
	Name string
	// Version is the benchmark version the control IDs belong to.
	Version string
	// Controls is the number of controls in the benchmark that it marks as
	// automatable. It is the denominator for coverage.
	Controls int
	// Total is the number of controls in the benchmark, automatable or not.
	Total int
}

// Label is the benchmark name with its version, as shown to users.
func (s Standard) Label() string {
	return fmt.Sprintf("%s v%s", s.Name, s.Version)
}

var known = map[string]Standard{
	"cis-ubuntu-24.04": {Key: "cis-ubuntu-24.04", Name: "CIS Ubuntu Linux 24.04 LTS Benchmark", Version: "1.0.0"},
	"cis-debian-12":    {Key: "cis-debian-12", Name: "CIS Debian Linux 12 Benchmark", Version: "1.1.0"},
}

func init() {
	for key, s := range known {
		var auto int
		for _, c := range controlData[key] {
			if c.automated {
				auto++
			}
		}
		s.Controls = auto
		s.Total = len(controlData[key])
		known[key] = s
	}
}

// All returns every known standard, sorted by key.
func All() []Standard {
	out := make([]Standard, 0, len(known))
	for _, s := range known {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Lookup returns the standard registered under key (case-insensitive).
func Lookup(key string) (Standard, bool) {
	s, ok := known[strings.ToLower(strings.TrimSpace(key))]
	return s, ok
}

// Keys returns the keys of all known standards, sorted.
func Keys() []string {
	all := All()
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = s.Key
	}
	return out
}

var (
	cweRE     = regexp.MustCompile(`^CWE-[0-9]+$`)
	controlRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
)

// ValidateID checks one classification ID for a classification key. Keys
// hardness does not know (custom or community ones) are not checked.
//
// For "cwe" the ID must look like CWE-732. For a known benchmark the ID must
// be a control number that exists in that benchmark and is not marked manual
// only. An error is meant to be shown to the template author.
func ValidateID(key, id string) error {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "cwe" {
		if !cweRE.MatchString(id) {
			return fmt.Errorf("classification cwe: %q is not of the form CWE-<number>", id)
		}
		return nil
	}
	s, ok := known[key]
	if !ok {
		return nil
	}
	if !controlRE.MatchString(id) {
		return fmt.Errorf("classification %s: %q is not a control number such as 5.1.20", key, id)
	}
	for _, c := range controlData[key] {
		if c.id == id {
			return nil
		}
	}
	return fmt.Errorf("classification %s: control %q does not exist in %s", key, id, s.Label())
}

// Controls returns the IDs of the benchmark's automatable controls, in
// benchmark order. It returns nil for an unknown key.
func Controls(key string) []string {
	var out []string
	for _, c := range controlData[strings.ToLower(key)] {
		if c.automated {
			out = append(out, c.id)
		}
	}
	return out
}

// IsAutomatable reports whether the benchmark marks control id as automatable.
func IsAutomatable(key, id string) bool {
	for _, c := range controlData[strings.ToLower(key)] {
		if c.id == id {
			return c.automated
		}
	}
	return false
}
