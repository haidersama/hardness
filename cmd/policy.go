package cmd

import (
	"fmt"
	"io"
	"time"

	"github.com/haidersama/hardness/internal/policy"
)

const policyFlagHelp = "policy `file` (YAML) with waivers: accepted exceptions that need a reason, an approver and an expiry date"

// expiringSoon is how far ahead a waiver's approaching expiry is mentioned.
const expiringSoon = 14 * 24 * time.Hour

// loadPolicy reads the policy file named by --policy, or returns nil when the
// flag was not given. Waivers naming a template hardness does not have are
// reported as warnings, since a typo would otherwise do nothing silently.
func loadPolicy(path string, tf *templateFlags, warn io.Writer) (*policy.Policy, error) {
	if path == "" {
		return nil, nil
	}
	p, err := policy.Load(path)
	if err != nil {
		return nil, err
	}
	set, err := tf.loadSet()
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, r := range set.All() {
		known[r.ID] = true
	}
	for _, id := range p.UnknownIDs(known) {
		fmt.Fprintf(warn, "warning: policy %s waives %q, which is not a known template (typo?)\n", p.Path, id)
	}
	return p, nil
}

// printPolicyNotes tells the user what a policy did, on w (stderr). Anything
// they should act on, such as an expired waiver, is a warning.
func printPolicyNotes(w io.Writer, rep policy.Report, now time.Time) {
	for _, x := range rep.Expired {
		fmt.Fprintf(w, "warning: waiver for %s expired on %s; the check counts as failing again\n", x.ID, x.ExpiresOn())
	}
	for _, x := range rep.Applied {
		if x.Expires.AddDate(0, 0, 1).Sub(now) <= expiringSoon {
			fmt.Fprintf(w, "note: waiver for %s expires on %s\n", x.ID, x.ExpiresOn())
		}
	}
	for _, x := range rep.Unused {
		fmt.Fprintf(w, "note: waiver for %s is no longer needed (the check passes); consider removing it\n", x.ID)
	}
}
