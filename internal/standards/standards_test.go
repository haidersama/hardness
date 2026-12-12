package standards

import (
	"strings"
	"testing"
)

func TestKnownStandardsHaveControlsAndMatchingGeneratedVersion(t *testing.T) {
	if len(All()) == 0 {
		t.Fatal("no standards registered")
	}
	for _, s := range All() {
		if s.Total == 0 || s.Controls == 0 || s.Controls > s.Total {
			t.Errorf("%s: implausible control counts total=%d automatable=%d", s.Key, s.Total, s.Controls)
		}
		if got := controlSourceVersions[s.Key]; got != s.Version {
			t.Errorf("%s: registered version %q but control data was generated from %q; regenerate data.go or fix the registry", s.Key, s.Version, got)
		}
		if s.Key != strings.ToLower(s.Key) {
			t.Errorf("key %q must be lower case", s.Key)
		}
	}
}

func TestControlIDsAreUniquePerStandard(t *testing.T) {
	for key, list := range controlData {
		seen := map[string]bool{}
		for _, c := range list {
			if seen[c.id] {
				t.Errorf("%s: duplicate control %s", key, c.id)
			}
			seen[c.id] = true
		}
	}
}

func TestValidateID(t *testing.T) {
	cases := []struct {
		key, id string
		ok      bool
	}{
		{"cwe", "CWE-732", true},
		{"CWE", "CWE-1", true},
		{"cwe", "732", false},
		{"cwe", "CWE-", false},
		{"cis-ubuntu-24.04", "5.1.20", true},
		{"CIS-Ubuntu-24.04", "1.1.1.1", true},
		{"cis-ubuntu-24.04", "5.1.999", false}, // does not exist
		{"cis-ubuntu-24.04", "five", false},    // not a control number
		{"cis-ubuntu-24.04", "5.1.", false},
		{"cis", "anything-goes", true},       // legacy/unknown keys are not checked
		{"my-company-policy", "POL-7", true}, // custom keys are not checked
	}
	for _, c := range cases {
		err := ValidateID(c.key, c.id)
		if (err == nil) != c.ok {
			t.Errorf("ValidateID(%q,%q) err=%v, want ok=%v", c.key, c.id, err, c.ok)
		}
	}
}

func TestLookupAndControls(t *testing.T) {
	s, ok := Lookup("  CIS-UBUNTU-24.04 ")
	if !ok || s.Version == "" || !strings.Contains(s.Label(), "v"+s.Version) {
		t.Fatalf("lookup failed: %+v %v", s, ok)
	}
	if _, ok := Lookup("nope"); ok {
		t.Fatal("unknown key must not resolve")
	}
	ctl := Controls("cis-ubuntu-24.04")
	if len(ctl) != s.Controls {
		t.Fatalf("Controls() returned %d, registry says %d", len(ctl), s.Controls)
	}
	if !IsAutomatable("cis-ubuntu-24.04", "5.1.20") || IsAutomatable("cis-ubuntu-24.04", "no.such") {
		t.Fatal("IsAutomatable wrong")
	}
	if Controls("nope") != nil {
		t.Fatal("unknown key must return nil controls")
	}
}
