package semver

import "testing"

func TestCompareOrdering(t *testing.T) {
	// Ordered lowest to highest (semver.org precedence example plus extras).
	ordered := []string{
		"0.1.0-beta.1",
		"0.1.0",
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"v1.0.0",
		"1.0.1",
		"1.2.0",
		"1.10.0",
		"2.0.0",
	}
	for i := 0; i < len(ordered)-1; i++ {
		if !Less(ordered[i], ordered[i+1]) {
			t.Errorf("expected %s < %s", ordered[i], ordered[i+1])
		}
		if Less(ordered[i+1], ordered[i]) {
			t.Errorf("expected %s not < %s", ordered[i+1], ordered[i])
		}
	}
	if Less("1.0.0+build.5", "1.0.0") || Less("1.0.0", "1.0.0+build.5") {
		t.Error("build metadata must not affect precedence")
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	for _, s := range []string{"", "1", "1.2", "1.2.x", "1.2.3-", "1.2.3-a..b", "-1.0.0", "a.b.c"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
	v, err := Parse("v0.1.0-dev-abc1234")
	if err != nil || !v.IsPrerelease() || v.String() != "0.1.0-dev-abc1234" {
		t.Fatalf("unexpected parse result %+v, %v", v, err)
	}
	if !Less("garbage", "0.0.1") {
		t.Error("an unparseable version should sort below a valid one")
	}
}
