package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	withMod := func(v string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: "github.com/haidersama/hardness", Version: v}}
	}
	cases := []struct {
		ldflags string
		info    *debug.BuildInfo
		want    string
	}{
		{"0.2.0", withMod("v0.1.0"), "0.2.0"},          // release build: ldflags win
		{"v0.2.0", nil, "0.2.0"},                       // leading v is dropped
		{"", withMod("v0.1.0-beta.1"), "0.1.0-beta.1"}, // go install ...@v0.1.0-beta.1
		{"", withMod("(devel)"), "0.0.0-dev"},          // plain local build
		{"", nil, "0.0.0-dev"},
	}
	for _, c := range cases {
		if got := resolveVersion(c.ldflags, c.info); got != c.want {
			t.Errorf("resolveVersion(%q, %v) = %q, want %q", c.ldflags, c.info, got, c.want)
		}
	}
}
