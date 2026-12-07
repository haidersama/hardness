package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/rules"
)

func TestValidateRule_BuiltinTemplatesPass(t *testing.T) {
	set, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.All() {
		if err := ValidateRule(r.Rule); err != nil {
			t.Fatalf("built-in template %s failed action validation: %v", r.ID, err)
		}
	}
}

func TestValidateRule_RejectsUnknownActionAndUnsupportedPhase(t *testing.T) {
	badDetect := rules.Rule{
		ID:     "unknown-detect",
		Detect: rules.ActionSpec{Type: "does-not-exist"},
	}
	if err := ValidateRule(badDetect); err == nil {
		t.Fatal("expected error for unknown detect action type")
	}

	readOnlyInFix := rules.Rule{
		ID:       "grep-in-fix",
		Detect:   rules.ActionSpec{Type: "file-grep"},
		Fix:      rules.ActionSpec{Type: "file-grep"},
		Rollback: rules.ActionSpec{Type: "file-grep"},
	}
	if err := ValidateRule(readOnlyInFix); err == nil {
		t.Fatal("expected error when read-only file-grep is used as fix")
	}
}

func TestDetectWithParams_CustomMessagesPreserveDetail(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("hello\n"), 0644); err != nil {
		t.Fatal(err)
	}
	res := DetectWithParams("file-grep", actions.Params{
		"path":         p,
		"pattern":      "world",
		"pass_message": "ok",
		"fail_message": "missing world",
	})
	if res.Status != actions.StatusFail || res.Message != "missing world" || res.Detail == "" {
		t.Fatalf("expected custom fail message + non-empty Detail, got %+v", res)
	}
}
