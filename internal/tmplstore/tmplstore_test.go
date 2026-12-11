package tmplstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/haidersama/hardness/internal/semver"
)

func TestEmbeddedVersionIsValid(t *testing.T) {
	if _, err := semver.Parse(EmbeddedVersion()); err != nil {
		t.Fatalf("templates/VERSION must be a semantic version: %v", err)
	}
}

func TestActivePrefersNewerInstalledSet(t *testing.T) {
	dir := t.TempDir()

	// Nothing installed: embedded set.
	if src := activeFrom(filepath.Join(dir, "none")); !src.Embedded() || src.Note != "" {
		t.Fatalf("expected embedded source, got %+v", src)
	}

	// Older installed set: embedded wins.
	if err := os.WriteFile(filepath.Join(dir, VersionFile), []byte("0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if src := activeFrom(dir); !src.Embedded() {
		t.Fatalf("older installed set must not win, got %+v", src)
	}

	// Newer installed set: used.
	if err := os.WriteFile(filepath.Join(dir, VersionFile), []byte("999.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if src := activeFrom(dir); src.Embedded() || src.Version != "999.0.0" || src.Label() != "updated" {
		t.Fatalf("expected installed set 999.0.0, got %+v", src)
	}

	// Garbage VERSION: embedded, with a note explaining why.
	if err := os.WriteFile(filepath.Join(dir, VersionFile), []byte("latest"), 0o644); err != nil {
		t.Fatal(err)
	}
	if src := activeFrom(dir); !src.Embedded() || !strings.Contains(src.Note, "ignoring") {
		t.Fatalf("expected embedded set with a note, got %+v", src)
	}
}
