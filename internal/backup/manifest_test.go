package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/haidersama/hardness/internal/actions"
)

func TestNewRun_UniqueRunIDs(t *testing.T) {
	dir := t.TempDir()
	seen := make(map[string]bool)
	for i := 0; i < 25; i++ {
		m, err := NewRun(dir)
		if err != nil {
			t.Fatalf("NewRun(%d) failed: %v", i, err)
		}
		if seen[m.RunID] {
			t.Fatalf("duplicate RunID generated: %s", m.RunID)
		}
		seen[m.RunID] = true
	}
}

func TestManifest_AddLoadLatestMarkFlags(t *testing.T) {
	dir := t.TempDir()
	m1, err := NewRun(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := m1.Add(Entry{
		RuleID:    "rule-a",
		Applied:   true,
		Message:   "fixed a",
		Backup:    &actions.Backup{ActionType: "file-set-line", Data: map[string]interface{}{"k": "v"}},
		Timestamp: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := m1.Add(Entry{
		RuleID:    "rule-b",
		Applied:   true,
		Message:   "fixed b",
		Timestamp: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := m1.MarkLastReverted(); err != nil {
		t.Fatal(err)
	}
	if err := m1.MarkRolledBack(0); err != nil {
		t.Fatal(err)
	}

	latest, err := LatestRunID(dir)
	if err != nil || latest != m1.RunID {
		t.Fatalf("LatestRunID = %q err=%v, want %q", latest, err, m1.RunID)
	}

	loaded, err := Load(dir, m1.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) != 2 || !loaded.Entries[0].RolledBack || !loaded.Entries[1].Reverted {
		t.Fatalf("unexpected loaded entries: %+v", loaded.Entries)
	}

	e, ok := loaded.EntryForRule("rule-a")
	if !ok || e.Message != "fixed a" {
		t.Fatalf("EntryForRule failed: %+v ok=%v", e, ok)
	}
	if _, err := os.Stat(filepath.Join(dir, "runs", m1.RunID, "manifest.json")); err != nil {
		t.Fatal(err)
	}
}
