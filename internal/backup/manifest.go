// Package backup persists the record of what a `fix` run changed, so that
// `rollback` can undo it later — potentially in a different process,
// possibly days later. The manifest is plain JSON on disk: no database,
// nothing that can get out of sync with a running process, and easy for a
// human to read directly if something goes wrong and the CLI itself is
// unavailable.
package backup

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/haidersama/hardness/internal/actions"
	"github.com/haidersama/hardness/internal/paths"
)

// Entry records one template's fix within a run.
type Entry struct {
	RuleID     string          `json:"rule_id"`
	Applied    bool            `json:"applied"` // false if fix reported no-op (already compliant)
	Reverted   bool            `json:"reverted,omitempty"`
	RolledBack bool            `json:"rolled_back,omitempty"`
	Message    string          `json:"message"`
	Backup     *actions.Backup `json:"backup,omitempty"`
	Timestamp  time.Time       `json:"timestamp"`
}

// Manifest is the full record of one `hardness fix` invocation.
type Manifest struct {
	RunID     string    `json:"run_id"`
	StartedAt time.Time `json:"started_at"`
	Entries   []Entry   `json:"entries"`

	dir string // not serialized; where this manifest lives on disk
}

// NewRun creates a fresh manifest with a collision-free, lexically sortable
// run ID (UTC millisecond timestamp + random hex suffix).
func NewRun(dataDir string) (*Manifest, error) {
	runsRoot := paths.RunsDir(dataDir)
	if err := os.MkdirAll(runsRoot, 0700); err != nil {
		return nil, fmt.Errorf("creating runs directory: %w", err)
	}

	var id, dir string
	for attempt := 0; attempt < 16; attempt++ {
		now := time.Now().UTC()
		var rnd [2]byte
		_, _ = rand.Read(rnd[:])
		id = fmt.Sprintf("%s-%s", now.Format("20060102-150405.000"), hex.EncodeToString(rnd[:]))
		dir = filepath.Join(runsRoot, id)
		err := os.Mkdir(dir, 0700)
		if err == nil {
			return &Manifest{RunID: id, StartedAt: now, dir: dir}, nil
		}
		if !os.IsExist(err) {
			return nil, fmt.Errorf("creating run directory: %w", err)
		}
	}
	return nil, fmt.Errorf("failed to allocate unique run directory under %s", runsRoot)
}

// Add appends an entry and immediately persists the manifest atomically.
func (m *Manifest) Add(e Entry) error {
	m.Entries = append(m.Entries, e)
	return m.save()
}

// MarkLastReverted marks the most recent manifest entry as auto-reverted.
func (m *Manifest) MarkLastReverted() error {
	if len(m.Entries) == 0 {
		return nil
	}
	m.Entries[len(m.Entries)-1].Reverted = true
	return m.save()
}

// MarkRolledBack marks entry index idx as manually rolled back and saves.
func (m *Manifest) MarkRolledBack(idx int) error {
	if idx < 0 || idx >= len(m.Entries) {
		return nil
	}
	m.Entries[idx].RolledBack = true
	return m.save()
}

func (m *Manifest) save() error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(m.dir, "manifest.json")
	tmp, err := os.CreateTemp(m.dir, ".manifest-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0600); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, target); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Load reads back a run's manifest by run ID.
func Load(dataDir, runID string) (*Manifest, error) {
	dir := filepath.Join(paths.RunsDir(dataDir), runID)
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing manifest for run %s: %w", runID, err)
	}
	m.dir = dir
	return &m, nil
}

// LatestRunID returns the most recent run ID (by lexical/timestamp sort),
// or "" if none exist yet.
func LatestRunID(dataDir string) (string, error) {
	runsDir := paths.RunsDir(dataDir)
	entries, err := os.ReadDir(runsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() {
			ids = append(ids, e.Name())
		}
	}
	if len(ids) == 0 {
		return "", nil
	}
	sort.Strings(ids)
	return ids[len(ids)-1], nil
}

// EntryForRule returns the most recent entry for a given rule ID within
// this manifest.
func (m *Manifest) EntryForRule(ruleID string) (Entry, bool) {
	for i := len(m.Entries) - 1; i >= 0; i-- {
		if m.Entries[i].RuleID == ruleID {
			return m.Entries[i], true
		}
	}
	return Entry{}, false
}
