package actions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// atomicWrite replaces path with data without ever leaving a half-written
// file behind: it writes a temp file in the same directory, fsyncs it, copies
// the original owner, then renames it over the target.
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hardness-*")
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
	if err := os.Chmod(name, mode); err != nil {
		os.Remove(name)
		return err
	}
	preserveOwner(path, name)
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// fileSnap records one file's state before a fix, plus a hash of what the fix
// wrote, so rollback can (a) restore the original exactly and (b) refuse to
// clobber edits somebody made after hardness ran.
type fileSnap struct {
	Path     string `json:"path"`
	Existed  bool   `json:"existed"`
	Content  []byte `json:"content"` // base64 in JSON; safe for any bytes
	Mode     uint32 `json:"mode"`
	AfterSHA string `json:"after_sha"`
	// CreatedDirs lists directories the fix had to create to write this file,
	// so rollback can remove them again. Backups made before this field
	// existed simply have none.
	CreatedDirs []string `json:"created_dirs,omitempty"`
}

func takeSnap(path string) (fileSnap, error) {
	st, err := os.Stat(path)
	if os.IsNotExist(err) {
		return fileSnap{Path: path}, nil
	}
	if err != nil {
		return fileSnap{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fileSnap{}, err
	}
	return fileSnap{Path: path, Existed: true, Content: data, Mode: uint32(st.Mode().Perm())}, nil
}

// ensureParentDir makes sure the directory that will hold path exists, creating
// at most that one directory (mode 0755). A missing grandparent is an error:
// it means the component the file belongs to is not installed, and a typo in a
// template path must not grow a directory tree. It returns the directories it
// created so a rollback can remove them.
func ensureParentDir(path string) ([]string, error) {
	dir := filepath.Dir(path)
	st, err := os.Stat(dir)
	if err == nil {
		if !st.IsDir() {
			return nil, fmt.Errorf("%s exists but is not a directory", dir)
		}
		return nil, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	if pst, perr := os.Stat(filepath.Dir(dir)); perr != nil || !pst.IsDir() {
		return nil, fmt.Errorf("directory %s does not exist and neither does its parent", dir)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, err
	}
	// Mkdir honours the umask; the directory is meant to be 0755 regardless.
	if err := os.Chmod(dir, 0o755); err != nil {
		os.Remove(dir)
		return nil, err
	}
	return []string{dir}, nil
}

// removeCreatedDirs removes directories a fix created, deepest first. A
// directory that is no longer empty is left alone: something else lives there
// now, and rolling back must never delete data it did not write.
func removeCreatedDirs(dirs []string) {
	for i := len(dirs) - 1; i >= 0; i-- {
		os.Remove(dirs[i]) // fails on a non-empty directory, which is the point
	}
}

func snapBackup(actionType string, snaps []fileSnap) *Backup {
	return &Backup{ActionType: actionType, Data: map[string]interface{}{"files": snaps}}
}

// decodeSnaps works whether the Backup was just created in memory or was
// loaded back from the JSON manifest.
func decodeSnaps(b Backup) ([]fileSnap, error) {
	raw, err := json.Marshal(b.Data["files"])
	if err != nil {
		return nil, err
	}
	var snaps []fileSnap
	if err := json.Unmarshal(raw, &snaps); err != nil {
		return nil, fmt.Errorf("corrupt rollback data: %w", err)
	}
	if len(snaps) == 0 {
		return nil, fmt.Errorf("rollback data contains no files")
	}
	return snaps, nil
}

// restoreSnaps puts every file back. Unless force is set it first checks that
// no file changed since hardness wrote it, and refuses (touching nothing) if one
// did.
func restoreSnaps(snaps []fileSnap, force bool) error {
	if !force {
		var problems []string
		for _, s := range snaps {
			cur, err := os.ReadFile(s.Path)
			switch {
			case err == nil:
				if s.AfterSHA != "" && sha(cur) != s.AfterSHA {
					problems = append(problems, s.Path+" was modified after hardness changed it")
				}
			case os.IsNotExist(err):
			default:
				problems = append(problems, fmt.Sprintf("%s: %v", s.Path, err))
			}
		}
		if len(problems) > 0 {
			return fmt.Errorf("refusing to roll back (%s); re-run with --force to overwrite anyway", strings.Join(problems, "; "))
		}
	}
	for i := len(snaps) - 1; i >= 0; i-- {
		s := snaps[i]
		if !s.Existed {
			if err := os.Remove(s.Path); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("removing %s: %w", s.Path, err)
			}
			removeCreatedDirs(s.CreatedDirs)
			continue
		}
		if err := atomicWrite(s.Path, s.Content, os.FileMode(s.Mode)); err != nil {
			return fmt.Errorf("restoring %s: %w", s.Path, err)
		}
	}
	return nil
}

// splitLines splits text into lines while normalizing CRLF (\r\n) to LF (\n)
// so commented-out lines never embed stray carriage returns mid-line.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

func joinLines(lines []string) string {
	return strings.Join(lines, "\n") + "\n"
}
