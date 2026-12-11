// Package tmplstore decides which official template set hardness runs: the
// set embedded in the binary, or a newer set installed by
// `hardness update-templates`.
package tmplstore

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/haidersama/hardness/internal/paths"
	"github.com/haidersama/hardness/internal/semver"
	"github.com/haidersama/hardness/templates"
)

// VersionFile is the name of the file holding a template set's version.
const VersionFile = "VERSION"

// Source describes the official template set in use.
type Source struct {
	Version string // semantic version of the set
	Dir     string // install directory; empty means the set embedded in the binary
	Note    string // why an installed set was ignored, if it was
}

// Embedded reports whether the source is the set built into the binary.
func (s Source) Embedded() bool { return s.Dir == "" }

// Label is a short human description: "built-in" or "updated".
func (s Source) Label() string {
	if s.Embedded() {
		return "built-in"
	}
	return "updated"
}

// EmbeddedVersion returns the version of the templates compiled into the binary.
func EmbeddedVersion() string {
	data, err := fs.ReadFile(templates.FS, VersionFile)
	if err != nil {
		return "0.0.0"
	}
	return strings.TrimSpace(string(data))
}

// ReadVersion reads and validates the VERSION file of an installed set.
func ReadVersion(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, VersionFile))
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(data))
	if _, err := semver.Parse(v); err != nil {
		return "", err
	}
	return v, nil
}

// Active returns the template set hardness should load: the installed set in
// paths.TemplatesDir() when it is valid and newer than the embedded one,
// otherwise the embedded set.
func Active() Source {
	return activeFrom(paths.TemplatesDir())
}

func activeFrom(dir string) Source {
	embedded := Source{Version: EmbeddedVersion()}
	v, err := ReadVersion(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return embedded
		}
		embedded.Note = fmt.Sprintf("ignoring templates in %s: %v", dir, err)
		return embedded
	}
	if !semver.Less(embedded.Version, v) {
		return embedded // the binary already ships the same or newer templates
	}
	if reason := insecureDir(dir); reason != "" {
		embedded.Note = fmt.Sprintf("ignoring templates in %s: %s", dir, reason)
		return embedded
	}
	return Source{Version: v, Dir: dir}
}

// insecureDir refuses an install directory that other users could write to
// when hardness runs as root: templates drive root-level changes.
func insecureDir(dir string) string {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		return ""
	}
	bad := ""
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || bad != "" {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			bad = p + " is a symlink"
			return filepath.SkipAll
		}
		if info.Mode().Perm()&0o022 != 0 {
			bad = p + " is writable by group or others"
			return filepath.SkipAll
		}
		return nil
	})
	return bad
}
