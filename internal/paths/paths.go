// Package paths resolves where hardness stores its state: fix run manifests
// (needed for rollback) and logs. It prefers system locations when run as
// root, and falls back to a per-user directory otherwise, so the tool is
// usable in `--dry-run`/audit-only mode without root at all.
package paths

import (
	"os"
	"path/filepath"
)

// DataDir returns the base directory hardness stores run manifests under.
// Resolution order: explicit override, then /var/lib/hardness if running as
// root, then $HOME/.local/share/hardness.
func DataDir(override string) string {
	if override != "" {
		return override
	}
	if os.Geteuid() == 0 {
		return "/var/lib/hardness"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".local", "share", "hardness")
}

// RunsDir is where per-run backup manifests live, one subdirectory per run.
func RunsDir(dataDir string) string {
	return filepath.Join(dataDir, "runs")
}

func EnsureDir(dir string) error {
	return os.MkdirAll(dir, 0700)
}

// TemplatesDir is where `hardness update-templates` installs downloaded
// official templates. HARDNESS_TEMPLATES_DIR overrides it (used by tests and
// by admins who keep templates on a different volume).
func TemplatesDir() string {
	if d := os.Getenv("HARDNESS_TEMPLATES_DIR"); d != "" {
		return d
	}
	return filepath.Join(DataDir(""), "templates")
}

// UpdateCacheFile stores the result of the last online version check. It
// lives in the user's cache directory (~/.cache/hardness, /root/.cache/hardness
// for root), never in the data directory, so read-only runs such as
// `audit` and `fix --dry-run` don't create /var/lib/hardness.
// HARDNESS_CACHE_DIR overrides it; "" disables caching when no cache
// directory is available.
func UpdateCacheFile() string {
	dir := os.Getenv("HARDNESS_CACHE_DIR")
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(base, "hardness")
	}
	return filepath.Join(dir, "update-check.json")
}
