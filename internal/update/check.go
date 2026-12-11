// Package update checks GitHub for newer hardness and template releases and
// installs new official template sets.
//
// Tool releases are tagged vX.Y.Z; template releases are tagged
// templates-vX.Y.Z and carry hardness-templates-X.Y.Z.tar.gz plus
// checksums.txt.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/semver"
)

// Repo is the GitHub repository releases are published to.
const Repo = "haidersama/hardness"

// TemplatesTagPrefix starts every template release tag.
const TemplatesTagPrefix = "templates-v"

// Overridable in tests.
var (
	APIBase    = "https://api.github.com"
	ReleaseURL = "https://github.com/" + Repo + "/releases/tag/"
)

const (
	cacheTTL        = 24 * time.Hour
	failureCacheTTL = time.Hour
	maxAPIBody      = 4 << 20
)

// Release is the subset of the GitHub release API hardness uses.
type Release struct {
	TagName    string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []Asset `json:"assets"`
}

// Asset is a file attached to a release.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// Latest holds the newest published tool and template versions ("" if none).
type Latest struct {
	CheckedAt time.Time `json:"checked_at"`
	Tool      string    `json:"tool,omitempty"`
	Templates string    `json:"templates,omitempty"`
	Failed    bool      `json:"failed,omitempty"`
}

// Status is how a local version relates to the newest published one.
type Status int

const (
	StatusUnknown  Status = iota // could not check, or nothing published yet
	StatusUpToDate               // local version is the newest
	StatusOutdated               // a newer version is published
	StatusAhead                  // local version is newer (development build)
)

// Compare reports the status of current against latest.
func Compare(current, latest string) Status {
	if latest == "" {
		return StatusUnknown
	}
	if _, err := semver.Parse(current); err != nil {
		return StatusUnknown
	}
	switch {
	case semver.Less(current, latest):
		return StatusOutdated
	case semver.Less(latest, current):
		return StatusAhead
	}
	return StatusUpToDate
}

// FetchReleases lists the repository's releases from the GitHub API.
func FetchReleases(ctx context.Context, client *http.Client, userAgent string) ([]Release, error) {
	url := fmt.Sprintf("%s/repos/%s/releases?per_page=100", strings.TrimRight(APIBase, "/"), Repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned %s", resp.Status)
	}
	var rels []Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIBody)).Decode(&rels); err != nil {
		return nil, fmt.Errorf("decoding GitHub releases: %w", err)
	}
	return rels, nil
}

// LatestTag returns the newest release whose tag is prefix+semver. When
// current is a stable version, prereleases are ignored unless no stable
// release exists, so stable users are not told to "upgrade" to a beta.
func LatestTag(rels []Release, prefix, current string) (Release, string, bool) {
	stableOnly := true
	if cv, err := semver.Parse(current); err == nil && cv.IsPrerelease() {
		stableOnly = false
	}
	pick := func(stable bool) (Release, string, bool) {
		var best Release
		bestV := ""
		for _, r := range rels {
			if r.Draft || !strings.HasPrefix(r.TagName, prefix) {
				continue
			}
			vs := strings.TrimPrefix(r.TagName, prefix)
			v, err := semver.Parse(vs)
			if err != nil {
				continue
			}
			if stable && v.IsPrerelease() {
				continue
			}
			if bestV == "" || semver.Less(bestV, v.String()) {
				best, bestV = r, v.String()
			}
		}
		return best, bestV, bestV != ""
	}
	if stableOnly {
		if r, v, ok := pick(true); ok {
			return r, v, true
		}
	}
	return pick(false)
}

// CheckOptions controls Check.
type CheckOptions struct {
	ToolVersion      string
	TemplatesVersion string
	CacheFile        string        // "" disables caching
	Force            bool          // ignore a fresh cache entry
	Timeout          time.Duration // network timeout; default 1.5s
	Client           *http.Client
	Now              func() time.Time
}

// Check returns the newest published versions, using a cached answer when it
// is recent enough. Network failures are cached briefly so offline hosts do
// not pay the timeout on every run.
func Check(ctx context.Context, o CheckOptions) Latest {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if !o.Force && o.CacheFile != "" {
		if c, ok := readCache(o.CacheFile); ok {
			ttl := cacheTTL
			if c.Failed {
				ttl = failureCacheTTL
			}
			if age := now().Sub(c.CheckedAt); age >= 0 && age < ttl {
				return c
			}
		}
	}

	timeout := o.Timeout
	if timeout == 0 {
		timeout = 1500 * time.Millisecond
	}
	client := o.Client
	if client == nil {
		client = &http.Client{}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res := Latest{CheckedAt: now()}
	rels, err := FetchReleases(ctx, client, userAgent(o.ToolVersion))
	if err != nil {
		res.Failed = true
	} else {
		if _, v, ok := LatestTag(rels, "v", o.ToolVersion); ok {
			res.Tool = v
		}
		if _, v, ok := LatestTag(rels, TemplatesTagPrefix, o.TemplatesVersion); ok {
			res.Templates = v
		}
	}
	if o.CacheFile != "" {
		writeCache(o.CacheFile, res)
	}
	return res
}

func userAgent(toolVersion string) string {
	if toolVersion == "" {
		toolVersion = "unknown"
	}
	return "hardness/" + toolVersion
}

func readCache(path string) (Latest, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Latest{}, false
	}
	var c Latest
	if err := json.Unmarshal(data, &c); err != nil {
		return Latest{}, false
	}
	return c, true
}

func writeCache(path string, c Latest) {
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

// Disabled reports whether the user opted out of online checks with
// HARDNESS_NO_UPDATE_CHECK.
func Disabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("HARDNESS_NO_UPDATE_CHECK")))
	return v != "" && v != "0" && v != "false" && v != "no"
}

// ErrNoTemplateRelease is returned when no template release is published.
var ErrNoTemplateRelease = errors.New("no template release has been published yet")
