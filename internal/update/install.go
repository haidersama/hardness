package update

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/haidersama/hardness/internal/semver"
	"github.com/haidersama/hardness/internal/tmplstore"
)

const (
	maxArchiveSize = 32 << 20 // compressed download limit
	maxFileSize    = 1 << 20  // per-template limit
	maxTotalSize   = 64 << 20 // extracted limit
	maxFiles       = 5000
)

// InstallOptions controls InstallTemplates.
type InstallOptions struct {
	Dir            string // install directory (tmplstore / paths.TemplatesDir)
	CurrentVersion string // version of the template set in use now
	ToolVersion    string
	Force          bool // reinstall even if not newer
	Client         *http.Client
	// Validate checks an extracted set before it is activated and returns the
	// number of templates in it. Install aborts if it returns an error.
	Validate func(dir string) (int, error)
}

// InstallResult describes what InstallTemplates did.
type InstallResult struct {
	From, To  string
	Templates int
	Updated   bool
}

// InstallTemplates downloads the newest template release, verifies its
// SHA-256 checksum, extracts it safely, validates it, and swaps it into
// opts.Dir. The previously installed set is kept in opts.Dir + ".prev".
func InstallTemplates(ctx context.Context, o InstallOptions) (InstallResult, error) {
	res := InstallResult{From: o.CurrentVersion}
	client := o.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	ua := userAgent(o.ToolVersion)

	rels, err := FetchReleases(ctx, client, ua)
	if err != nil {
		return res, fmt.Errorf("checking for template releases: %w", err)
	}
	rel, latest, ok := LatestTag(rels, TemplatesTagPrefix, o.CurrentVersion)
	if !ok {
		return res, ErrNoTemplateRelease
	}
	res.To = latest
	if !o.Force && !semver.Less(o.CurrentVersion, latest) {
		return res, nil
	}

	archiveName := fmt.Sprintf("hardness-templates-%s.tar.gz", latest)
	archiveAsset, ok1 := findAsset(rel, archiveName)
	sumsAsset, ok2 := findAsset(rel, "checksums.txt")
	if !ok1 || !ok2 {
		return res, fmt.Errorf("release %s is missing %s or checksums.txt", rel.TagName, archiveName)
	}

	sums, err := download(ctx, client, ua, sumsAsset.URL, 1<<20)
	if err != nil {
		return res, fmt.Errorf("downloading checksums.txt: %w", err)
	}
	want, err := checksumFor(sums, archiveName)
	if err != nil {
		return res, err
	}
	archive, err := download(ctx, client, ua, archiveAsset.URL, maxArchiveSize)
	if err != nil {
		return res, fmt.Errorf("downloading %s: %w", archiveName, err)
	}
	sum := sha256.Sum256(archive)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, want) {
		return res, fmt.Errorf("checksum mismatch for %s: got %s, want %s", archiveName, got, want)
	}

	parent := filepath.Dir(filepath.Clean(o.Dir))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return res, err
	}
	staging, err := os.MkdirTemp(parent, filepath.Base(o.Dir)+".new-*")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(staging) // no-op once renamed into place
	if err := os.Chmod(staging, 0o755); err != nil {
		return res, err
	}
	if err := extract(archive, staging); err != nil {
		return res, fmt.Errorf("extracting %s: %w", archiveName, err)
	}

	gotVersion, err := tmplstore.ReadVersion(staging)
	if err != nil {
		return res, fmt.Errorf("downloaded templates have no valid VERSION file: %w", err)
	}
	if gotVersion != latest {
		return res, fmt.Errorf("downloaded templates report version %s, expected %s", gotVersion, latest)
	}
	if o.Validate != nil {
		n, err := o.Validate(staging)
		if err != nil {
			return res, fmt.Errorf("templates %s failed validation and were not installed (they may need a newer hardness): %w", latest, err)
		}
		res.Templates = n
	}

	prev := o.Dir + ".prev"
	if err := os.RemoveAll(prev); err != nil {
		return res, err
	}
	if _, err := os.Stat(o.Dir); err == nil {
		if err := os.Rename(o.Dir, prev); err != nil {
			return res, fmt.Errorf("moving old templates aside: %w", err)
		}
	}
	if err := os.Rename(staging, o.Dir); err != nil {
		_ = os.Rename(prev, o.Dir) // best effort restore
		return res, fmt.Errorf("activating new templates: %w", err)
	}
	res.Updated = true
	return res, nil
}

func findAsset(r Release, name string) (Asset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return Asset{}, false
}

func download(ctx context.Context, client *http.Client, ua, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file is larger than %d bytes", limit)
	}
	return data, nil
}

// checksumFor finds name's hash in sha256sum-style output.
func checksumFor(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			if _, err := hex.DecodeString(f[0]); err != nil || len(f[0]) != 64 {
				return "", fmt.Errorf("checksums.txt has an invalid hash for %s", name)
			}
			return f[0], nil
		}
	}
	return "", fmt.Errorf("checksums.txt has no entry for %s", name)
}

// extract unpacks a template archive into dir. Only the VERSION file and
// *.yaml / *.yml files under audit/ and fix/ are accepted; links, absolute
// paths, ".." and anything else abort the install.
func extract(archive []byte, dir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var files int
	var total int64
	sawVersion := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(h.Name, "./")
		if name == "" || name == "." {
			continue
		}
		clean := path.Clean(name)
		if path.IsAbs(name) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(name, "\\") {
			return fmt.Errorf("unsafe path %q in archive", h.Name)
		}
		top := strings.SplitN(clean, "/", 2)[0]
		switch h.Typeflag {
		case tar.TypeDir:
			if top != "audit" && top != "fix" {
				return fmt.Errorf("unexpected directory %q in archive", h.Name)
			}
			if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(clean)), 0o755); err != nil {
				return err
			}
			continue
		case tar.TypeReg:
		default:
			return fmt.Errorf("refusing non-regular entry %q in archive", h.Name)
		}
		isVersion := clean == tmplstore.VersionFile
		ext := strings.ToLower(path.Ext(clean))
		if !isVersion && !((top == "audit" || top == "fix") && (ext == ".yaml" || ext == ".yml")) {
			return fmt.Errorf("unexpected file %q in archive", h.Name)
		}
		if h.Size > maxFileSize {
			return fmt.Errorf("%q is larger than %d bytes", h.Name, maxFileSize)
		}
		files++
		total += h.Size
		if files > maxFiles || total > maxTotalSize {
			return fmt.Errorf("archive has too many files or is too large")
		}
		dst := filepath.Join(dir, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, io.LimitReader(tr, maxFileSize)); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if isVersion {
			sawVersion = true
		}
	}
	if !sawVersion {
		return fmt.Errorf("archive has no %s file", tmplstore.VersionFile)
	}
	return nil
}
