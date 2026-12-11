package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type entry struct {
	name    string
	body    string
	typ     byte
	linkTo  string
	isDir   bool
	skipVer bool
}

func makeArchive(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.isDir {
			h.Typeflag, h.Mode, h.Size = tar.TypeDir, 0o755, 0
		}
		if e.typ != 0 {
			h.Typeflag, h.Linkname, h.Size = e.typ, e.linkTo, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func goodArchive(t *testing.T, version string) []byte {
	return makeArchive(t, []entry{
		{name: "VERSION", body: version + "\n"},
		{name: "audit/", isDir: true},
		{name: "audit/auth/a.yaml", body: "id: a\n"},
		{name: "fix/ssh/b.yaml", body: "id: b\n"},
	})
}

// fakeGitHub serves a release list plus the assets of one template release.
func fakeGitHub(t *testing.T, tags []string, tmplVersion string, archive []byte, sums string) (*httptest.Server, *int32) {
	t.Helper()
	var apiCalls int32
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	mux.HandleFunc("/repos/"+Repo+"/releases", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&apiCalls, 1)
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "hardness/") {
			t.Errorf("unexpected User-Agent %q", r.Header.Get("User-Agent"))
		}
		var rels []Release
		for _, tag := range tags {
			rel := Release{TagName: tag, Prerelease: strings.Contains(tag, "-beta")}
			if tag == TemplatesTagPrefix+tmplVersion {
				name := "hardness-templates-" + tmplVersion + ".tar.gz"
				rel.Assets = []Asset{
					{Name: name, URL: srv.URL + "/dl/" + name},
					{Name: "checksums.txt", URL: srv.URL + "/dl/checksums.txt"},
				}
			}
			rels = append(rels, rel)
		}
		_ = json.NewEncoder(w).Encode(rels)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "checksums.txt") {
			fmt.Fprint(w, sums)
			return
		}
		_, _ = w.Write(archive)
	})
	old := APIBase
	APIBase = srv.URL
	t.Cleanup(func() { APIBase = old; srv.Close() })
	return srv, &apiCalls
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestCompareAndLatestTag(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        Status
	}{
		{"0.1.0", "0.1.0", StatusUpToDate},
		{"0.1.0", "0.2.0", StatusOutdated},
		{"0.3.0", "0.2.0", StatusAhead},
		{"0.1.0", "", StatusUnknown},
		{"dev", "0.2.0", StatusUnknown},
	}
	for _, c := range cases {
		if got := Compare(c.cur, c.latest); got != c.want {
			t.Errorf("Compare(%q, %q) = %v, want %v", c.cur, c.latest, got, c.want)
		}
	}

	rels := []Release{
		{TagName: "v0.1.0-beta.1", Prerelease: true},
		{TagName: "v0.1.0"},
		{TagName: "v0.2.0-beta.1", Prerelease: true},
		{TagName: "v9.9.9", Draft: true},
		{TagName: "templates-v1.0.0"},
		{TagName: "templates-v1.2.0"},
		{TagName: "nightly"},
	}
	if _, v, _ := LatestTag(rels, "v", "0.1.0"); v != "0.1.0" {
		t.Errorf("stable user should only see stable releases, got %s", v)
	}
	if _, v, _ := LatestTag(rels, "v", "0.1.0-beta.1"); v != "0.2.0-beta.1" {
		t.Errorf("prerelease user should see prereleases, got %s", v)
	}
	if _, v, _ := LatestTag(rels, TemplatesTagPrefix, "1.0.0"); v != "1.2.0" {
		t.Errorf("expected templates 1.2.0, got %s", v)
	}
	onlyBeta := []Release{{TagName: "v0.1.0-beta.1", Prerelease: true}}
	if _, v, _ := LatestTag(onlyBeta, "v", "0.1.0"); v != "0.1.0-beta.1" {
		t.Errorf("with no stable release, fall back to prereleases; got %s", v)
	}
}

func TestCheckUsesCacheAndCachesFailures(t *testing.T) {
	_, calls := fakeGitHub(t, []string{"v0.2.0", "templates-v1.1.0"}, "", nil, "")
	cache := filepath.Join(t.TempDir(), "sub", "update-check.json")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	opts := CheckOptions{ToolVersion: "0.1.0", TemplatesVersion: "1.0.0", CacheFile: cache, Now: func() time.Time { return now }}

	got := Check(context.Background(), opts)
	if got.Tool != "0.2.0" || got.Templates != "1.1.0" || got.Failed {
		t.Fatalf("unexpected check result %+v", got)
	}
	Check(context.Background(), opts)
	if *calls != 1 {
		t.Fatalf("second check within TTL should use the cache, API calls = %d", *calls)
	}
	now = now.Add(25 * time.Hour)
	Check(context.Background(), opts)
	if *calls != 2 {
		t.Fatalf("stale cache should trigger a new API call, calls = %d", *calls)
	}

	// Offline: failure is reported and cached for an hour.
	APIBase = "http://127.0.0.1:1"
	opts.Force = true
	if got := Check(context.Background(), opts); !got.Failed {
		t.Fatalf("expected a failed check, got %+v", got)
	}
	opts.Force = false
	now = now.Add(30 * time.Minute)
	if got := Check(context.Background(), opts); !got.Failed {
		t.Fatalf("failure should be served from cache, got %+v", got)
	}
}

func TestInstallTemplates(t *testing.T) {
	archive := goodArchive(t, "1.1.0")
	sums := sha(archive) + "  hardness-templates-1.1.0.tar.gz\n"
	fakeGitHub(t, []string{"v0.1.0", "templates-v1.0.0", "templates-v1.1.0"}, "1.1.0", archive, sums)

	dir := filepath.Join(t.TempDir(), "templates")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("1.0.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var validated string
	opts := InstallOptions{Dir: dir, CurrentVersion: "1.0.5", ToolVersion: "0.1.0",
		Validate: func(d string) (int, error) { validated = d; return 2, nil }}
	res, err := InstallTemplates(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Updated || res.To != "1.1.0" || res.Templates != 2 || validated == "" {
		t.Fatalf("unexpected result %+v (validated %q)", res, validated)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "VERSION")); strings.TrimSpace(string(data)) != "1.1.0" {
		t.Fatalf("new VERSION not installed: %q", data)
	}
	if _, err := os.Stat(filepath.Join(dir, "fix", "ssh", "b.yaml")); err != nil {
		t.Fatalf("template not extracted: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir+".prev", "VERSION")); strings.TrimSpace(string(data)) != "1.0.5" {
		t.Fatalf("previous set not kept in .prev: %q", data)
	}

	// Already current: nothing happens.
	opts.CurrentVersion = "1.1.0"
	if res, err := InstallTemplates(context.Background(), opts); err != nil || res.Updated {
		t.Fatalf("expected no-op when up to date, got %+v, %v", res, err)
	}
}

func TestInstallTemplatesRejectsBadDownloads(t *testing.T) {
	tests := []struct {
		name     string
		archive  []byte
		sums     func(a []byte) string
		validate func(string) (int, error)
		wantErr  string
	}{
		{"checksum mismatch", goodArchive(t, "1.1.0"), func([]byte) string { return strings.Repeat("0", 64) + "  hardness-templates-1.1.0.tar.gz\n" }, nil, "checksum mismatch"},
		{"missing checksum entry", goodArchive(t, "1.1.0"), func([]byte) string { return "" }, nil, "no entry"},
		{"path traversal", makeArchive(t, []entry{{name: "VERSION", body: "1.1.0"}, {name: "../evil.yaml", body: "x"}}), nil, nil, "unsafe path"},
		{"symlink", makeArchive(t, []entry{{name: "VERSION", body: "1.1.0"}, {name: "audit/x.yaml", typ: tar.TypeSymlink, linkTo: "/etc/shadow"}}), nil, nil, "non-regular"},
		{"unexpected file", makeArchive(t, []entry{{name: "VERSION", body: "1.1.0"}, {name: "audit/run.sh", body: "rm -rf /"}}), nil, nil, "unexpected file"},
		{"version mismatch", goodArchive(t, "1.0.9"), nil, nil, "expected 1.1.0"},
		{"validation failure", goodArchive(t, "1.1.0"), nil, func(string) (int, error) { return 0, fmt.Errorf("unknown action type") }, "failed validation"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sums := sha(tc.archive) + "  hardness-templates-1.1.0.tar.gz\n"
			if tc.sums != nil {
				sums = tc.sums(tc.archive)
			}
			fakeGitHub(t, []string{"templates-v1.1.0"}, "1.1.0", tc.archive, sums)
			dir := filepath.Join(t.TempDir(), "templates")
			_, err := InstallTemplates(context.Background(), InstallOptions{Dir: dir, CurrentVersion: "1.0.0", Validate: tc.validate})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
				t.Fatalf("nothing should be installed after a rejected download")
			}
			leftovers, _ := filepath.Glob(dir + ".new-*")
			if len(leftovers) != 0 {
				t.Fatalf("staging directories left behind: %v", leftovers)
			}
		})
	}
}
