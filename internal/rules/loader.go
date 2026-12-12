package rules

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/haidersama/hardness/internal/tmplstore"
	"github.com/haidersama/hardness/templates"
)

// TrustLevel distinguishes maintainer-authored templates that ship with the
// binary from ones pulled in from an external file or directory (e.g. via
// -t / --templates or a community template repo).
type TrustLevel string

const (
	TrustBuiltin   TrustLevel = "builtin"
	TrustCommunity TrustLevel = "community"
)

// LoadedRule pairs a template (Rule) with the trust level it was loaded under.
type LoadedRule struct {
	Rule
	Trust TrustLevel
}

// Set is a loaded, validated collection of templates, keyed by ID, with
// duplicate-ID collisions rejected at load time rather than silently
// letting one shadow another.
type Set struct {
	rules map[string]LoadedRule
	order []string // preserves load order for stable, deterministic output
}

// FilterOptions describes how a loaded Set should be narrowed down.
type FilterOptions struct {
	Tags        []string
	ExcludeTags []string
	Severities  []Severity
	MinSeverity Severity
	IDs         []string
	Category    Category
	// Standards keeps only templates that map to at least one of these
	// classification keys (for example "cis-ubuntu-24.04"), compared
	// case-insensitively.
	Standards []string
}

// Load reads the built-in templates from templates/ (audit/ and fix/), then
// any additional templates found under extraDirs (each scanned recursively
// for *.yaml / *.yml files). External templates are tagged TrustCommunity.
func Load(extraDirs []string) (*Set, error) {
	return LoadTemplates(nil, extraDirs)
}

// LoadTemplates implements Nuclei-style template loading:
//   - When templatePaths is non-empty (-t / --templates), only those files
//     or directories are loaded (plus any extraDirs), allowing users to run
//     or validate a targeted set of templates without colliding with built-ins.
//   - When templatePaths is empty, the official templates (audit/ and fix/)
//     are loaded, followed by any extraDirs. The official set is the one
//     embedded in the binary, or a newer set installed by
//     `hardness update-templates` (see tmplstore.Active).
func LoadTemplates(templatePaths []string, extraDirs []string) (*Set, error) {
	s := &Set{rules: make(map[string]LoadedRule)}

	if len(templatePaths) > 0 {
		for _, p := range templatePaths {
			if err := s.loadPath(p, TrustCommunity); err != nil {
				return nil, fmt.Errorf("loading templates from %s: %w", p, err)
			}
		}
	} else {
		src := tmplstore.Active()
		if src.Embedded() {
			if err := s.loadBuiltin(); err != nil {
				return nil, fmt.Errorf("loading built-in templates: %w", err)
			}
		} else if err := s.loadOfficialDir(src.Dir); err != nil {
			return nil, fmt.Errorf("loading updated templates from %s (remove it to fall back to the built-in set): %w", src.Dir, err)
		}
	}

	for _, dir := range extraDirs {
		if err := s.loadDir(dir, TrustCommunity); err != nil {
			return nil, fmt.Errorf("loading templates from %s: %w", dir, err)
		}
	}

	return s, nil
}

func (s *Set) loadBuiltin() error {
	return s.loadFS(templates.FS, "builtin:")
}

// UpdatedSourcePrefix marks templates loaded from a set installed by
// `hardness update-templates`, like "builtin:" marks embedded ones.
const UpdatedSourcePrefix = "updated:"

// loadOfficialDir loads an installed official template set. Its templates are
// maintainer-authored, so they keep TrustBuiltin.
func (s *Set) loadOfficialDir(dir string) error {
	return s.loadFS(os.DirFS(dir), UpdatedSourcePrefix)
}

func (s *Set) loadFS(fsys fs.FS, sourcePrefix string) error {
	return fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !isYAML(d.Name()) {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		expectedCat := categoryFromSegments(strings.Split(p, "/"))
		return s.addFromBytes(data, sourcePrefix+p, TrustBuiltin, expectedCat)
	})
}

func (s *Set) loadPath(target string, trust TrustLevel) error {
	info, err := os.Stat(target)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		data, err := os.ReadFile(target)
		if err != nil {
			return err
		}
		// Only enforce folder category on a single file when it sits inside a
		// `templates/` or `hardness-templates/` tree; don't let unrelated
		// ancestor directory names like ~/audit/my-fix.yaml break `-t`.
		expectedCat := categoryInsideTemplatesTree(splitCleanPath(target))
		return s.addFromBytes(data, target, trust, expectedCat)
	}
	return s.loadDir(target, trust)
}

func categoryInsideTemplatesTree(segs []string) Category {
	for i, seg := range segs {
		low := strings.ToLower(seg)
		if low == "templates" || low == "hardness-templates" {
			return categoryFromSegments(segs[i+1:])
		}
	}
	return ""
}

func (s *Set) loadDir(dir string, trust TrustLevel) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	baseCat := categoryFromSegments([]string{filepath.Base(filepath.Clean(dir))})
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !isYAML(d.Name()) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		expectedCat := baseCat
		if expectedCat == "" {
			if rel, relErr := filepath.Rel(dir, path); relErr == nil {
				expectedCat = categoryFromSegments(splitCleanPath(rel))
			}
		}
		return s.addFromBytes(data, path, trust, expectedCat)
	})
}

func splitCleanPath(p string) []string {
	slash := filepath.ToSlash(filepath.Clean(p))
	return strings.Split(slash, "/")
}

// categoryFromSegments infers whether a template belongs to audit or fix
// when placed inside an audit/ (or 1-audit/) or fix/ (or 2-fix/) directory.
func categoryFromSegments(segs []string) Category {
	for _, seg := range segs {
		switch strings.ToLower(seg) {
		case "audit", "1-audit":
			return CategoryAudit
		case "fix", "2-fix":
			return CategoryFix
		}
	}
	return ""
}

// addFromBytes parses one YAML document. A file may contain a single
// template or a YAML stream of multiple `---`-separated templates.
func (s *Set) addFromBytes(data []byte, source string, trust TrustLevel, expectedCat Category) error {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	found := false
	for {
		var r Rule
		err := dec.Decode(&r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("%s: %w", source, err)
		}
		found = true
		r.Source = source
		if err := r.Validate(); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		switch expectedCat {
		case CategoryAudit:
			if !r.Fix.IsZero() || !r.Rollback.IsZero() {
				return fmt.Errorf("%s: template %q is under an audit folder and must not define fix/rollback (move it to fix/)", source, r.ID)
			}
			r.Category = CategoryAudit
		case CategoryFix:
			if r.Fix.IsZero() {
				return fmt.Errorf("%s: template %q is under a fix folder and must define fix and rollback actions (move it to audit/ if audit-only)", source, r.ID)
			}
			r.Category = CategoryFix
		default:
			if r.Fix.IsZero() {
				r.Category = CategoryAudit
			} else {
				r.Category = CategoryFix
			}
		}
		if existing, ok := s.rules[r.ID]; ok {
			return fmt.Errorf("%s: duplicate template id %q (already loaded from %s)", source, r.ID, existing.Source)
		}
		s.rules[r.ID] = LoadedRule{Rule: r, Trust: trust}
		s.order = append(s.order, r.ID)
	}
	if !found {
		return fmt.Errorf("%s: no template documents found", source)
	}
	return nil
}

func isYAML(name string) bool {
	return strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")
}

// All returns every loaded template, sorted by (severity, id) so output is
// deterministic and the most severe findings lead.
func (s *Set) All() []LoadedRule {
	out := make([]LoadedRule, 0, len(s.rules))
	for _, id := range s.order {
		out = append(out, s.rules[id])
	}
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := out[i].Info.Severity.Rank(), out[j].Info.Severity.Rank()
		if si != sj {
			return si < sj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns a single template by ID.
func (s *Set) Get(id string) (LoadedRule, bool) {
	r, ok := s.rules[id]
	return r, ok
}

// Filter returns templates matching tags, minimum severity, and IDs.
func (s *Set) Filter(tags []string, minSeverity Severity, ids []string) []LoadedRule {
	return s.FilterWithOptions(FilterOptions{
		Tags:        tags,
		MinSeverity: minSeverity,
		IDs:         ids,
	})
}

// FilterWithOptions returns templates matching all specified criteria.
func (s *Set) FilterWithOptions(opts FilterOptions) []LoadedRule {
	idSet := make(map[string]bool, len(opts.IDs))
	for _, id := range opts.IDs {
		idSet[id] = true
	}
	sevSet := make(map[Severity]bool, len(opts.Severities))
	for _, sev := range opts.Severities {
		sevSet[sev] = true
	}

	var out []LoadedRule
	for _, r := range s.All() {
		if len(idSet) > 0 && !idSet[r.ID] {
			continue
		}
		if opts.Category != "" && r.Category != opts.Category {
			continue
		}
		if len(opts.Tags) > 0 && !r.HasAnyTag(opts.Tags) {
			continue
		}
		if len(opts.ExcludeTags) > 0 && r.HasAnyTag(opts.ExcludeTags) {
			continue
		}
		if len(opts.Standards) > 0 && !r.MapsToAnyStandard(opts.Standards) {
			continue
		}
		if len(sevSet) > 0 && !sevSet[r.Info.Severity] {
			continue
		}
		if opts.MinSeverity != "" && r.Info.Severity.Rank() > opts.MinSeverity.Rank() {
			continue
		}
		out = append(out, r)
	}
	return out
}
