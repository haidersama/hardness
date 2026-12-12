// Package sshconf computes the *effective* value of sshd_config keywords,
// the way sshd itself does: it follows Include directives, honours
// "first obtained value wins", ignores Match blocks (which only apply to
// specific connections), is case-insensitive on keywords, and falls back to
// OpenSSH's built-in defaults when a keyword is never set.
package sshconf

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const maxIncludeDepth = 16 // same limit as OpenSSH

// Defaults are OpenSSH's built-in values for the keywords hardness checks.
// Keys are lowercase. Values are already normalized (see Normalize).
var Defaults = map[string]string{
	"permitrootlogin":                 "prohibit-password",
	"permitemptypasswords":            "no",
	"passwordauthentication":          "yes",
	"kbdinteractiveauthentication":    "yes",
	"challengeresponseauthentication": "yes",
	"pubkeyauthentication":            "yes",
	"x11forwarding":                   "no",
	"maxauthtries":                    "6",
	"logingracetime":                  "120",
	"ignorerhosts":                    "yes",
	"hostbasedauthentication":         "no",
	"permituserenvironment":           "no",
	"allowtcpforwarding":              "yes",
	"loglevel":                        "info",
	"clientaliveinterval":             "0",
	"clientalivecountmax":             "3",
	"strictmodes":                     "yes",
	"maxsessions":                     "10",
	"permittunnel":                    "no",
	"gatewayports":                    "no",
	"allowagentforwarding":            "yes",
	"allowstreamlocalforwarding":      "yes",
	"usepam":                          "no",
	"printlastlog":                    "yes",
	"x11uselocalhost":                 "yes",
	"usedns":                          "no",
	"gssapiauthentication":            "no",
	"kerberosauthentication":          "no",
	"permituserrc":                    "yes",
	"compression":                     "yes",
	"disableforwarding":               "no",
	"syslogfacility":                  "auth",
}

// Occurrence is one active, global-scope line that sets a keyword.
type Occurrence struct {
	File  string
	Line  int // 0-based line index within File
	Value string
}

// Config is the parsed result: every global-scope occurrence of every
// keyword, in the order sshd would read them.
type Config struct {
	occ        map[string][]Occurrence
	Files      []string       // every file that was read, in order
	FirstMatch map[string]int // 0-based line index of first active Match per file
}

var lineRE = regexp.MustCompile(`^\s*([A-Za-z0-9]+)\s*(?:=\s*|\s+)(.*?)\s*$`)

// Parse reads mainPath and everything it includes. Relative Include paths
// are resolved against the directory of mainPath (/etc/ssh in practice).
func Parse(mainPath string) (*Config, error) {
	c := &Config{
		occ:        map[string][]Occurrence{},
		FirstMatch: map[string]int{},
	}
	if err := c.parseFile(mainPath, filepath.Dir(mainPath), 0); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) parseFile(path, baseDir string, depth int) error {
	if depth > maxIncludeDepth {
		return fmt.Errorf("%s: Include nesting deeper than %d", path, maxIncludeDepth)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	c.Files = append(c.Files, path)

	inMatch := false // Match state is per file, as in sshd
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for i := 0; sc.Scan(); i++ {
		line := strings.TrimSuffix(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := lineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, val := strings.ToLower(m[1]), unquote(m[2])
		switch key {
		case "match":
			if !inMatch {
				c.FirstMatch[path] = i
			}
			inMatch = true
		case "include":
			if inMatch {
				continue // conditional; does not affect the global view
			}
			for _, pat := range splitFieldsQuoted(m[2]) {
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(baseDir, pat)
				}
				matches, _ := filepath.Glob(pat)
				for _, mpath := range matches {
					info, statErr := os.Stat(mpath)
					if statErr == nil && info.IsDir() {
						continue // OpenSSH skips directories matched by globs
					}
					if err := c.parseFile(mpath, baseDir, depth+1); err != nil {
						return err
					}
				}
			}
		default:
			if inMatch {
				continue
			}
			c.occ[key] = append(c.occ[key], Occurrence{File: path, Line: i, Value: val})
		}
	}
	return sc.Err()
}

// splitFieldsQuoted splits whitespace-separated tokens while preserving
// spaces inside double-quoted paths (e.g. Include "/etc/ssh/my conf/*.conf").
func splitFieldsQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	inQuotes := false
	hasToken := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '"':
			inQuotes = !inQuotes
			hasToken = true
		case !inQuotes && (ch == ' ' || ch == '\t'):
			if hasToken {
				out = append(out, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}
	if hasToken {
		out = append(out, cur.String())
	}
	return out
}

// Occurrences returns every global active line setting keyword, in the
// order sshd reads them (the first one is the one that wins).
func (c *Config) Occurrences(keyword string) []Occurrence {
	return c.occ[strings.ToLower(keyword)]
}

// Effective is the value sshd would use for keyword. If it is never set,
// the OpenSSH default is returned with IsDefault=true. Known=false means
// the keyword is unset and hardness has no default recorded for it.
type Effective struct {
	Value     string
	Source    *Occurrence
	IsDefault bool
	Known     bool
}

func (c *Config) Effective(keyword string) Effective {
	k := strings.ToLower(keyword)
	if occ := c.occ[k]; len(occ) > 0 {
		first := occ[0]
		return Effective{Value: first.Value, Source: &first, Known: true}
	}
	if d, ok := Defaults[k]; ok {
		return Effective{Value: d, IsDefault: true, Known: true}
	}
	return Effective{}
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// Normalize maps the many spellings sshd accepts to one canonical form so
// values can be compared safely.
func Normalize(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "true":
		return "yes"
	case "false":
		return "no"
	case "without-password":
		return "prohibit-password"
	}
	return v
}

// ParseNumber understands non-negative plain integers and OpenSSH time
// specifications, including compound values such as "1h30m" or "2m10s"
// (returning seconds). Negative values are rejected.
func ParseNumber(v string) (int, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || strings.HasPrefix(v, "-") || strings.HasPrefix(v, "+") {
		return 0, false
	}
	// Plain non-negative integer.
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return 0, false
		}
		return n, true
	}

	total := 0
	i := 0
	for i < len(v) {
		start := i
		for i < len(v) && v[i] >= '0' && v[i] <= '9' {
			i++
		}
		if i == start || i >= len(v) {
			return 0, false
		}
		n, err := strconv.Atoi(v[start:i])
		if err != nil || n < 0 {
			return 0, false
		}
		var mult int
		switch v[i] {
		case 's':
			mult = 1
		case 'm':
			mult = 60
		case 'h':
			mult = 3600
		case 'd':
			mult = 86400
		case 'w':
			mult = 604800
		default:
			return 0, false
		}
		total += n * mult
		i++
	}
	return total, true
}
