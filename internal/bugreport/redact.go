package bugreport

import (
	"bufio"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Redactor removes details that identify a machine or a person from free
// text before it goes into a bug report: the host name, IP addresses, e-mail
// addresses, home directories and the names of human user accounts.
//
// It is applied to messages, details, command arguments and paths. It is not
// applied to template IDs, versions or the OS name, which hardness or the
// distribution control and which are needed to reproduce a problem.
type Redactor struct {
	hostnames []string
	users     []*regexp.Regexp
}

var (
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	ipv4Re  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	// Candidates only: net.ParseIP decides, so times such as 11:52:58 survive.
	ipv6Re = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[0-9A-Za-z]+)?`)
	homeRe = regexp.MustCompile(`/home/[^/\s:'"]+`)
)

// NewRedactor builds a Redactor for hostnames and user names. Names shorter
// than two characters are ignored, and so is "localhost", which identifies
// nobody.
func NewRedactor(hostnames, users []string) *Redactor {
	r := &Redactor{}
	seen := map[string]bool{}
	for _, h := range hostnames {
		h = strings.TrimSpace(h)
		if len(h) < 2 || strings.EqualFold(h, "localhost") || seen[strings.ToLower(h)] {
			continue
		}
		seen[strings.ToLower(h)] = true
		r.hostnames = append(r.hostnames, h)
		if short, _, ok := strings.Cut(h, "."); ok && len(short) >= 2 && !seen[strings.ToLower(short)] {
			seen[strings.ToLower(short)] = true
			r.hostnames = append(r.hostnames, short)
		}
	}
	// Longest first, so "web01.example.com" is replaced before "web01".
	sort.Slice(r.hostnames, func(i, j int) bool { return len(r.hostnames[i]) > len(r.hostnames[j]) })

	seenUser := map[string]bool{}
	for _, u := range users {
		u = strings.TrimSpace(u)
		if len(u) < 2 || u == "root" || seenUser[u] {
			continue
		}
		seenUser[u] = true
		r.users = append(r.users, regexp.MustCompile(`\b`+regexp.QuoteMeta(u)+`\b`))
	}
	return r
}

// ForThisHost builds a Redactor from the machine's host name and its human
// user accounts (UID 1000 and above in /etc/passwd), plus the invoking user
// from SUDO_USER, USER and LOGNAME.
func ForThisHost() *Redactor {
	var hosts []string
	if h, err := os.Hostname(); err == nil {
		hosts = append(hosts, h)
	}
	if data, err := os.ReadFile("/etc/hostname"); err == nil {
		hosts = append(hosts, strings.TrimSpace(string(data)))
	}
	users := humanUsers("/etc/passwd")
	for _, env := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if v := os.Getenv(env); v != "" {
			users = append(users, v)
		}
	}
	return NewRedactor(hosts, users)
}

// humanUsers lists accounts with a UID of 1000 or more, other than nobody.
func humanUsers(passwdPath string) []string {
	f, err := os.Open(passwdPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 3 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil || uid < 1000 || uid == 65534 {
			continue
		}
		out = append(out, fields[0])
	}
	return out
}

// Redact returns s with identifying details replaced by placeholders such as
// <hostname>, <ip>, <email> and <user>.
func (r *Redactor) Redact(s string) string {
	if s == "" {
		return s
	}
	s = emailRe.ReplaceAllString(s, "<email>")
	s = homeRe.ReplaceAllString(s, "/home/<user>")
	s = ipv4Re.ReplaceAllStringFunc(s, func(m string) string {
		ip := net.ParseIP(m)
		if ip == nil || keepIP(ip) {
			return m
		}
		return "<ip>"
	})
	s = ipv6Re.ReplaceAllStringFunc(s, func(m string) string {
		addr, _, _ := strings.Cut(m, "%")
		if strings.Count(addr, ":") < 2 {
			return m
		}
		ip := net.ParseIP(addr)
		if ip == nil || keepIP(ip) {
			return m
		}
		return "<ip>"
	})
	if r != nil {
		for _, h := range r.hostnames {
			s = replaceFold(s, h, "<hostname>")
		}
		for _, re := range r.users {
			s = re.ReplaceAllString(s, "<user>")
		}
	}
	return s
}

// keepIP reports whether an address is generic enough to leave in a report:
// loopback and unspecified addresses (127.0.0.1, ::1, 0.0.0.0, ::) say
// nothing about the machine and often explain a configuration problem.
func keepIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsUnspecified()
}

// replaceFold replaces every case-insensitive, whole-word occurrence of old
// in s. Host names start and end with a letter or digit, so \b fits them.
func replaceFold(s, old, repl string) string {
	re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(old) + `\b`)
	return re.ReplaceAllLiteralString(s, repl)
}
