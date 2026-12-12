package bugreport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedact(t *testing.T) {
	r := NewRedactor([]string{"web01.example.com", "localhost"}, []string{"alice", "root", "x"})
	cases := map[string]string{
		"cannot read /home/alice/.ssh/config":         "cannot read /home/<user>/.ssh/config",
		"owner alice, group alice":                    "owner <user>, group <user>",
		"malice and alicex are not alice":             "malice and alicex are not <user>",
		"host web01.example.com and WEB01 resolved":   "host <hostname> and <hostname> resolved",
		"listen 192.168.1.20:22 and 0.0.0.0:22":       "listen <ip>:22 and 0.0.0.0:22",
		"loopback 127.0.0.1 stays":                    "loopback 127.0.0.1 stays",
		"from fe80::1%eth0 and 2001:db8::42 and ::1":  "from <ip> and <ip> and ::1",
		"at 11:52:58 version 6.8.0-45 kernel":         "at 11:52:58 version 6.8.0-45 kernel",
		"mail admin@example.org about it":             "mail <email> about it",
		"root owns it and localhost is fine":          "root owns it and localhost is fine",
		"x is a single letter and is left alone":      "x is a single letter and is left alone",
		"not an address: 999.1.1.1 or 1.2.3":          "not an address: 999.1.1.1 or 1.2.3",
		"PermitRootLogin yes in /etc/ssh/sshd_config": "PermitRootLogin yes in /etc/ssh/sshd_config",
	}
	for in, want := range cases {
		if got := r.Redact(in); got != want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	var nilR *Redactor
	if got := nilR.Redact("ip 10.0.0.1"); got != "ip <ip>" {
		t.Errorf("nil Redactor should still redact patterns, got %q", got)
	}
}

func TestHumanUsers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	data := "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n" +
		"alice:x:1000:1000::/home/alice:/bin/bash\n" +
		"nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n" +
		"bob:x:1001:1001::/home/bob:/bin/bash\n" +
		"broken line\n"
	if err := os.WriteFile(p, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(humanUsers(p), ",")
	if got != "alice,bob" {
		t.Fatalf("humanUsers = %q, want alice,bob", got)
	}
}

func TestSaveAndLoadLastFix(t *testing.T) {
	dir := t.TempDir()
	if run, err := LoadLastFix(dir); err != nil || run != nil {
		t.Fatalf("empty dir: run=%v err=%v", run, err)
	}
	want := FixRun{
		Time:     time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		Args:     []string{"--all", "--yes"},
		Problems: []Problem{{TemplateID: "a", Stage: StageVerify, Message: "m"}},
	}
	if err := SaveLastFix(dir, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadLastFix(dir)
	if err != nil || got == nil {
		t.Fatalf("load: run=%v err=%v", got, err)
	}
	if !got.Time.Equal(want.Time) || len(got.Problems) != 1 || got.Problems[0].Stage != StageVerify {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected only the record in the directory, got %d entries", len(entries))
	}

	if err := os.WriteFile(filepath.Join(dir, lastFixFile), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLastFix(dir); err == nil {
		t.Fatal("expected an error for a corrupt record")
	}
}

func TestReportWrite_RedactsFreeTextOnly(t *testing.T) {
	red := NewRedactor([]string{"web01"}, []string{"alice"})
	rep := Report{
		Generated: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		Env: Environment{
			ToolVersion: "0.1.0", TemplatesVersion: "1.1.0", TemplatesSource: "built-in",
			OS: "Ubuntu 24.04 LTS", OSID: "ubuntu 24.04", Kernel: "6.8.0", Arch: "amd64",
			Root: true, Binary: "/home/alice/bin/hardness",
		},
		LastFix: &FixRun{
			Time: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC),
			Args: []string{"--policy", "/home/alice/policy.yaml", "--all"},
			Problems: []Problem{{
				TemplateID: "ssh-x", Stage: StageVerify,
				Message: "sshd on web01 at 10.1.2.3\nfailed", Detail: "user alice",
			}},
		},
		CheckErrors: []Problem{},
		ChecksRun:   5,
	}
	var b strings.Builder
	if err := rep.Write(&b, red); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, banned := range []string{"alice", "web01", "10.1.2.3"} {
		if strings.Contains(out, banned) {
			t.Errorf("report leaks %q:\n%s", banned, out)
		}
	}
	for _, want := range []string{
		"| hardness | 0.1.0 |",
		"| templates | 1.1.0 (built-in) |",
		"| OS | Ubuntu 24.04 LTS |",
		"| binary | `/home/<user>/bin/hardness` |",
		"`hardness fix --policy /home/<user>/policy.yaml --all`",
		"- `ssh-x` (verify): sshd on <hostname> at <ip> failed",
		"  - detail: user <user>",
		"All 5 checks could run.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report is missing %q:\n%s", want, out)
		}
	}
}

func TestReportWrite_NotesWhenDataIsMissing(t *testing.T) {
	rep := Report{LastFixNote: "Not checked: needs root.", CheckNote: "Could not load /home/alice/rules."}
	var b strings.Builder
	if err := rep.Write(&b, NewRedactor(nil, []string{"alice"})); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "Not checked: needs root.") || !strings.Contains(out, "Could not load /home/<user>/rules.") {
		t.Fatalf("notes missing or not redacted:\n%s", out)
	}
}
