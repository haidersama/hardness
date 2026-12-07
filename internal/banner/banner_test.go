package banner

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func TestStaticAndPlayForgeNonTTY(t *testing.T) {
	plain := Static(false)
	if !strings.Contains(plain, "forge your servers hardened") || strings.Contains(plain, "\x1b[") {
		t.Fatalf("plain banner unexpected: %q", plain)
	}
	if !strings.Contains(plain, "▀████████▀") || !strings.Contains(plain, "▄████████▄") {
		t.Fatalf("expected forge anvil emblem in banner: %q", plain)
	}
	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 logo lines, got %d", len(lines))
	}

	colored := Static(true)
	if !strings.Contains(colored, "\x1b[") {
		t.Fatalf("colored banner missing ANSI escapes: %q", colored)
	}
	if got := ansiRE.ReplaceAllString(colored, ""); got != plain {
		t.Fatalf("colored banner stripped differs from plain:\nwant:\n%s\ngot:\n%s", plain, got)
	}

	var buf bytes.Buffer
	PrintInteractive(&buf, true, false) // non-TTY buffer must stay empty
	if buf.Len() != 0 {
		t.Fatalf("expected PrintInteractive on non-TTY to write nothing, got %q", buf.String())
	}

	PlayForge(&buf, true) // non-TTY buffer must degrade cleanly to plain line
	if buf.String() != "forging...\n" {
		t.Fatalf("expected non-TTY fallback 'forging...', got %q", buf.String())
	}
}
