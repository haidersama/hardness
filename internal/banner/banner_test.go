package banner

import (
	"bytes"
	"strings"
	"testing"
)

func TestStaticAndPlayForgeNonTTY(t *testing.T) {
	plain := Static(false)
	if !strings.Contains(plain, "forge your servers hardened") || strings.Contains(plain, "\x1b[") {
		t.Fatalf("plain banner unexpected: %q", plain)
	}
	colored := Static(true)
	if !strings.Contains(colored, "\x1b[") {
		t.Fatalf("colored banner missing ANSI escapes: %q", colored)
	}

	var buf bytes.Buffer
	PlayForge(&buf, true) // non-TTY buffer must degrade cleanly to plain line
	if buf.String() != "forging...\n" {
		t.Fatalf("expected non-TTY fallback 'forging...', got %q", buf.String())
	}
}
