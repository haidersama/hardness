// Package banner draws hardn's terminal art: a static logo for
// help/version output, and a short hammer-forges-server animation played
// once at the start of a real `fix` run (never during audit or dry-run —
// nothing is actually being "forged" in those cases).
package banner

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	dim    = "\x1b[2m"
	bold   = "\x1b[1m"
	reset  = "\x1b[0m"
	orange = "\x1b[33m"
	cyan   = "\x1b[36m"
	green  = "\x1b[32m"
)

// Static is hardn's logo, shown by `hardn help`/`hardn version`.
func Static(color bool) string {
	lines := []string{
		`      _                    _        `,
		`     | |                  | |       `,
		`     | |__   __ _ _ __ __| |_ __  `,
		`     | '_ \ / _' | '__/ _' | '_ \ `,
		`     | | | | (_| | | | (_| | | | |`,
		`     |_| |_|\__,_|_|  \__,_|_| |_|`,
		``,
		`     forge your servers hardened`,
	}
	if !color {
		return strings.Join(lines, "\n") + "\n"
	}
	var b strings.Builder
	b.WriteString(orange + bold)
	for _, l := range lines[:6] {
		b.WriteString(l + "\n")
	}
	b.WriteString(reset + dim + lines[7] + reset + "\n")
	return b.String()
}

// frame is one still image of the animation, drawn top-to-bottom.
type frame []string

var frames = []frame{
	{
		`      🔨`,
		`       \`,
		`        \`,
		`   ┌─────────────────┐`,
		`   │   s e r v e r   │`,
		`   │   ▢ ▢ ▢ ▢ ▢ ▢   │`,
		`   └─────────────────┘`,
	},
	{
		`          🔨`,
		`           \`,
		`            \`,
		`   ┌─────────────────┐`,
		`   │   s e r v e r   │`,
		`   │   ▢ ▢ ▢ ▢ ▢ ▢   │`,
		`   └─────────────────┘`,
	},
	{
		`              🔨`,
		`               |`,
		`   ┌───────────▼─────┐`,
		`   │   s e r v e r   │  *CLANG*`,
		`   │   ▓ ▓ ▓ ▓ ▓ ▓   │`,
		`   └─────────────────┘`,
		``,
	},
	{
		`      🔨`,
		`       \`,
		`        \`,
		`   ┌─────────────────┐`,
		`   │   s e r v e r   │`,
		`   │   ▓ ▓ ▓ ▓ ▓ ▓   │  hardened`,
		`   └─────────────────┘`,
	},
}

// height is the number of lines every frame occupies, so frames can be
// redrawn in place with cursor-up escapes. Shorter frames pad with blank
// lines so the terminal never has stale leftover text from a longer
// previous frame.
func height() int {
	max := 0
	for _, f := range frames {
		if len(f) > max {
			max = len(f)
		}
	}
	return max
}

// PlayForge prints a short animation to w. It's purely cosmetic — a
// visual "something real is about to change on this system" cue before a
// non-dry-run fix — and degrades to a single plain line when color is
// off or w isn't an interactive terminal (CI logs, redirected output),
// so it never corrupts piped/captured output with cursor-movement codes.
func PlayForge(w io.Writer, color bool) {
	if !color || !isTTY(w) {
		fmt.Fprintln(w, "forging...")
		return
	}
	h := height()
	for i, f := range frames {
		for _, line := range f {
			fmt.Fprintln(w, "\x1b[2K"+cyan+line+reset)
		}
		for pad := len(f); pad < h; pad++ {
			fmt.Fprintln(w, "\x1b[2K")
		}
		time.Sleep(160 * time.Millisecond)
		if i < len(frames)-1 {
			fmt.Fprintf(w, "\x1b[%dA", h) // move cursor back up to overwrite
		}
	}
	fmt.Fprintln(w, green+bold+"  ✓ hardened"+reset)
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return (st.Mode() & os.ModeCharDevice) != 0
}
