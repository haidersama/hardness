// Package banner draws hardness's terminal art: a static forge emblem and
// wordmark for help/version/interactive CLI runs, and a short hammer-forges-server
// animation played once at the start of a real `fix` run (never during audit or
// dry-run — nothing is actually being "forged" in those cases).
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

type logoLine struct {
	frameL string
	steel  string
	spark  string
	tail   string
	frameR string
	word   string
	isDiv  bool
	isTag  bool
}

var staticLogo = []logoLine{
	{
		frameL: "  ╭─────────────────────╮  ",
		word:   " _                    _",
	},
	{
		frameL: "  │",
		steel:  "      ▄▄▄▄        ",
		spark:  ".",
		tail:   "  ",
		frameR: "│  ",
		word:   "| |                  | |",
	},
	{
		frameL: "  │",
		steel:  "     ▐████▌═════o ",
		spark:  "*",
		tail:   "  ",
		frameR: "│  ",
		word:   "| |__   __ _ _ __ __| |_ __   ___  ___ ___",
	},
	{
		frameL: "  │",
		steel:  "  ▀▀███████████",
		spark:  "▓ \\|/",
		tail:   " ",
		frameR: "│  ",
		word:   `| '_ \ / _' | '__/ _' | '_ \ / _ \/ __/ __|`,
	},
	{
		frameL: "  │",
		steel:  "     ▀████████▀      ",
		frameR: "│  ",
		word:   `| | | | (_| | | | (_| | | | |  __/\__ \__ \`,
	},
	{
		frameL: "  │",
		steel:  "       ▐████▌        ",
		frameR: "│  ",
		word:   `|_| |_|\__,_|_|  \__,_|_| |_|\___||___/___/`,
	},
	{
		frameL: "  │",
		steel:  "     ▄████████▄      ",
		frameR: "│  ",
		word:   "───────────────────────────────────────────",
		isDiv:  true,
	},
	{
		frameL: "  ╰─────────────────────╯  ",
		word:   "forge your servers hardened",
		isTag:  true,
	},
}

// Static is hardness's logo, shown by `hardness help`, `hardness banner`,
// and interactive terminal sessions.
func Static(color bool) string {
	var b strings.Builder
	for _, r := range staticLogo {
		if !color {
			b.WriteString(r.frameL)
			b.WriteString(r.steel)
			b.WriteString(r.spark)
			b.WriteString(r.tail)
			b.WriteString(r.frameR)
			b.WriteString(r.word)
			b.WriteByte('\n')
			continue
		}

		b.WriteString(dim + cyan + r.frameL + reset)
		if r.steel != "" {
			b.WriteString(bold + cyan + r.steel + reset)
		}
		if r.spark != "" {
			b.WriteString(bold + orange + r.spark + reset)
		}
		b.WriteString(r.tail)
		if r.frameR != "" {
			b.WriteString(dim + cyan + r.frameR + reset)
		}
		switch {
		case r.isDiv:
			b.WriteString(dim + r.word + reset)
		case r.isTag:
			b.WriteString(dim + r.word + reset)
		default:
			b.WriteString(bold + orange + r.word + reset)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// PrintInteractive writes Static to w followed by a blank line, only when
// suppress is false and w is an interactive terminal (TTY). Non-TTY output,
// JSON/JSONL modes, and --silent/--no-banner runs remain clean.
func PrintInteractive(w io.Writer, color, suppress bool) {
	if suppress || !isTTY(w) {
		return
	}
	fmt.Fprint(w, Static(color))
	fmt.Fprintln(w)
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

func height() int {
	max := 0
	for _, f := range frames {
		if len(f) > max {
			max = len(f)
		}
	}
	return max
}

// PlayForge prints a short animation to w, clearing each line before
// redrawing so wider previous frames never bleed into shorter later frames.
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
			fmt.Fprintf(w, "\x1b[%dA", h)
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
