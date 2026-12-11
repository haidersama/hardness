package cmd

import (
	"flag"
	"fmt"
	"os"

	"github.com/haidersama/hardness/internal/banner"
	"github.com/haidersama/hardness/internal/report"
)

func Banner(args []string) error {
	fs := flag.NewFlagSet("banner", flag.ExitOnError)
	var noColor bool
	bindColorFlag(fs, &noColor)
	noUpdateCheck := registerUpdateCheckFlag(fs)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: hardness banner [--no-color|-nc] [--no-update-check]\n\nPreview hardness's logo and forge animation.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	color := report.UseColor(noColor)
	fmt.Print(banner.Static(color))
	fmt.Println()
	printVersionStatus(os.Stderr, stderrColor(noColor), *noUpdateCheck)
	banner.PlayForge(os.Stdout, color)
	return nil
}
