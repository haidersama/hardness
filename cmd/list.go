package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/haidersama/hardness/internal/banner"
	"github.com/haidersama/hardness/internal/report"
	"github.com/haidersama/hardness/internal/rules"
)

type templateListJSON struct {
	ID       string   `json:"id"`
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	Fixable  bool     `json:"fixable"`
	Trust    string   `json:"trust"`
	Name     string   `json:"name"`
	Author   string   `json:"author,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Source   string   `json:"source"`
}

func List(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	var tf templateFlags
	tf.registerPaths(fs)
	tf.registerFilters(fs, true)

	tlFlag := fs.Bool("tl", false, "Nuclei-compatible alias for listing templates")
	jsonFlag := fs.Bool("json", false, "output machine-readable JSON array")
	jsonlFlag := fs.Bool("jsonl", false, "output one JSON object per line")
	noBannerFlag := fs.Bool("no-banner", false, "skip printing the startup banner")
	noUpdateCheck := registerUpdateCheckFlag(fs)
	var noColor bool
	bindColorFlag(fs, &noColor)

	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: hardness list [flags]

Lists loaded templates with their ID, category (audit/fix), severity,
trust level, and tags.`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := rejectExtraArgs(fs); err != nil {
		return err
	}
	_ = *tlFlag

	filtered, err := tf.loadAndFilter()
	if err != nil {
		return err
	}

	if *jsonFlag || *jsonlFlag {
		return printListJSON(filtered, *jsonlFlag)
	}

	banner.PrintInteractive(os.Stdout, report.UseColor(noColor), *noBannerFlag)
	printVersionStatus(os.Stderr, stderrColor(noColor), *noUpdateCheck)

	for _, r := range filtered {
		fmt.Printf("%-36s %-6s %-8s [%s] %s (%s)\n",
			r.ID, string(r.Category), r.Info.Severity, string(r.Trust), r.Info.Name, strings.Join(r.Info.Tags, ","))
	}
	fmt.Printf("\n%d template(s) loaded.\n", len(filtered))
	return nil
}

func printListJSON(items []rules.LoadedRule, jsonl bool) error {
	out := make([]templateListJSON, 0, len(items))
	for _, r := range items {
		out = append(out, templateListJSON{
			ID:       r.ID,
			Category: string(r.Category),
			Severity: string(r.Info.Severity),
			Fixable:  !r.Fix.IsZero(),
			Trust:    string(r.Trust),
			Name:     r.Info.Name,
			Author:   r.Info.Author,
			Tags:     r.Info.Tags,
			Source:   r.Source,
		})
	}
	enc := json.NewEncoder(os.Stdout)
	if jsonl {
		for _, item := range out {
			if err := enc.Encode(item); err != nil {
				return err
			}
		}
		return nil
	}
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
