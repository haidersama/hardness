// hardness is a CLI tool for auditing and fixing common Linux server
// hardening gaps. See `hardness help` for usage.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/haidersama/hardness/cmd"
)

// version is set at build time with -ldflags "-X main.version=..." (release
// builds and packages). When it is empty, resolveVersion falls back to the
// module version Go records for `go install ...@vX.Y.Z` builds.
var version = ""

// resolveVersion picks the version to report: the build-time value, else the
// module version from the Go build info, else a development marker.
func resolveVersion(ldflagsVersion string, info *debug.BuildInfo) string {
	if v := strings.TrimSpace(ldflagsVersion); v != "" {
		return strings.TrimPrefix(v, "v")
	}
	if info != nil {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return strings.TrimPrefix(v, "v")
		}
	}
	return "0.0.0-dev"
}

func main() {
	info, _ := debug.ReadBuildInfo()
	cmd.SetVersion(resolveVersion(version, info))
	if len(os.Args) < 2 {
		cmd.Help()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "audit":
		err = cmd.Audit(args)
	case "fix":
		err = cmd.Fix(args)
	case "rollback":
		err = cmd.Rollback(args)
	case "list":
		err = cmd.List(args)
	case "lint":
		err = cmd.Lint(args)
	case "validate":
		err = cmd.Validate(args)
	case "banner":
		err = cmd.Banner(args)
	case "update-templates":
		err = cmd.UpdateTemplates(args)
	case "bug-report":
		err = cmd.BugReport(args)
	case "version", "-v", "--version":
		err = cmd.Version(args)
	case "help", "-h", "--help":
		cmd.Help()
	default:
		fmt.Fprintf(os.Stderr, "hardness: unknown command %q\n\n", sub)
		cmd.PrintUsage(os.Stderr)
		os.Exit(1)
	}

	if err != nil {
		var exitErr cmd.ExitError
		if errors.As(err, &exitErr) {
			if exitErr.Err != nil {
				fmt.Fprintf(os.Stderr, "hardness: %v\n", exitErr.Err)
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintf(os.Stderr, "hardness: %v\n", err)
		os.Exit(1)
	}
}
