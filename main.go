// hardness is a CLI tool for auditing and fixing common Linux server
// hardening gaps. See `hardness help` for usage.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/haidersama/hardness/cmd"
)

// version defaults to the current beta series and can be overridden at build time
// with -ldflags "-X main.version=...".
var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		cmd.PrintUsage(os.Stdout)
		os.Exit(1)
	}

	cmd.SetVersion(version)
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
	case "version", "-v", "--version":
		err = cmd.Version(args)
	case "help", "-h", "--help":
		cmd.PrintUsage(os.Stdout)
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
