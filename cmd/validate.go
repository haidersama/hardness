package cmd

// Validate is kept as an alias for Lint for backward compatibility.
func Validate(args []string) error {
	return runLint("validate", args)
}
