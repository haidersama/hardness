// Package templates embeds hardness's built-in hardening templates so the
// compiled binary works standalone without requiring external template files.
package templates

import "embed"

// FS holds the built-in YAML templates under audit/ and fix/.
//
//go:embed audit fix VERSION
var FS embed.FS
