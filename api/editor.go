// Package api embeds the public TypeScript declarations for offline editor setup.
package api

import _ "embed"

//go:embed ts/af.d.ts
var PreludeTypes string

//go:embed ts/standard_loops.d.ts
var LoopTypes string

//go:embed ts/standard_tools.d.ts
var ToolTypes string
