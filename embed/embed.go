package embedfs

import "embed"

//go:embed workspaces/*.yaml rules/*.yaml env.example
var FS embed.FS
