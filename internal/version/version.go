package version

// Injected at build time via -ldflags, e.g.
//
//	-X shortlink/internal/version.Commit=$(git rev-parse --short HEAD)
//	-X shortlink/internal/version.BuiltAt=$(date -u +%Y-%m-%dT%H:%M:%SZ)
var (
	Commit  = "dev"
	BuiltAt = ""
)
