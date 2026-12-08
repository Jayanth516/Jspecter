// Package buildinfo carries version metadata, set at build time:
//
//	go build -ldflags "-X github.com/jspecter/jspecter/internal/buildinfo.Version=1.0.0 \
//	                   -X github.com/jspecter/jspecter/internal/buildinfo.Commit=$(git rev-parse --short HEAD)"
package buildinfo

var (
	// Version is overridden via -ldflags on release builds.
	Version = "0.1.0-dev"
	Commit  = "none"
	Date    = "unknown"
)

// Short returns "vX.Y.Z" for banners and the version line.
func Short() string { return "v" + Version }
