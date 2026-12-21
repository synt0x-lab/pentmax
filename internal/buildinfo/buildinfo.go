// Package buildinfo reports the version and source revision of the running
// binary.
//
// The release version is injected at link time:
//
//	go build -ldflags "-X github.com/synt0x-lab/pentmax/internal/buildinfo.version=v1.2.3"
//
// Without it, the version falls back to the module version recorded by the Go
// toolchain, and finally to "dev". The VCS revision always comes from the
// build information embedded by the Go toolchain.
package buildinfo

import (
	"runtime"
	"runtime/debug"
	"strings"
)

// version is set at link time via -ldflags -X. It must stay an uninitialized
// string variable for -X to take effect.
var version string

// revision may be set at link time (-X ...buildinfo.revision=<sha>) for builds
// without VCS metadata, such as the container build, whose context excludes.
// git. The toolchain's vcs.revision takes precedence when present.
var revision string

// DevVersion is reported when no release version is available.
const DevVersion = "dev"

// shortRevisionLen is the number of revision characters shown by String.
const shortRevisionLen = 12

// Info describes the running binary.
type Info struct {
	// Version is the release version, or DevVersion.
	Version string
	// Revision is the full VCS revision, empty if unknown.
	Revision string
	// Modified reports whether the working tree had uncommitted changes at
	// build time.
	Modified bool
	// GoVersion is the Go toolchain version used for the build.
	GoVersion string
}

// Get returns the build information of the running binary.
func Get() Info {
	bi, _ := debug.ReadBuildInfo() // bi is nil when unavailable
	info := fromBuildInfo(version, bi)
	if info.Revision == "" {
		info.Revision = strings.TrimSpace(revision)
	}
	return info
}

// fromBuildInfo derives Info from a link-time version and the toolchain's
// build information (which may be nil).
func fromBuildInfo(linkVersion string, bi *debug.BuildInfo) Info {
	info := Info{
		Version:   DevVersion,
		GoVersion: runtime.Version(),
	}

	if bi != nil {
		if bi.GoVersion != "" {
			info.GoVersion = bi.GoVersion
		}
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			info.Version = v
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				info.Revision = s.Value
			case "vcs.modified":
				info.Modified = s.Value == "true"
			}
		}
	}

	if v := strings.TrimSpace(linkVersion); v != "" {
		info.Version = v
	}

	return info
}

// String formats the information for humans, e.g.
// "v1.2.3 (rev 0123456789ab, modified, go1.27.3)".
func (i Info) String() string {
	parts := make([]string, 0, 3)
	if i.Revision != "" {
		rev := i.Revision
		if len(rev) > shortRevisionLen {
			rev = rev[:shortRevisionLen]
		}
		parts = append(parts, "rev "+rev)
	}
	if i.Modified {
		parts = append(parts, "modified")
	}
	parts = append(parts, i.GoVersion)

	return i.Version + " (" + strings.Join(parts, ", ") + ")"
}
