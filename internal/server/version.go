package server

import (
	"net/http"
	"regexp"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/buildinfo"
)

// repositoryURL is where the source code of Pentmax is published (the
// source offer of the AGPL).
const repositoryURL = "https://github.com/synt0x-lab/pentmax"

var (
	// releaseTag is a release tag as the release workflow builds it
	// (scripts/releasenotes).
	releaseTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)
	// pseudoVersion is a Go module pseudo-version (v0.0.0-20261209123456-abcdef123456),
	// which names no tag.
	pseudoVersion = regexp.MustCompile(`[.-][0-9]{14}-[0-9a-f]{12}$`)
	commitHash    = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// GetSystemVersion implements GET /system/version for every internal user
// with a full session. Nothing is stored or audited.
func (a *internalAPI) GetSystemVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, systemVersion(buildinfo.Get()))
}

func systemVersion(info buildinfo.Info) internalapi.SystemVersion {
	out := internalapi.SystemVersion{
		Version:   info.Version,
		Modified:  info.Modified,
		GoVersion: info.GoVersion,
		SourceUrl: sourceURL(info),
	}
	if info.Revision != "" {
		rev := info.Revision
		out.Revision = &rev
	}
	return out
}

// sourceURL links the source of the running build: the release tag, else
// the commit, else the repository. A build with uncommitted changes has no
// published source of its own and links the repository.
func sourceURL(info buildinfo.Info) string {
	switch {
	case info.Modified:
		return repositoryURL
	case releaseTag.MatchString(info.Version) && !pseudoVersion.MatchString(info.Version):
		return repositoryURL + "/tree/" + info.Version
	case commitHash.MatchString(info.Revision):
		return repositoryURL + "/tree/" + info.Revision
	default:
		return repositoryURL
	}
}
