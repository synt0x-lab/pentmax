// Package web embeds the production build of the single-page applications.
// The build is produced by `task web:build` (Vite) into
// web/dist before `go build`; without it, only the committed placeholder is
// embedded and the server answers SPA routes with 503.
package web

import (
	"embed"
	"io/fs"
)

// dist contains the Vite output. "all:" keeps the placeholder dotfile so the
// pattern always matches, even before the first frontend build.
//
//go:embed all:dist
var dist embed.FS

// Entry points of the two applications (separate bundles).
const (
	AppIndex    = "index.html"
	PortalIndex = "portal/index.html"
)

// Dist returns the embedded build rooted at web/dist.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // unreachable: "dist" is a valid, embedded path
	}
	return sub
}

// Built reports whether fsys contains both application entry points.
func Built(fsys fs.FS) bool {
	for _, name := range []string{AppIndex, PortalIndex} {
		if st, err := fs.Stat(fsys, name); err != nil || st.IsDir() {
			return false
		}
	}
	return true
}
