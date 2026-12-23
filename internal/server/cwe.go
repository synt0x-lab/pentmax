package server

import (
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/api/internalapi"
	"github.com/synt0x-lab/pentmax/internal/cwe"
)

// listCWE answers the pinned CWE List for the picker. It is public data and
// part of the binary, so there is nothing to audit.
func listCWE(w http.ResponseWriter, _ *http.Request) {
	all := cwe.All()
	out := internalapi.CWEList{Version: cwe.Version(), Items: make([]internalapi.CWEListItem, 0, len(all))}
	for _, e := range all {
		it := internalapi.CWEListItem{Id: e.ID, Name: e.Name, Warnings: nonNil(e.Warnings)}
		if len(e.Terms) > 0 {
			it.Terms = &e.Terms
		}
		out.Items = append(out.Items, it)
	}
	writeJSON(w, http.StatusOK, out)
}

// apiCWE describes a CWE, nil without one.
func apiCWE(e *cwe.Entry) *internalapi.CWE {
	if e == nil {
		return nil
	}
	return &internalapi.CWE{Id: e.ID, Name: e.Name, Warnings: nonNil(e.Warnings)}
}
