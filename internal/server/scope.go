package server

import (
	"net/http"

	"github.com/synt0x-lab/pentmax/internal/policy"
)

// scopeOf returns the internal query scope of the caller. The
// route policy has already admitted the caller; a principal without a scope
// (which a correct policy never lets through) gets 404, like an object
// outside the scope.
func scopeOf(w http.ResponseWriter, r *http.Request) (policy.InternalScope, bool) {
	p, ok := current(r)
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "")
		return policy.InternalScope{}, false
	}
	sc, ok := policy.InternalScopeFor(p)
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "")
		return policy.InternalScope{}, false
	}
	return sc, true
}
