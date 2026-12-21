package server

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/synt0x-lab/pentmax/internal/policy"
)

// Route describes a registered route and its authorization policy.
type Route struct {
	Pattern string
	Policy  string
}

// Router is the only component that registers handlers on the ServeMux.
// Every route must declare a policy; the policy is enforced
// before the handler runs.
//
// Requests matching no route receive a JSON 404. Because a catch-all is
// registered for "/", ServeMux never produces its plain-text 404/405
// responses.
type Router struct {
	mux      *http.ServeMux
	routes   []Route
	fallback http.Handler
	// observe, when set (tests only, before serving), is told every policy
	// decision with the route that made it. The authorization matrix test
	// uses it to tell a policy denial from a handler's own 401/404.
	observe func(route string, d policy.Decision)
}

// patternFallback is how the fallback appears in Routes().
const patternFallback = "/ (fallback)"

// NewRouter returns a router whose fallback answers 404 problem responses.
func NewRouter() *Router {
	rt := &Router{
		mux: http.NewServeMux(),
		// The default fallback serves no content and needs no policy.
		fallback: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeProblem(w, r, http.StatusNotFound, "")
		}),
	}
	// Registered without a method so that it never conflicts with
	// method-less subtree patterns such as "/api/internal/".
	rt.mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordRoute(r)
		rt.fallback.ServeHTTP(w, r)
	}))
	return rt
}

// HandleFallback replaces the fallback for requests matching no route. A
// fallback that serves content is a route like any other: it must declare a
// policy and is listed by Routes. It panics on a nil policy or handler and if
// a fallback was already set.
func (rt *Router) HandleFallback(p policy.Policy, h http.Handler) {
	if p == nil || h == nil {
		panic("server: fallback registered without a policy or handler")
	}
	if slices.ContainsFunc(rt.routes, func(r Route) bool { return r.Pattern == patternFallback }) {
		panic("server: fallback registered twice")
	}
	rt.fallback = rt.enforce(patternFallback, p, h)
	rt.routes = append(rt.routes, Route{Pattern: patternFallback, Policy: p.Name()})
}

// Handle registers h for pattern under policy p. It panics on a nil policy
// or handler and on conflicting patterns, so mistakes fail at startup.
func (rt *Router) Handle(pattern string, p policy.Policy, h http.Handler) {
	if p == nil {
		panic(fmt.Sprintf("server: route %q registered without a policy", pattern))
	}
	if h == nil {
		panic(fmt.Sprintf("server: route %q registered without a handler", pattern))
	}
	rt.mux.Handle(pattern, rt.enforce(pattern, p, h))
	rt.routes = append(rt.routes, Route{Pattern: pattern, Policy: p.Name()})
}

// Routes returns the registered routes (excluding the default 404
// fallback).
func (rt *Router) Routes() []Route {
	return slices.Clone(rt.routes)
}

// ServeHTTP implements http.Handler.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt.mux.ServeHTTP(w, r)
}

// enforce wraps h so that it runs only when p allows the request.
func (rt *Router) enforce(route string, p policy.Policy, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordRoute(r)
		d := p.Decide(r)
		if rt.observe != nil {
			rt.observe(route, d)
		}
		switch d {
		case policy.Allow:
			h.ServeHTTP(w, r)
		case policy.Unauthenticated:
			writeProblem(w, r, http.StatusUnauthorized, "Authentication required.")
		case policy.Deny:
			writeProblem(w, r, http.StatusNotFound, "")
		default: // unknown decisions fail closed
			writeProblem(w, r, http.StatusNotFound, "")
		}
	})
}
