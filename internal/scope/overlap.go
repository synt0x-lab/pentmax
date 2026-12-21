package scope

import (
	"strings"

	"github.com/synt0x-lab/pentmax/internal/id"
)

// Warning codes of overlap detection. Warnings are computed on
// demand and never stored; they never block a change.
const (
	// WarnConflict: an in-scope item lies entirely within an out-of-scope
	// item, so it has no effect.
	WarnConflict = "conflict"
	// WarnExclusion: an out-of-scope item overlaps an in-scope item. This
	// is how exceptions are written ("the /24 except this host"), so it is
	// informational.
	WarnExclusion = "exclusion"
)

// Ref names a scope item: a stored one by ID, an imported row by its CSV
// line.
type Ref struct {
	ID  id.ID
	Row int
}

// Entry is a target with its scope flag, for Warnings.
type Entry struct {
	Ref     Ref
	Target  Target
	InScope bool
}

// Warning reports an overlap between an in-scope and an out-of-scope item.
type Warning struct {
	Code       string
	InScope    Ref
	OutOfScope Ref
}

// Warnings returns the overlaps between in-scope and out-of-scope entries,
// in the order of the entries. Overlaps are syntactic: names are not
// resolved, so a domain and an address never overlap.
func Warnings(entries []Entry) []Warning {
	var out []Warning
	for _, in := range entries {
		if !in.InScope || in.Target.kind == hostNone {
			continue
		}
		for _, ex := range entries {
			if ex.InScope || ex.Target.kind == hostNone {
				continue
			}
			switch {
			case ex.Target.covers(in.Target):
				out = append(out, Warning{Code: WarnConflict, InScope: in.Ref, OutOfScope: ex.Ref})
			case ex.Target.meets(in.Target):
				out = append(out, Warning{Code: WarnExclusion, InScope: in.Ref, OutOfScope: ex.Ref})
			}
		}
	}
	return out
}

// How a single target, e.g. a finding's affected asset, relates to a scope.
const (
	// CoverageIn: an in-scope item covers the target and no out-of-scope
	// item touches it.
	CoverageIn = "in_scope"
	// CoverageOut: an out-of-scope item covers or overlaps the target.
	CoverageOut = "out_of_scope"
	// CoverageNone: no scope item covers the target.
	CoverageNone = "not_in_scope"
)

// Coverage tells how t relates to the scope items. Exclusions win: a target
// that touches any out-of-scope item is out of scope, even when an in-scope
// item covers it. A target without ports is compared by host only, since an
// asset is usually named without its ports; free-text targets match items
// of the same type and value.
func Coverage(t Target, items []Entry) string {
	in := false
	for _, it := range items {
		var touches, covers bool
		switch {
		case t.kind == hostNone || it.Target.kind == hostNone:
			touches = t.Type == it.Target.Type && t.Value == it.Target.Value
			covers = touches
		case len(t.ports()) == 0:
			covers = it.Target.hostsCover(t)
			touches = covers || t.hostsCover(it.Target) || t.addrsMeet(it.Target)
		default:
			covers = it.Target.covers(t)
			touches = covers || it.Target.meets(t)
		}
		if !it.InScope && touches {
			return CoverageOut
		}
		in = in || (it.InScope && covers)
	}
	if in {
		return CoverageIn
	}
	return CoverageNone
}

// ports returns the ports a target is limited to: a URL's own port, or
// the Ports field.
func (t Target) ports() PortSet {
	if t.urlPort != nil {
		return t.urlPort
	}
	return t.Ports
}

// covers reports whether every host and port of o is within t.
func (t Target) covers(o Target) bool {
	return t.hostsCover(o) && t.ports().Covers(o.ports())
}

// meets reports whether t and o share a host and port.
func (t Target) meets(o Target) bool {
	return (t.hostsCover(o) || o.hostsCover(t) || t.addrsMeet(o)) && t.ports().Meets(o.ports())
}

func (t Target) hostsCover(o Target) bool {
	switch {
	case t.kind == hostAddr && o.kind == hostAddr:
		return t.lo.Is4() == o.lo.Is4() && !o.lo.Less(t.lo) && !t.hi.Less(o.hi)
	case t.kind == hostName && o.kind == hostName:
		if !t.wildcard {
			return !o.wildcard && o.name == t.name
		}
		// *.example.com covers names below example.com, not example.com.
		return (o.wildcard && o.name == t.name) || strings.HasSuffix(o.name, "."+t.name)
	default:
		return false
	}
}

// addrsMeet covers partial overlaps of address ranges; names overlap only
// by containment.
func (t Target) addrsMeet(o Target) bool {
	return t.kind == hostAddr && o.kind == hostAddr && t.lo.Is4() == o.lo.Is4() &&
		!o.hi.Less(t.lo) && !t.hi.Less(o.lo)
}
