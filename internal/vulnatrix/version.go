package vulnatrix

import (
	"cmp"
	"regexp"
	"strings"
)

// maxVersion bounds a version in characters.
const maxVersion = 64

// versionPattern is Semantic Versioning 2.0 without build metadata and with
// at most nine digits per number. It admits letters, digits, dots and hyphens
// only: the version becomes part of a command that an admin pastes into a
// terminal, so this check must not depend on the uploaded schema.
var versionPattern = regexp.MustCompile(
	`\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})` +
		`(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?\z`)

// ValidVersion reports whether v is a version a release can have.
func ValidVersion(v string) bool {
	return len(v) <= maxVersion && versionPattern.MatchString(v)
}

// CompareVersions orders two valid versions by the precedence rules of
// Semantic Versioning: negative when a is older than b, 0 when they are equal.
func CompareVersions(a, b string) int {
	ma, mb := versionPattern.FindStringSubmatch(a), versionPattern.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return strings.Compare(a, b) // not reached for stored or parsed versions
	}
	for i := 1; i <= 3; i++ {
		if c := compareNumbers(ma[i], mb[i]); c != 0 {
			return c
		}
	}
	pa, pb := ma[4], mb[4]
	switch {
	case pa == pb:
		return 0
	case pa == "": // a release is newer than its pre-releases
		return 1
	case pb == "":
		return -1
	}
	ia, ib := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := range min(len(ia), len(ib)) {
		na, nb := isNumber(ia[i]), isNumber(ib[i])
		var c int
		switch {
		case na && nb:
			c = compareNumbers(ia[i], ib[i])
		case na:
			c = -1 // numbers come before words
		case nb:
			c = 1
		default:
			c = strings.Compare(ia[i], ib[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(ia), len(ib))
}

// compareNumbers compares decimal numbers without leading zeros.
func compareNumbers(a, b string) int {
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func isNumber(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) < 0
}
