package update

import (
	"strconv"
	"strings"
)

// TagPrefix marks agent releases in this monorepo (relayd or iOS tags are
// ignored). It also matches Go's tag convention for the agent/ submodule.
const TagPrefix = "agent/v"

// Version is a semantic version (major.minor.patch[-prerelease]); build
// metadata is not used in release tags.
type Version struct {
	Major, Minor, Patch int
	Pre                 []string
}

func (v Version) String() string {
	s := strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor) + "." + strconv.Itoa(v.Patch)
	if len(v.Pre) > 0 {
		s += "-" + strings.Join(v.Pre, ".")
	}
	return s
}

// Prerelease reports whether v has a prerelease part.
func (v Version) Prerelease() bool { return len(v.Pre) > 0 }

// ParseVersion accepts "agent/v1.2.3", "v1.2.3" or "1.2.3", each with an
// optional "-prerelease" part.
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimPrefix(s, "agent/")
	s = strings.TrimPrefix(s, "v")
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	var n [3]int
	for i, p := range parts {
		if !numeric(p) || (len(p) > 1 && p[0] == '0') {
			return Version{}, false
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return Version{}, false
		}
		n[i] = v
	}
	v := Version{Major: n[0], Minor: n[1], Patch: n[2]}
	if hasPre {
		ids := strings.Split(pre, ".")
		for _, id := range ids {
			if id == "" || !validIdent(id) {
				return Version{}, false
			}
		}
		v.Pre = ids
	}
	return v, true
}

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func validIdent(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-') {
			return false
		}
	}
	return true
}

// Compare returns -1, 0 or 1 following semver precedence.
func Compare(a, b Version) int {
	for _, d := range [3][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if d[0] != d[1] {
			return cmpInt(d[0], d[1])
		}
	}
	switch {
	case len(a.Pre) == 0 && len(b.Pre) == 0:
		return 0
	case len(a.Pre) == 0:
		return 1
	case len(b.Pre) == 0:
		return -1
	}
	for i := 0; i < len(a.Pre) && i < len(b.Pre); i++ {
		x, y := a.Pre[i], b.Pre[i]
		xn, yn := numeric(x), numeric(y)
		switch {
		case xn && yn:
			xi, _ := strconv.Atoi(x)
			yi, _ := strconv.Atoi(y)
			if xi != yi {
				return cmpInt(xi, yi)
			}
		case xn:
			return -1
		case yn:
			return 1
		case x != y:
			return strings.Compare(x, y)
		}
	}
	return cmpInt(len(a.Pre), len(b.Pre))
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
