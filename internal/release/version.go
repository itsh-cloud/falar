// Package release finds and downloads falar's published releases.
package release

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
)

// Version is a released version. Prereleases have none.
type Version struct{ Major, Minor, Patch int }

var versionForm = regexp.MustCompile(`\Av(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z`)

// Parse reads a version such as v0.4.0 and nothing looser.
func Parse(s string) (Version, bool) {
	m := versionForm.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	var n [3]int
	for i := range n {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	return Version{n[0], n[1], n[2]}, true
}

func (v Version) String() string { return fmt.Sprintf("v%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Newer reports whether v is a later version than w.
func (v Version) Newer(w Version) bool {
	return cmp.Or(cmp.Compare(v.Major, w.Major), cmp.Compare(v.Minor, w.Minor), cmp.Compare(v.Patch, w.Patch)) > 0
}
