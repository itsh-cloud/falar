package cli

import (
	"runtime/debug"
	"testing"
)

func TestBuildVersion(t *testing.T) {
	info := func(path, version string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Path: path, Version: version}}
	}
	for _, c := range []struct {
		name    string
		stamped string
		bi      *debug.BuildInfo
		ok      bool
		want    string
	}{
		{"stamped", "v0.1.0", info("falar.dev/falar", "v0.2.0"), true, "v0.1.0"},
		{"go install", "dev", info("falar.dev/falar", "v0.1.0"), true, "v0.1.0"},
		{"local build", "dev", info("falar.dev/falar", "(devel)"), true, "dev"},
		{"as a dependency", "dev", info("example.com/other", "v1.0.0"), true, "dev"},
		{"no build info", "dev", nil, false, "dev"},
	} {
		if got := buildVersion(c.stamped, c.bi, c.ok); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
