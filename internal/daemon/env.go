package daemon

import (
	"slices"
	"strings"
)

// envNames and envPrefixes are the variables AllowedEnv keeps. The daemon
// outlives the harness that started it, so nothing of the harness's own,
// such as its inbox token, may reach it or the commands it runs.
var (
	envNames = map[string]bool{
		"HOME": true, "USER": true, "LOGNAME": true, "PATH": true, "SHELL": true, "LANG": true, "TZ": true,
		"TMPDIR": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "no_proxy": true,
	}
	envPrefixes = []string{"LC_", "XDG_", "FALAR_"}
)

// AllowedEnv returns the entries of environ, in "NAME=value" form, that
// the daemon and the commands it runs may see, in their order.
func AllowedEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if envNames[name] || slices.ContainsFunc(envPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			out = append(out, kv)
		}
	}
	return out
}
