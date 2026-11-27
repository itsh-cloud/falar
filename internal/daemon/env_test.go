package daemon

import (
	"slices"
	"testing"
)

func TestAllowedEnv(t *testing.T) {
	keep := []string{
		"HOME=/home/x", "PATH=/usr/bin:/bin", "XDG_RUNTIME_DIR=/run/user/1000", "XDG_DATA_HOME=/home/x/.local/share",
		"FALAR_TRANSPORT=poll", "HTTP_PROXY=http://p:3128", "https_proxy=http://p:3128", "NO_PROXY=localhost",
		"no_proxy=localhost", "LC_ALL=C.UTF-8", "LANG=C.UTF-8", "SSL_CERT_FILE=/etc/ssl/cert.pem",
	}
	drop := []string{
		"CLAUDE_CODE_MESSAGING_TOKEN=secret", "CLAUDE_CODE_MESSAGING_SOCKET=/tmp/s", "CLAUDE_CODE_SESSION_ID=abc",
		"CLAUDE_ENV_FILE=/tmp/env", "ANTHROPIC_API_KEY=sk-x", "Http_Proxy=http://p:3128", "XDG", "HOMEX=1",
	}
	var in []string
	for i := range max(len(keep), len(drop)) {
		if i < len(drop) {
			in = append(in, drop[i])
		}
		if i < len(keep) {
			in = append(in, keep[i])
		}
	}
	if got := AllowedEnv(in); !slices.Equal(got, keep) {
		t.Fatalf("AllowedEnv = %q, want %q", got, keep)
	}
}
