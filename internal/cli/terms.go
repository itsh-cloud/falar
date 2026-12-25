package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"falar.dev/falar/internal/relay"
	"falar.dev/falar/protocol/api"
)

var (
	errTermsConfig     = errors.New("the relay's terms settings are invalid")
	errTermsDeclined   = errors.New("the terms were not accepted; nothing was changed")
	errTermsNoTerminal = errors.New("accepting the terms needs a terminal; run falar login in one")

	termsVersion = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
)

// limitsDeclined answers a no to the question on the limits at a login.
const limitsDeclined = `Nothing was created. You can run "falar login" again at any time.`

// The terms text is fetched with a client of its own: the CLI's client
// follows redirects and waits two minutes. Tests replace both.
var (
	termsTimeout   = 30 * time.Second
	termsTransport http.RoundTripper
)

const (
	maxTermsText = 256 << 10
	maxTermsBy   = 200
)

// relayConfig reads and checks the settings of the relay at relayURL, over a
// client without a login, which it returns too.
func (c *CLI) relayConfig(ctx context.Context, relayURL string) (*relay.Client, api.Config, error) {
	anon, err := relay.New(relayURL, "", c.HTTP)
	if err != nil {
		return nil, api.Config{}, err
	}
	cfg, err := anon.Config(ctx)
	if err != nil {
		return nil, api.Config{}, err
	}
	return anon, cfg, checkTermsConfig(cfg)
}

// checkTermsConfig refuses terms and privacy settings that would put
// something other than a plain https link or a short operator name on the
// user's terminal.
func checkTermsConfig(cfg api.Config) error {
	if cfg.PrivacyURL != "" && !plainHTTPS(cfg.PrivacyURL) {
		return errTermsConfig
	}
	if cfg.TermsVersion == "" {
		return nil
	}
	if !termsVersion.MatchString(cfg.TermsVersion) || !plainHTTPS(cfg.TermsURL) ||
		!strings.HasSuffix(cfg.TermsURL, "/"+cfg.TermsVersion) || !validTermsBy(cfg.TermsBy) || strings.TrimSpace(cfg.BetaLimits) == "" {
		return errTermsConfig
	}
	return nil
}

// termsAgreed confirms the terms the user accepted.
func termsAgreed(cfg api.Config) string {
	return fmt.Sprintf("You agreed to the terms, version %s: %s", escape(cfg.TermsVersion), escape(cfg.TermsURL))
}

func plainHTTPS(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && !strings.ContainsAny(s, "?#")
}

func validTermsBy(s string) bool {
	return s != "" && len(s) <= maxTermsBy && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// askTerms asks on t whether the user accepts the limits of cfg and,
// after a yes, whether they agree to its terms. The limits question is a
// separate step with its own answer; a no to it is answered on t with
// declined and ends the command with errShown. Only y answers yes; the
// answer t prints the terms. Input typed before each question is dropped,
// so nothing typed ahead answers it.
func (c *CLI) askTerms(ctx context.Context, t terminal, cfg api.Config, declined string) (bool, error) {
	st := termStyles(t)
	for _, line := range strings.Split(strings.TrimSuffix(cfg.BetaLimits, "\n"), "\n") {
		t.Printf("%s\n", escape(strings.TrimSuffix(line, "\r")))
	}
	accepted, err := confirmOn(ctx, t, "Do you accept these limits?")
	if err != nil {
		return false, err
	}
	if !accepted {
		t.Printf("%s\n", st.warn(declined))
		return false, errShown
	}
	t.Printf("To continue you need to agree to the terms, version %s:\n  %s\n"+
		"  %s\n"+
		"  Consumers have a 14-day right of withdrawal, explained in their section on the right of withdrawal. To withdraw online: falar withdraw\n"+
		"  A copy of the terms is mailed to your account's address.\n"+
		"Type t to read the terms here.\n", st.hi(escape(cfg.TermsVersion)), st.link(escape(cfg.TermsURL)),
		st.dim("(German original and English translation; you can save or print them there)"))
	for {
		answer, err := askLine(ctx, t, st.ask("Do you agree to the terms?")+" [y/N/t] ")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(answer) {
		case "y":
			return true, nil
		case "t":
			lines, err := fetchTermsText(ctx, cfg.TermsURL+".txt")
			if err != nil {
				t.Printf("%s\n", st.warn(fmt.Sprintf("The terms could not be loaded here (%s); read them at %s", escape(err.Error()), escape(cfg.TermsURL))))
				continue
			}
			for _, line := range lines {
				t.Printf("%s\n", escape(line))
			}
		default:
			return false, nil
		}
	}
}

// fetchTermsText fetches the plain-text terms at u and splits them into
// lines. It follows no redirect and refuses anything but a 200 answer of
// at most maxTermsText bytes.
func fetchTermsText(ctx context.Context, u string) ([]string, error) {
	hc := &http.Client{
		Transport: termsTransport,
		Timeout:   termsTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the terms page redirects")
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the terms page answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxTermsText+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxTermsText {
		return nil, errors.New("the terms text is too long")
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines, nil
}
