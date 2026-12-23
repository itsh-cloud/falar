package release

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	releasesURL = "https://github.com/itsh-cloud/falar/releases"

	lookTimeout     = 10 * time.Second
	downloadTimeout = 15 * time.Minute

	maxSums     = 1 << 20
	maxAsset    = 100 << 20
	maxRedirect = 10
)

// Source is where falar's releases are published. Its errors are texts of
// this package: what a server answers never becomes part of one.
type Source struct {
	// Base is the address of the releases and Transport what requests go
	// through. Only tests set others than GitHub's.
	Base      string
	Transport http.RoundTripper
}

// GitHub is the source of the published releases.
func GitHub() *Source {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableCompression = true // the limits count what is sent
	t.DisableKeepAlives = true  // net/http prints what a server sends on an idle connection
	return &Source{Base: releasesURL, Transport: t}
}

var (
	errNotHTTPS  = errors.New("GitHub redirected to an address that is not https")
	errRedirects = errors.New("GitHub redirected too often")
	errNoLatest  = errors.New("GitHub did not name a latest release of falar")
	errTooLarge  = errors.New("the download is larger than a falar release")
)

// Latest is the version of the latest release that is not a prerelease. The
// redirect names it, so nothing else is fetched.
func (s *Source) Latest(ctx context.Context) (Version, error) {
	ctx, cancel := context.WithTimeout(ctx, lookTimeout)
	defer cancel()
	resp, err := s.get(ctx, s.Base+"/latest", func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse })
	if err != nil {
		return Version{}, err
	}
	_ = resp.Body.Close()
	if to := resp.Header.Values("Location"); resp.StatusCode/100 == 3 && len(to) == 1 {
		if tag, ok := strings.CutPrefix(to[0], s.Base+"/tag/"); ok {
			if v, ok := Parse(tag); ok {
				return v, nil
			}
		}
	}
	return Version{}, errNoLatest
}

// Download writes the falar program of v for the platform to w and checks
// it against the checksums of that release. After an error, what w got is
// not to be used.
func (s *Source) Download(ctx context.Context, v Version, goos, goarch string, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	base, asset := s.Base+"/download/"+v.String()+"/", "falar-"+goos+"-"+goarch
	var sums strings.Builder
	if err := s.fetch(ctx, base+"SHA256SUMS", maxSums, &sums); err != nil {
		return fmt.Errorf("SHA256SUMS of falar %s: %w", v, err)
	}
	want, ok := sumOf(sums.String(), asset)
	if !ok {
		return fmt.Errorf("SHA256SUMS of falar %s has no single valid entry for %s", v, asset)
	}
	h := sha256.New()
	if err := s.fetch(ctx, base+asset, maxAsset, io.MultiWriter(h, w)); err != nil {
		return fmt.Errorf("%s of falar %s: %w", asset, v, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return fmt.Errorf("%s of falar %s does not match its checksum", asset, v)
	}
	return nil
}

var sumForm = regexp.MustCompile(`\A[0-9a-f]{64}\z`)

// sumOf is the checksum of asset in sums, unless it has none, several or an
// invalid one.
func sumOf(sums, asset string) (string, bool) {
	sum, n := "", 0
	for line := range strings.Lines(sums) {
		if f := strings.Fields(line); len(f) >= 2 && f[1] == asset {
			sum = f[0]
			n++
		}
	}
	return sum, n == 1 && sumForm.MatchString(sum)
}

// fetch writes the file at url to w, unless it is larger than limit.
func (s *Source) fetch(ctx context.Context, url string, limit int64, w io.Writer) error {
	resp, err := s.get(ctx, url, func(req *http.Request, via []*http.Request) error {
		switch {
		case req.URL.Scheme != "https":
			return errNotHTTPS
		case len(via) >= maxRedirect:
			return errRedirects
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub answered with status %d", resp.StatusCode)
	}
	var writing error
	n, err := io.Copy(writerFunc(func(b []byte) (int, error) {
		n, err := w.Write(b)
		writing = err
		return n, err
	}), io.LimitReader(resp.Body, limit+1))
	switch {
	case writing != nil:
		return writing
	case err != nil:
		return netErr(ctx, err)
	case n > limit:
		return errTooLarge
	}
	return nil
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

func (s *Source) get(ctx context.Context, url string, redirect func(*http.Request, []*http.Request) error) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "falar")
	resp, err := (&http.Client{Transport: s.Transport, CheckRedirect: redirect}).Do(req)
	if err != nil {
		return nil, netErr(ctx, err)
	}
	return resp, nil
}

// netErr says what kind of failure err is, in fixed words.
func netErr(ctx context.Context, err error) error {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errNotHTTPS):
		return errNotHTTPS
	case errors.Is(err, errRedirects):
		return errRedirects
	case errors.Is(ctx.Err(), context.Canceled):
		return context.Canceled
	case ctx.Err() != nil:
		return errors.New("GitHub did not answer in time")
	case errors.As(err, &dns):
		return errors.New("the address of GitHub could not be looked up")
	case errors.As(err, &cert):
		return errors.New("the certificate of GitHub could not be verified")
	}
	return errors.New("the connection to GitHub failed")
}
