// Package update fetches signed silo-agent releases from GitHub and swaps
// the installed binaries (one on Linux and macOS, silo-agent.exe and
// silo-agentw.exe on Windows). Homebrew and winget installs are upgraded by
// their package manager instead; see cmd/silo-agent/cmd_update.go.
//
// Trust chain: the release's checksums.txt must carry an ed25519 signature
// (checksums.txt.sig) from a key compiled into this binary (keys.go), and the
// archive must match its line in checksums.txt. A compromised GitHub account
// or release page alone cannot ship an update; the signing key lives only in
// the CI `release` environment.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultAPI is the GitHub API base of the release repository.
const DefaultAPI = "https://api.github.com/repos/leros1337/silo"

const (
	maxArchive   = 64 << 20
	maxBinary    = 128 << 20
	maxChecksums = 64 << 10
	maxSig       = 1 << 10
	maxAPI       = 4 << 20
)

// Client talks to the GitHub releases API.
type Client struct {
	API       string // e.g. DefaultAPI
	HTTP      *http.Client
	Keys      []ed25519.PublicKey
	UserAgent string
}

// TrustedKeys returns the release keys compiled into this binary.
func TrustedKeys() ([]ed25519.PublicKey, error) { return ParsePublicKeys(releaseKeys) }

// NewClient returns a client for DefaultAPI trusting the built-in keys.
func NewClient(userAgent string) (*Client, error) {
	keys, err := TrustedKeys()
	if err != nil {
		return nil, err
	}
	return &Client{API: DefaultAPI, HTTP: newHTTPClient(), Keys: keys, UserAgent: userAgent}, nil
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("update: refusing redirect to non-https %s", req.URL.Redacted())
			}
			if len(via) >= 5 {
				return errors.New("update: too many redirects")
			}
			return nil
		},
	}
}

// Release is one agent release.
type Release struct {
	Tag     string
	Version Version
	URL     string // release page
	assets  []ghAsset
}

type ghAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}

type ghRelease struct {
	TagName    string    `json:"tag_name"`
	HTMLURL    string    `json:"html_url"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Assets     []ghAsset `json:"assets"`
}

// AssetName is the archive name for one platform.
func AssetName(v Version, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("silo-agent_%s_%s_%s%s", v, goos, goarch, ext)
}

func (c *Client) get(ctx context.Context, rawURL string, limit int64, accept string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("update: refusing non-https URL %s", u.Redacted())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	hc := c.HTTP
	if hc == nil {
		hc = newHTTPClient()
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update: GET %s: %s", u.Redacted(), resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("update: GET %s: %w", u.Redacted(), err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("update: GET %s: response over %d bytes", u.Redacted(), limit)
	}
	return b, nil
}

func (c *Client) list(ctx context.Context) ([]ghRelease, error) {
	b, err := c.get(ctx, c.API+"/releases?per_page=100", maxAPI, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var rels []ghRelease
	if err := json.Unmarshal(b, &rels); err != nil {
		return nil, fmt.Errorf("update: releases: %w", err)
	}
	return rels, nil
}

func toRelease(r ghRelease) Release {
	v, _ := ParseVersion(r.TagName)
	return Release{Tag: r.TagName, Version: v, URL: r.HTMLURL, assets: r.Assets}
}

func selectLatest(rels []ghRelease, pre bool) (ghRelease, error) {
	var best ghRelease
	var bestV Version
	found := false
	for _, r := range rels {
		if r.Draft || (r.Prerelease && !pre) || !strings.HasPrefix(r.TagName, TagPrefix) {
			continue
		}
		v, ok := ParseVersion(r.TagName)
		if !ok || (v.Prerelease() && !pre) {
			continue
		}
		if !found || Compare(v, bestV) > 0 {
			best, bestV, found = r, v, true
		}
	}
	if !found {
		return ghRelease{}, errors.New("update: no silo-agent release found")
	}
	return best, nil
}

// Latest returns the newest agent release (prereleases only with pre).
func (c *Client) Latest(ctx context.Context, pre bool) (Release, error) {
	rels, err := c.list(ctx)
	if err != nil {
		return Release{}, err
	}
	r, err := selectLatest(rels, pre)
	if err != nil {
		return Release{}, err
	}
	return toRelease(r), nil
}

// ByTag returns the release for a version ("1.2.3", "v1.2.3" or
// "agent/v1.2.3").
func (c *Client) ByTag(ctx context.Context, version string) (Release, error) {
	want, ok := ParseVersion(version)
	if !ok {
		return Release{}, fmt.Errorf("update: %q is not a version", version)
	}
	rels, err := c.list(ctx)
	if err != nil {
		return Release{}, err
	}
	for _, r := range rels {
		if r.Draft || !strings.HasPrefix(r.TagName, TagPrefix) {
			continue
		}
		if v, ok := ParseVersion(r.TagName); ok && Compare(v, want) == 0 {
			return toRelease(r), nil
		}
	}
	return Release{}, fmt.Errorf("update: no release %s%s", TagPrefix, want)
}

func (r Release) asset(name string) (string, bool) {
	for _, a := range r.assets {
		if a.Name == name {
			return a.URL, true
		}
	}
	return "", false
}

// Binary is one executable from a release archive.
type Binary struct {
	Name string
	Data []byte
}

// BinaryNames lists the executables a goos archive carries. The first is the
// console binary, which answers `version`.
func BinaryNames(goos string) []string {
	if goos == "windows" {
		return []string{"silo-agent.exe", "silo-agentw.exe"}
	}
	return []string{"silo-agent"}
}

// Payload is what a release archive carries for one platform.
type Payload struct {
	Binaries []Binary // named by BinaryNames(goos), in that order
	App      []File   // AppBundle's files (macOS); nil when the archive has none
}

// Fetch downloads the archive for goos/goarch, checks the signed checksums
// and returns the binaries named by BinaryNames(goos), in that order.
func (c *Client) Fetch(ctx context.Context, r Release, goos, goarch string) ([]Binary, error) {
	p, err := c.FetchPayload(ctx, r, goos, goarch)
	return p.Binaries, err
}

// FetchPayload is Fetch that also returns the macOS notification helper.
func (c *Client) FetchPayload(ctx context.Context, r Release, goos, goarch string) (Payload, error) {
	arc, err := c.fetchArchive(ctx, r, goos, goarch)
	if err != nil {
		return Payload{}, err
	}
	names := BinaryNames(goos)
	if strings.HasSuffix(AssetName(r.Version, goos, goarch), ".zip") {
		files, err := ExtractZip(arc, names, maxBinary)
		if err != nil {
			return Payload{}, err
		}
		bins := make([]Binary, 0, len(names))
		for _, n := range names {
			bins = append(bins, Binary{Name: n, Data: files[n]})
		}
		return Payload{Binaries: bins}, nil
	}
	b, err := ExtractBinary(arc, names[0], maxBinary)
	if err != nil {
		return Payload{}, err
	}
	p := Payload{Binaries: []Binary{{Name: names[0], Data: b}}}
	if goos == "darwin" {
		if p.App, err = ExtractDir(arc, AppBundle, maxApp); err != nil {
			return Payload{}, err
		}
	}
	return p, nil
}

// fetchArchive downloads the archive for goos/goarch and returns it once the
// signed checksums vouch for it.
func (c *Client) fetchArchive(ctx context.Context, r Release, goos, goarch string) ([]byte, error) {
	if len(c.Keys) == 0 {
		return nil, ErrNoKeys
	}
	name := AssetName(r.Version, goos, goarch)
	arcURL, ok := r.asset(name)
	if !ok {
		return nil, fmt.Errorf("update: release %s has no %s build (%s)", r.Tag, goos+"/"+goarch, name)
	}
	sumURL, ok1 := r.asset("checksums.txt")
	sigURL, ok2 := r.asset("checksums.txt.sig")
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("update: release %s is not signed (no checksums.txt / checksums.txt.sig)", r.Tag)
	}
	sums, err := c.get(ctx, sumURL, maxChecksums, "")
	if err != nil {
		return nil, err
	}
	sig, err := c.get(ctx, sigURL, maxSig, "")
	if err != nil {
		return nil, err
	}
	if err := VerifySignature(sums, sig, c.Keys); err != nil {
		return nil, err
	}
	table, err := ParseChecksums(sums)
	if err != nil {
		return nil, err
	}
	want, ok := table[name]
	if !ok {
		return nil, fmt.Errorf("update: signed checksums do not list %s", name)
	}
	arc, err := c.get(ctx, arcURL, maxArchive, "")
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(arc)
	if hex.EncodeToString(got[:]) != want {
		return nil, fmt.Errorf("update: %s checksum mismatch (download corrupted or tampered with)", name)
	}
	return arc, nil
}
