// Package update looks for newer releases of the plugin on GitHub and compares versions.
// It only depends on the standard library.
package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	okTTL    = 6 * time.Hour
	errorTTL = 30 * time.Minute
)

// Version is a parsed X.Y.Z version (a leading "v" and any "-suffix" are accepted).
type Version struct{ Major, Minor, Patch int }

// ParseVersion parses "v1.2.3", "1.2.3" and "1.2.3-rc1" (the suffix is ignored).
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	var n [3]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return Version{}, false
		}
		n[i] = v
	}
	return Version{n[0], n[1], n[2]}, true
}

// Compare returns -1, 0 or 1.
func (v Version) Compare(o Version) int {
	for _, d := range [][2]int{{v.Major, o.Major}, {v.Minor, o.Minor}, {v.Patch, o.Patch}} {
		if d[0] < d[1] {
			return -1
		}
		if d[0] > d[1] {
			return 1
		}
	}
	return 0
}

// AtLeast reports whether version string s is at least min. Unparseable versions are not.
func AtLeast(s, min string) bool {
	v, ok1 := ParseVersion(s)
	m, ok2 := ParseVersion(min)
	return ok1 && ok2 && v.Compare(m) >= 0
}

// Release is a published version.
type Release struct {
	Tag string `json:"tag"`
	URL string `json:"url"`
}

// Checker asks GitHub for the newest release and caches the answer.
type Checker struct {
	repo    string // "owner/name"
	baseURL string // https://api.github.com, replaced in tests
	client  *http.Client

	mu      sync.Mutex
	last    Release
	lastErr error
	at      time.Time
	ttl     time.Duration
}

// NewChecker checks the releases of repo ("owner/name").
func NewChecker(repo string) *Checker {
	return &Checker{
		repo:    repo,
		baseURL: "https://api.github.com",
		client:  &http.Client{Timeout: 10 * time.Second},
	}
}

// Latest returns the newest release, asking GitHub at most every six hours (every 30 minutes
// after a failure). It is safe to call from several goroutines.
func (c *Checker) Latest(ctx context.Context) (Release, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < c.ttl {
		return c.last, c.lastErr
	}
	rel, err := c.fetch(ctx)
	c.last, c.lastErr, c.at = rel, err, time.Now()
	if err != nil {
		c.ttl = errorTTL
	} else {
		c.ttl = okTTL
	}
	return rel, err
}

func (c *Checker) fetch(ctx context.Context) (Release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/repos/"+c.repo+"/releases?per_page=30", nil)
	if err != nil {
		return Release{}, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.client.Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
	var list []struct {
		Tag   string `json:"tag_name"`
		URL   string `json:"html_url"`
		Draft bool   `json:"draft"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&list); err != nil {
		return Release{}, fmt.Errorf("failed to decode response: %w", err)
	}
	var best Release
	var bestV Version
	for _, r := range list {
		v, ok := ParseVersion(r.Tag)
		if r.Draft || !ok {
			continue
		}
		if best.Tag == "" || v.Compare(bestV) > 0 {
			best, bestV = Release{Tag: r.Tag, URL: r.URL}, v
		}
	}
	if best.Tag == "" {
		return Release{}, fmt.Errorf("no releases found")
	}
	return best, nil
}

// Newer reports whether latest is a strictly higher version than current.
func Newer(latest, current string) bool {
	l, ok1 := ParseVersion(latest)
	c, ok2 := ParseVersion(current)
	return ok1 && ok2 && l.Compare(c) > 0
}
