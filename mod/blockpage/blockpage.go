// Package blockpage serves the 403 page shown to blocked visitors. A custom HTML file next to the
// plugin (or configured by path) is cached in memory and re-checked at most every few seconds, so
// edits are picked up without a restart and a flood of blocked requests never causes a disk read
// per request. The package only depends on the standard library.
package blockpage

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultFile is used automatically when it exists in the plugin directory.
	DefaultFile = "block.html"

	maxBytes   = 1 << 20 // 1 MiB
	recheckGap = 5 * time.Second
)

// Builtin is the page served when no custom page is configured or the custom one is unusable.
const Builtin = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>403 Forbidden</title>
  <style>
    body { font-family: sans-serif; max-width: 600px; margin: 4rem auto; text-align: center; }
    h1 { color: #c0392b; }
    p { color: #555; margin-top: 1rem; }
  </style>
</head>
<body>
  <h1>403 Forbidden</h1>
  <p>Your IP address has been blocked by the CrowdSec security filter and access has been denied.</p>
  <p><small>IP: {{IP}} &middot; {{TIME}}</small></p>
</body>
</html>`

// Info tells which page is in use and why.
type Info struct {
	Source string `json:"source"` // "built-in" or "file"
	Path   string `json:"path,omitempty"`
	Origin string `json:"origin,omitempty"` // "config" or "default file"
	Error  string `json:"error,omitempty"`
}

// Values are substituted for the placeholders {{IP}}, {{HOST}}, {{TIME}} and {{SCENARIO}}.
type Values struct {
	IP       string
	Host     string
	Scenario string
	Time     time.Time
}

// Render fills the placeholders of a page. Values are HTML-escaped; pages without placeholders
// are returned unchanged.
func Render(page []byte, v Values) []byte {
	dash := func(s string) string {
		if s = strings.TrimSpace(s); s == "" {
			return "-"
		}
		return s
	}
	t := v.Time
	if t.IsZero() {
		t = time.Now()
	}
	return []byte(strings.NewReplacer(
		"{{IP}}", html.EscapeString(dash(clip(v.IP, 64))),
		"{{HOST}}", html.EscapeString(dash(clip(v.Host, 120))),
		"{{SCENARIO}}", html.EscapeString(dash(clip(v.Scenario, 120))),
		"{{TIME}}", t.UTC().Format("2006-01-02 15:04:05 UTC"),
	).Replace(string(page)))
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Page loads and caches the block page.
type Page struct {
	dir        string
	configured func() string
	logf       func(format string, args ...any)

	mu      sync.Mutex
	checked time.Time
	info    Info
	data    []byte
	modTime time.Time
	size    int64
	lastLog string
}

// New creates a Page. dir is the plugin directory (relative paths and the default file live
// there); configured returns the path set in the configuration, or "". Either may be nil.
func New(dir string, configured func() string, logf func(string, ...any)) *Page {
	if configured == nil {
		configured = func() string { return "" }
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Page{dir: dir, configured: configured, logf: logf}
}

// ValidName reports an error unless p is an .html or .htm file name.
func ValidName(p string) error {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".html", ".htm":
		return nil
	}
	return fmt.Errorf("the block page must be an .html or .htm file")
}

func (b *Page) abs(p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(b.dir, p)
}

// resolve picks the page location: the configured file, else the default file.
func (b *Page) resolve() (path, origin string, explicit bool) {
	if v := strings.TrimSpace(b.configured()); v != "" {
		return b.abs(v), "config", true
	}
	return b.abs(DefaultFile), "default file", false
}

// Get returns the page template to serve (placeholders not yet filled).
func (b *Page) Get() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.checked.IsZero() || time.Since(b.checked) >= recheckGap {
		b.checked = time.Now()
		b.reloadLocked()
	}
	return b.pageLocked()
}

func (b *Page) pageLocked() []byte {
	if b.data != nil {
		return b.data
	}
	return []byte(Builtin)
}

func (b *Page) fail(info Info, explicit bool, err error) {
	b.data, b.modTime, b.size = nil, time.Time{}, 0
	if !explicit {
		b.info = Info{Source: "built-in"} // the optional default file is simply not there
		return
	}
	info.Source, info.Error = "built-in", err.Error()
	b.info = info
	if msg := info.Path + ": " + info.Error; msg != b.lastLog { // log each distinct problem once
		b.lastLog = msg
		b.logf("custom block page unusable, serving the built-in page (%s)", msg)
	}
}

func (b *Page) reloadLocked() {
	path, origin, explicit := b.resolve()
	info := Info{Path: path, Origin: origin}

	if err := ValidName(path); err != nil {
		b.fail(info, explicit, err)
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			b.fail(info, false, err)
			return
		}
		b.fail(info, explicit, fmt.Errorf("cannot read file: %v", strings.ReplaceAll(err.Error(), path, filepath.Base(path))))
		return
	}
	explicit = true // the file exists, so any problem with it is worth reporting
	if st.IsDir() || st.Size() > maxBytes {
		b.fail(info, explicit, fmt.Errorf("must be a regular file of at most %d KiB", maxBytes>>10))
		return
	}
	if b.data != nil && b.info.Path == path && st.ModTime().Equal(b.modTime) && st.Size() == b.size {
		return // unchanged
	}
	data, err := os.ReadFile(path)
	if err != nil {
		b.fail(info, explicit, fmt.Errorf("cannot read file: %v", strings.ReplaceAll(err.Error(), path, filepath.Base(path))))
		return
	}
	if len(data) == 0 {
		b.fail(info, explicit, fmt.Errorf("file is empty"))
		return
	}
	b.data, b.modTime, b.size = data, st.ModTime(), st.Size()
	info.Source = "file"
	b.info = info
	b.lastLog = ""
	b.logf("using custom block page %s (%s, %d bytes)", filepath.Base(path), origin, len(data))
}

// Invalidate makes the next request re-resolve and re-read the page (after a settings change).
func (b *Page) Invalidate() {
	b.mu.Lock()
	b.checked = time.Time{}
	b.mu.Unlock()
}

// Status refreshes the cache, so the UI reflects the current configuration, and reports it.
func (b *Page) Status() Info {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.checked = time.Now()
	b.reloadLocked()
	if b.info.Source == "" {
		b.info.Source = "built-in"
	}
	return b.info
}
