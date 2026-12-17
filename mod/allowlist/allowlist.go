// Package allowlist keeps the addresses that must never be blocked, whatever CrowdSec says:
// IPs, CIDR ranges and DDNS host names (resolved periodically), plus private networks.
//
// Entries added from the UI are stored in a small JSON file. The package only depends on the
// standard library.
package allowlist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxEntries limits the size of the list.
	MaxEntries = 1000

	resolveInterval = 5 * time.Minute
	lookupTimeout   = 5 * time.Second
	maxHostIPs      = 16 // addresses kept per host name
)

// LookupFunc resolves a host name to addresses.
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// HostStatus describes the last resolution of a host name entry.
type HostStatus struct {
	Host     string    `json:"host"`
	IPs      []string  `json:"ips"`
	Resolved time.Time `json:"resolved"`
	Error    string    `json:"error,omitempty"`
}

type hostState struct {
	ips      []netip.Addr
	resolved time.Time
	err      string
}

type snapshot struct {
	entries  []string // as typed by the user, canonical form
	prefixes []netip.Prefix
	hosts    []string
}

// List is the allowlist. It is safe for concurrent use; Contains does not take locks.
type List struct {
	path   string
	lookup LookupFunc
	logf   func(format string, args ...any)

	mu   sync.Mutex // serialises changes and file writes
	snap atomic.Pointer[snapshot]

	dnsMu      sync.Mutex
	dns        map[string]*hostState
	dyn        atomic.Pointer[[]netip.Prefix]
	resolveNow chan struct{}
}

// New creates a list stored in path ("" keeps it in memory only). lookup and logf may be nil.
func New(path string, lookup LookupFunc, logf func(string, ...any)) *List {
	if lookup == nil {
		lookup = defaultLookup
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	l := &List{path: path, lookup: lookup, logf: logf, dns: map[string]*hostState{}, resolveNow: make(chan struct{}, 1)}
	l.snap.Store(&snapshot{})
	empty := []netip.Prefix{}
	l.dyn.Store(&empty)
	return l
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeHost returns the lower-case host name, or false when s is not a plausible DNS name
// (IP literals, single labels and anything with unusual characters are rejected).
func NormalizeHost(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || len(s) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return "", false
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" { // numeric TLD: a malformed IP
		return "", false
	}
	return s, true
}

// ParsePrefix parses an IP or CIDR. Prefixes broader than /8 (IPv4) or /16 (IPv6) are refused so
// that a typo cannot allow everybody.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid IP %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
		return netip.Prefix{}, fmt.Errorf("%q is too broad", s)
	}
	return p, nil
}

// Canonical validates an entry (IP, CIDR or host name) and returns its canonical text.
func Canonical(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty entry")
	}
	if p, err := ParsePrefix(s); err == nil {
		if p.IsSingleIP() {
			return p.Addr().String(), nil
		}
		return p.String(), nil
	} else if looksLikeAddress(s) {
		return "", err
	}
	if h, ok := NormalizeHost(s); ok {
		return h, nil
	}
	return "", fmt.Errorf("%q is not an IP, a CIDR or a host name", s)
}

// looksLikeAddress tells a malformed IP/CIDR (report its error) from a host name.
func looksLikeAddress(s string) bool {
	if strings.Contains(s, "/") || strings.Contains(s, ":") {
		return true
	}
	return strings.Trim(s, "0123456789.") == ""
}

func build(entries []string) *snapshot {
	s := &snapshot{entries: entries}
	for _, e := range entries {
		if p, err := ParsePrefix(e); err == nil {
			s.prefixes = append(s.prefixes, p)
		} else if h, ok := NormalizeHost(e); ok {
			s.hosts = append(s.hosts, h)
		}
	}
	return s
}

type fileFormat struct {
	Entries []string `json:"entries"`
}

// Load reads the file (a missing file is an empty list).
func (l *List) Load() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return nil
	}
	data, err := os.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading allowlist: %w", err)
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("parsing allowlist %s: %w", filepath.Base(l.path), err)
	}
	var clean []string
	for _, e := range f.Entries {
		if c, err := Canonical(e); err == nil && !slices.Contains(clean, c) {
			clean = append(clean, c)
		}
	}
	if len(clean) > MaxEntries {
		clean = clean[:MaxEntries]
	}
	l.setLocked(clean)
	return nil
}

// setLocked installs a new entry set and tells the resolver. l.mu must be held.
func (l *List) setLocked(entries []string) {
	prev := l.snap.Load()
	next := build(entries)
	l.snap.Store(next)

	l.dnsMu.Lock()
	for h := range l.dns {
		if !slices.Contains(next.hosts, h) {
			delete(l.dns, h)
		}
	}
	l.rebuildDynLocked()
	l.dnsMu.Unlock()

	if !slices.Equal(prev.hosts, next.hosts) {
		select {
		case l.resolveNow <- struct{}{}:
		default:
		}
	}
}

func (l *List) save(entries []string) error {
	if l.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(fileFormat{Entries: entries}, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ".allowlist-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), l.path)
}

// Entries returns the configured entries.
func (l *List) Entries() []string { return slices.Clone(l.snap.Load().entries) }

// Add validates and stores an entry. It returns its canonical form.
func (l *List) Add(entry string) (string, error) {
	c, err := Canonical(entry)
	if err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.snap.Load().entries
	if slices.Contains(cur, c) {
		return c, nil
	}
	if len(cur) >= MaxEntries {
		return "", fmt.Errorf("the allowlist is full (%d entries)", MaxEntries)
	}
	next := append(slices.Clone(cur), c)
	if err := l.save(next); err != nil {
		return "", fmt.Errorf("saving allowlist: %w", err)
	}
	l.setLocked(next)
	return c, nil
}

// Remove deletes an entry (any spelling of it). It reports whether it was present.
func (l *List) Remove(entry string) (bool, error) {
	c, err := Canonical(entry)
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.snap.Load().entries
	i := slices.Index(cur, c)
	if i < 0 {
		return false, nil
	}
	next := slices.Delete(slices.Clone(cur), i, i+1)
	if err := l.save(next); err != nil {
		return false, fmt.Errorf("saving allowlist: %w", err)
	}
	l.setLocked(next)
	return true, nil
}

// Contains reports whether ip is covered by a static entry or by the addresses of a host name.
func (l *List) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range l.snap.Load().prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	for _, p := range *l.dyn.Load() {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// IsPrivate reports addresses that never appear on the public Internet: private, loopback,
// link-local and carrier-grade NAT ranges.
func IsPrivate(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	return ip.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// Reason explains why ip is exempt from blocking ("" when it is not).
func (l *List) Reason(ip netip.Addr, allowPrivate bool) string {
	switch {
	case l.Contains(ip):
		return "allowlist"
	case allowPrivate && IsPrivate(ip):
		return "private network"
	}
	return ""
}

func (l *List) rebuildDynLocked() {
	out := []netip.Prefix{}
	for _, st := range l.dns {
		for _, a := range st.ips {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	l.dyn.Store(&out)
}

// Resolve looks up every host name entry once. Run calls it periodically.
func (l *List) Resolve(ctx context.Context) {
	for _, h := range l.snap.Load().hosts {
		lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
		addrs, err := l.lookup(lctx, h)
		cancel()
		if err == nil && len(addrs) == 0 {
			err = errors.New("no addresses returned")
		}

		l.dnsMu.Lock()
		if !slices.Contains(l.snap.Load().hosts, h) { // removed while we were looking it up
			l.dnsMu.Unlock()
			continue
		}
		st := l.dns[h]
		if st == nil {
			st = &hostState{}
			l.dns[h] = st
		}
		if err != nil {
			if st.err != err.Error() {
				l.logf("allowlist host %s: lookup failed, keeping previous addresses: %v", h, err)
			}
			st.err = err.Error()
		} else {
			var ips []netip.Addr
			for _, a := range addrs {
				a = a.Unmap().WithZone("")
				if !slices.Contains(ips, a) && len(ips) < maxHostIPs {
					ips = append(ips, a)
				}
			}
			slices.SortFunc(ips, func(a, b netip.Addr) int { return a.Compare(b) })
			if !slices.Equal(ips, st.ips) {
				l.logf("allowlist host %s resolves to %s", h, joinAddrs(ips))
			}
			st.ips, st.resolved, st.err = ips, time.Now(), ""
		}
		l.rebuildDynLocked()
		l.dnsMu.Unlock()
	}
}

func joinAddrs(a []netip.Addr) string {
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = x.String()
	}
	return strings.Join(s, ", ")
}

// Run resolves host names at start, whenever the set of names changes and every five minutes,
// until ctx is cancelled.
func (l *List) Run(ctx context.Context) {
	t := time.NewTicker(resolveInterval)
	defer t.Stop()
	l.Resolve(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-l.resolveNow:
		}
		l.Resolve(ctx)
	}
}

// Hosts reports the state of every host name entry.
func (l *List) Hosts() []HostStatus {
	out := []HostStatus{}
	l.dnsMu.Lock()
	defer l.dnsMu.Unlock()
	for _, h := range l.snap.Load().hosts {
		hs := HostStatus{Host: h, IPs: []string{}}
		if st := l.dns[h]; st != nil {
			for _, a := range st.ips {
				hs.IPs = append(hs.IPs, a.String())
			}
			hs.Resolved, hs.Error = st.resolved, st.err
		}
		out = append(out, hs)
	}
	return out
}
