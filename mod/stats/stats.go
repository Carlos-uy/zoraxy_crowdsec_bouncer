// Package stats keeps the counters shown in the plugin UI and saves them to a small JSON file, so
// they survive restarts: totals, per-host counts, the most recent blocks and the most blocked
// IPs. The file is written at most once a minute, and only when something changed, so a flood of
// blocked requests does not turn into disk writes. It only depends on the standard library.
package stats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// MaxRecent is how many recent blocks are kept.
	MaxRecent = 100
	// MaxHosts limits the distinct host labels. The Host header is chosen by the client, so
	// without a limit a scanner could create unlimited labels (and unlimited memory use).
	MaxHosts = 200

	maxTop      = 2000 // IPs counted in memory
	maxSavedTop = 500  // IPs written to disk
	saveEvery   = time.Minute
	fileVersion = 1
)

// OtherHost is the label used once MaxHosts distinct hosts have been seen.
const OtherHost = "other"

// Block describes one blocked request.
type Block struct {
	Time     time.Time `json:"time"`
	IP       string    `json:"ip"`
	Host     string    `json:"host"`
	Scenario string    `json:"scenario,omitempty"`
	Origin   string    `json:"origin,omitempty"`
	Decision string    `json:"decision,omitempty"` // the banned IP or range, e.g. 203.0.113.0/24
}

// IPCount is how often an IP was blocked.
type IPCount struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

// Snapshot is a consistent copy of the counters.
type Snapshot struct {
	ProcessedTotal int64            `json:"processed_total"`
	BlockedTotal   int64            `json:"blocked_total"`
	Processed      map[string]int64 `json:"processed"`
	Blocked        map[string]int64 `json:"blocked"`
	Recent         []Block          `json:"recent"` // newest first
	TopIPs         []IPCount        `json:"top_ips"`
}

type fileData struct {
	Version   int              `json:"version"`
	Processed map[string]int64 `json:"processed"`
	Blocked   map[string]int64 `json:"blocked"`
	Recent    []Block          `json:"recent"` // oldest first
	Top       map[string]int64 `json:"top"`
}

// Store holds the counters. It is safe for concurrent use.
type Store struct {
	path string
	logf func(format string, args ...any)

	mu        sync.Mutex
	processed map[string]int64
	blocked   map[string]int64
	top       map[string]int64
	ring      []Block // circular buffer of the last MaxRecent blocks
	next      int
	dirty     bool
}

// Open creates a Store backed by path ("" keeps everything in memory) and loads saved counters.
// A corrupt file is ignored (and reported through logf) rather than stopping the plugin.
func Open(path string, logf func(string, ...any)) *Store {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s := &Store{
		path: path, logf: logf,
		processed: map[string]int64{}, blocked: map[string]int64{}, top: map[string]int64{},
	}
	if path == "" {
		return s
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s
	}
	if err != nil {
		logf("cannot read %s, starting with empty counters: %v", filepath.Base(path), err)
		return s
	}
	var f fileData
	if err := json.Unmarshal(data, &f); err != nil {
		logf("cannot parse %s, starting with empty counters: %v", filepath.Base(path), err)
		return s
	}
	for h, n := range f.Processed {
		if n > 0 && len(s.processed) < MaxHosts+1 {
			s.processed[h] = n
		}
	}
	for h, n := range f.Blocked {
		if n > 0 && len(s.blocked) < MaxHosts+1 {
			s.blocked[h] = n
		}
	}
	for ip, n := range f.Top {
		if n > 0 && len(s.top) < maxTop {
			s.top[ip] = n
		}
	}
	if len(f.Recent) > MaxRecent {
		f.Recent = f.Recent[len(f.Recent)-MaxRecent:]
	}
	s.ring = append(s.ring, f.Recent...)
	s.next = len(s.ring) % MaxRecent
	return s
}

// Host turns a raw Host header into a bounded label: lower case, without port, "unknown" when
// empty and OtherHost once MaxHosts distinct hosts are known.
func (s *Store) Host(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[].")
	if h == "" {
		return "unknown"
	}
	if len(h) > 253 {
		h = h[:253]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.processed[h]; ok {
		return h
	}
	if _, ok := s.blocked[h]; ok {
		return h
	}
	if s.distinctHostsLocked() >= MaxHosts {
		return OtherHost
	}
	return h
}

func (s *Store) distinctHostsLocked() int {
	if len(s.blocked) == 0 {
		return len(s.processed)
	}
	n := len(s.processed)
	for h := range s.blocked {
		if _, ok := s.processed[h]; !ok {
			n++
		}
	}
	return n
}

// Processed counts one request examined by the bouncer. host should come from Host.
func (s *Store) Processed(host string) {
	s.mu.Lock()
	s.processed[host]++
	s.dirty = true
	s.mu.Unlock()
}

// Blocked records a blocked request. b.Host should come from Host.
func (s *Store) Blocked(b Block) {
	if b.Time.IsZero() {
		b.Time = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blocked[b.Host]++
	s.top[b.IP]++
	if len(s.top) > maxTop {
		s.pruneTopLocked()
	}
	if len(s.ring) < MaxRecent {
		s.ring = append(s.ring, b)
		s.next = len(s.ring) % MaxRecent
	} else {
		s.ring[s.next] = b
		s.next = (s.next + 1) % MaxRecent
	}
	s.dirty = true
}

// pruneTopLocked drops the least blocked IPs down to three quarters of the limit.
func (s *Store) pruneTopLocked() {
	type kv struct {
		ip string
		n  int64
	}
	all := make([]kv, 0, len(s.top))
	for ip, n := range s.top {
		all = append(all, kv{ip, n})
	}
	slices.SortFunc(all, func(a, b kv) int {
		if a.n != b.n {
			return int(b.n - a.n)
		}
		return strings.Compare(a.ip, b.ip)
	})
	keep := maxTop * 3 / 4
	for _, e := range all[keep:] {
		delete(s.top, e.ip)
	}
}

func sum(m map[string]int64) (t int64) {
	for _, n := range m {
		t += n
	}
	return t
}

// Snapshot returns a copy of the counters. topN limits the list of most blocked IPs.
func (s *Store) Snapshot(topN int) Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := Snapshot{
		Processed: make(map[string]int64, len(s.processed)),
		Blocked:   make(map[string]int64, len(s.blocked)),
		Recent:    make([]Block, 0, len(s.ring)),
		TopIPs:    s.topLocked(topN),
	}
	for h, n := range s.processed {
		snap.Processed[h] = n
	}
	for h, n := range s.blocked {
		snap.Blocked[h] = n
	}
	snap.ProcessedTotal, snap.BlockedTotal = sum(s.processed), sum(s.blocked)
	for i := len(s.ring) - 1; i >= 0; i-- { // newest first
		snap.Recent = append(snap.Recent, s.ring[(s.next+i)%len(s.ring)])
	}
	return snap
}

func (s *Store) topLocked(n int) []IPCount {
	out := make([]IPCount, 0, len(s.top))
	for ip, c := range s.top {
		out = append(out, IPCount{ip, c})
	}
	slices.SortFunc(out, func(a, b IPCount) int {
		if a.Count != b.Count {
			return int(b.Count - a.Count)
		}
		return strings.Compare(a.IP, b.IP)
	})
	if n >= 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// Flush writes the counters now if anything changed since the last write.
func (s *Store) Flush() error {
	if s.path == "" {
		return nil
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	f := fileData{
		Version:   fileVersion,
		Processed: maps(s.processed),
		Blocked:   maps(s.blocked),
		Top:       map[string]int64{},
	}
	for _, e := range s.topLocked(maxSavedTop) {
		f.Top[e.IP] = e.Count
	}
	for i := 0; i < len(s.ring); i++ { // oldest first
		start := 0
		if len(s.ring) == MaxRecent {
			start = s.next
		}
		f.Recent = append(f.Recent, s.ring[(start+i)%len(s.ring)])
	}
	s.dirty = false
	s.mu.Unlock()

	if err := writeAtomic(s.path, f); err != nil {
		s.mu.Lock()
		s.dirty = true // try again next time
		s.mu.Unlock()
		return err
	}
	return nil
}

func maps(m map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func writeAtomic(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".stats-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Run saves the counters once a minute (only when they changed) and once more when ctx ends.
func (s *Store) Run(ctx context.Context) {
	t := time.NewTicker(saveEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if err := s.Flush(); err != nil {
				s.logf("saving statistics: %v", err)
			}
			return
		case <-t.C:
			if err := s.Flush(); err != nil {
				s.logf("saving statistics: %v", err)
			}
		}
	}
}

// String is only for debugging.
func (s Snapshot) String() string {
	return fmt.Sprintf("processed=%d blocked=%d", s.ProcessedTotal, s.BlockedTotal)
}
