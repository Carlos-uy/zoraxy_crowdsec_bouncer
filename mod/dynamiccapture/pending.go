package dynamiccapture

import (
	"sync"
	"time"
)

// Zoraxy sends the sniff request and, when the plugin accepts it, the request itself to the
// capture endpoint, both with the same X-Zoraxy-RequestID. The sniff step knows the real client
// address and the CrowdSec scenario; Pending carries them to the block page.

const (
	pendingTTL = 30 * time.Second
	pendingMax = 10000
)

// BlockInfo is what the block page may show about a blocked request.
type BlockInfo struct {
	IP       string
	Scenario string
}

type pendingEntry struct {
	info    BlockInfo
	expires time.Time
}

// Pending remembers blocked requests until the capture step picks them up.
type Pending struct {
	mu      sync.Mutex
	entries map[string]pendingEntry
	now     func() time.Time
	swept   time.Time
}

// NewPending creates an empty store.
func NewPending() *Pending {
	return &Pending{entries: map[string]pendingEntry{}, now: time.Now}
}

// Put stores info under the request id. An empty id (a request that does not come from
// Zoraxy's dynamic router) is ignored.
func (p *Pending) Put(id string, info BlockInfo) {
	if id == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	// Sweep expired entries when the store is getting full, at most once a second so a flood
	// cannot make every request scan the whole map.
	if len(p.entries) >= pendingMax/2 && now.Sub(p.swept) >= time.Second {
		p.swept = now
		for k, e := range p.entries {
			if now.After(e.expires) {
				delete(p.entries, k)
			}
		}
	}
	if len(p.entries) >= pendingMax {
		return // flooded: the block page just shows "-" instead of growing without limit
	}
	p.entries[id] = pendingEntry{info: info, expires: now.Add(pendingTTL)}
}

// Take returns and forgets the info stored under id.
func (p *Pending) Take(id string) (BlockInfo, bool) {
	if id == "" {
		return BlockInfo{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[id]
	if !ok {
		return BlockInfo{}, false
	}
	delete(p.entries, id)
	if p.now().After(e.expires) {
		return BlockInfo{}, false
	}
	return e.info, true
}

// Len is the number of waiting entries (for tests and diagnostics).
func (p *Pending) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}
