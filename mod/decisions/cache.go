// Package decisions maintains the local CrowdSec decision cache used by the
// stream bouncer.
package decisions

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/gaissmai/bart"
)

// entry is the trie value for one prefix.
type entry struct {
	best *models.Decision
	// others holds the remaining decisions at the prefix, so the next-best one
	// can be promoted when the winner is removed. It is nil in the common case
	// of a single decision.
	others []*models.Decision
}

// Cache applies decision stream updates and offers concurrent-safe IP lookups.
// CrowdSec sends deleted decisions as well as new decisions, so the cache can
// retain its last known-good state while a later stream update temporarily
// fails.
type Cache struct {
	// mu guards decisions and trie. Updates edit the trie in place under the
	// write lock, so lookups block while an update is being applied.
	mu sync.RWMutex
	// decisions maps decision IDs to decisions, so a deleted or replaced ID
	// can be removed from the prefix it was originally indexed under.
	decisions map[int64]*models.Decision
	trie      bart.Table[entry]

	// updatedAt is the time of the last stream response, even an empty one: it shows that the
	// connection to CrowdSec is alive.
	updatedAt atomic.Int64 // unix nanoseconds, 0 = never
}

func NewCache() *Cache {
	return &Cache{decisions: make(map[int64]*models.Decision)}
}

func prefixFromDecision(decision *models.Decision) (netip.Prefix, bool) {
	if decision == nil || decision.Value == nil || decision.Scope == nil {
		return netip.Prefix{}, false
	}
	scope := strings.ToLower(*decision.Scope)
	if scope != "ip" && scope != "range" {
		return netip.Prefix{}, false
	}
	if ip, err := netip.ParseAddr(*decision.Value); err == nil && scope == "ip" {
		// PrefixFrom drops the zone, which would make a zoned decision ban the
		// unzoned address. decisionMatchSpecificity never matched those.
		// Zoned decisions should never appear in practice
		if ip.Zone() != "" {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(*decision.Value)
	if err != nil {
		return netip.Prefix{}, false
	}
	return prefix.Masked(), true
}

// better reports whether a should win over b at the same prefix: higher
// specificity first, then higher ID.
func better(a, b *models.Decision, addr netip.Addr) bool {
	aSpec, _ := decisionMatchSpecificity(a, addr)
	bSpec, _ := decisionMatchSpecificity(b, addr)
	return aSpec > bSpec || (aSpec == bSpec && a.ID > b.ID)
}

// removeAt removes list[i] in place by swapping in the last element. Order is
// not preserved, which is fine because the winner is chosen by scanning. It is
// safe because the trie is only touched under c.mu, so no reader or older
// snapshot shares the slice.
func removeAt(list []*models.Decision, i int) []*models.Decision {
	last := len(list) - 1
	list[i] = list[last]
	list[last] = nil // don't retain the decision through the backing array
	if last == 0 {
		return nil
	}
	return list[:last]
}

// removeID removes the decision with the given ID from list, if present.
func removeID(list []*models.Decision, id int64) []*models.Decision {
	for i, d := range list {
		if d.ID == id {
			return removeAt(list, i)
		}
	}
	return list
}

// unindex removes the decision from its prefix in the trie.
func (c *Cache) unindex(decision *models.Decision) {
	prefix, ok := prefixFromDecision(decision)
	if !ok {
		return
	}
	c.trie.Modify(prefix, func(old entry, found bool) (entry, bool) {
		if !found {
			return entry{}, true
		}
		if old.best.ID != decision.ID {
			return entry{best: old.best, others: removeID(old.others, decision.ID)}, false
		}
		if len(old.others) == 0 {
			return entry{}, true
		}
		bestIdx := 0
		for i, d := range old.others[1:] {
			if better(d, old.others[bestIdx], prefix.Addr()) {
				bestIdx = i + 1
			}
		}
		nextBest := old.others[bestIdx]
		return entry{best: nextBest, others: removeAt(old.others, bestIdx)}, false
	})
}

// index adds the decision to its prefix in the trie.
func (c *Cache) index(decision *models.Decision) {
	prefix, ok := prefixFromDecision(decision)
	if !ok {
		return
	}
	c.trie.Modify(prefix, func(old entry, found bool) (entry, bool) {
		if !found {
			return entry{best: decision}, false
		}
		winner, loser := old.best, decision
		if better(decision, old.best, prefix.Addr()) {
			winner, loser = decision, old.best
		}
		return entry{best: winner, others: append(old.others, loser)}, false
	})
}

// Apply updates the cache with one response from /v1/decisions/stream.
func (c *Cache) Apply(update *models.DecisionsStreamResponse) {
	if update == nil {
		return
	}
	c.updatedAt.Store(time.Now().UnixNano())
	if len(update.New) == 0 && len(update.Deleted) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, decision := range update.Deleted {
		if decision == nil {
			continue
		}
		if existing, ok := c.decisions[decision.ID]; ok {
			c.unindex(existing)
			delete(c.decisions, decision.ID)
		}
	}

	for _, decision := range update.New {
		if decision == nil || decision.Type == nil || !strings.EqualFold(*decision.Type, "ban") {
			continue
		}
		if existing, ok := c.decisions[decision.ID]; ok {
			c.unindex(existing)
		}
		c.decisions[decision.ID] = decision
		c.index(decision)
	}
}

// Len returns the number of ban decisions in the cache.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.decisions)
}

// LastUpdate returns when the last stream response was applied (zero if none yet).
func (c *Cache) LastUpdate() time.Time {
	if n := c.updatedAt.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

// GetBan returns the most specific matching IP or CIDR ban decision, if any.
func (c *Cache) GetBan(rawIP string) *models.Decision {
	ip, err := netip.ParseAddr(rawIP)
	if err != nil {
		return nil
	}
	return c.GetBanAddr(ip)
}

// GetBanAddr is GetBan for an already parsed address.
func (c *Cache) GetBanAddr(ip netip.Addr) *models.Decision {
	// The trie keeps IPv4 and IPv6 apart, so ::ffff:203.0.113.5 would never match a ban on
	// 203.0.113.5 unless it is first turned into its IPv4 form.
	ip = ip.Unmap()
	if !ip.IsValid() {
		return nil
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if e, ok := c.trie.Lookup(ip); ok {
		return e.best
	}
	return nil
}

func decisionMatchSpecificity(decision *models.Decision, ip netip.Addr) (int, bool) {
	if decision == nil || decision.Scope == nil || decision.Value == nil {
		return 0, false
	}

	switch strings.ToLower(*decision.Scope) {
	case "ip":
		decisionIP, err := netip.ParseAddr(*decision.Value)
		if err == nil {
			return decisionIP.BitLen() + 1, decisionIP == ip
		}
		// CAPI decisions may be represented as an IP scope with a /32 or
		// /128 suffix, so accept a valid prefix here as well.
		prefix, err := netip.ParsePrefix(*decision.Value)
		if err != nil || !prefix.Contains(ip) {
			return 0, false
		}
		if prefix.Bits() == ip.BitLen() {
			return prefix.Bits() + 1, true
		}
		return prefix.Bits(), true
	case "range":
		prefix, err := netip.ParsePrefix(*decision.Value)
		if err != nil || !prefix.Contains(ip) {
			return 0, false
		}
		return prefix.Bits(), true
	default:
		return 0, false
	}
}

// Count is one row of a breakdown.
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Breakdown summarises the active ban decisions.
type Breakdown struct {
	Total     int     `json:"total"`
	IPs       int     `json:"ips"`    // single addresses
	Ranges    int     `json:"ranges"` // CIDR ranges
	IPv6      int     `json:"ipv6"`
	Origins   []Count `json:"origins"`
	Scenarios []Count `json:"scenarios"` // most frequent first, at most MaxScenarios
	// OtherScenarios counts decisions whose scenario is not in Scenarios.
	OtherScenarios int `json:"otherScenarios"`
}

// MaxScenarios caps the scenario rows returned by Breakdown.
const MaxScenarios = 12

// Breakdown counts the cached ban decisions by origin and scenario.
func (c *Cache) Breakdown() Breakdown {
	origins := map[string]int{}
	scenarios := map[string]int{}
	var b Breakdown

	c.mu.RLock()
	for _, d := range c.decisions {
		b.Total++
		if prefix, ok := prefixFromDecision(d); ok {
			if prefix.Addr().Is6() && !prefix.Addr().Is4In6() {
				b.IPv6++
			}
			if prefix.IsSingleIP() {
				b.IPs++
			} else {
				b.Ranges++
			}
		}
		origins[label(d.Origin)]++
		scenarios[label(d.Scenario)]++
	}
	c.mu.RUnlock()

	b.Origins = sorted(origins)
	all := sorted(scenarios)
	if len(all) > MaxScenarios {
		for _, o := range all[MaxScenarios:] {
			b.OtherScenarios += o.Count
		}
		all = all[:MaxScenarios]
	}
	b.Scenarios = all
	return b
}

func label(s *string) string {
	if s == nil || strings.TrimSpace(*s) == "" {
		return "unknown"
	}
	return *s
}

func sorted(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{Name: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}
