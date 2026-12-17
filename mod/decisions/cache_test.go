package decisions

import (
	"testing"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

func str(value string) *string { return &value }

func decision(id int64, scope, value, decisionType string) *models.Decision {
	return &models.Decision{ID: id, Scope: str(scope), Value: str(value), Type: str(decisionType)}
}

func TestCacheAppliesNewAndDeletedDecisions(t *testing.T) {
	cache := NewCache()
	ipDecision := decision(1, "ip", "203.0.113.10", "ban")
	maskedIPDecision := decision(3, "ip", "198.51.100.4/32", "ban")
	rangeDecision := decision(2, "range", "2001:db8::/32", "ban")

	cache.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{ipDecision, maskedIPDecision, rangeDecision}})
	if got := cache.GetBan("203.0.113.10"); got != ipDecision {
		t.Fatalf("expected IP decision, got %#v", got)
	}
	if got := cache.GetBan("2001:db8::42"); got != rangeDecision {
		t.Fatalf("expected range decision, got %#v", got)
	}
	if got := cache.GetBan("198.51.100.4"); got != maskedIPDecision {
		t.Fatalf("expected masked IP decision, got %#v", got)
	}

	cache.Apply(&models.DecisionsStreamResponse{Deleted: []*models.Decision{ipDecision}})
	if got := cache.GetBan("203.0.113.10"); got != nil {
		t.Fatalf("expected deleted decision to be absent, got %#v", got)
	}
}

func TestCacheIgnoresNonBanAndInvalidDecisions(t *testing.T) {
	cache := NewCache()
	cache.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{
		decision(1, "ip", "203.0.113.10", "captcha"),
		decision(2, "ip", "not-an-ip", "ban"),
	}})

	if got := cache.GetBan("203.0.113.10"); got != nil {
		t.Fatalf("expected no matching ban, got %#v", got)
	}
}

func TestCachePrefersExactIPThenMostSpecificRange(t *testing.T) {
	cache := NewCache()
	wideRange := decision(1, "range", "203.0.113.0/24", "ban")
	narrowRange := decision(2, "range", "203.0.113.0/25", "ban")
	exactIP := decision(3, "ip", "203.0.113.10", "ban")
	equallySpecificNewerRange := decision(4, "range", "203.0.113.0/25", "ban")

	cache.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{wideRange, narrowRange, exactIP, equallySpecificNewerRange}})
	if got := cache.GetBan("203.0.113.10"); got != exactIP {
		t.Fatalf("expected exact IP decision, got %#v", got)
	}

	cache.Apply(&models.DecisionsStreamResponse{Deleted: []*models.Decision{exactIP}})
	if got := cache.GetBan("203.0.113.10"); got != equallySpecificNewerRange {
		t.Fatalf("expected deterministic most-specific range decision, got %#v", got)
	}
}

func TestCacheMatchesIPv4WrittenAsIPv6(t *testing.T) {
	cache := NewCache()
	ban := decision(1, "ip", "203.0.113.10", "ban")
	rangeBan := decision(2, "range", "198.51.100.0/24", "ban")
	cache.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{ban, rangeBan}})

	for _, ip := range []string{"::ffff:203.0.113.10", "::FFFF:203.0.113.10"} {
		if got := cache.GetBan(ip); got != ban {
			t.Errorf("GetBan(%s) = %#v, want the IPv4 ban", ip, got)
		}
	}
	if got := cache.GetBan("::ffff:198.51.100.77"); got != rangeBan {
		t.Errorf("mapped address missed the IPv4 range ban: %#v", got)
	}
	if got := cache.GetBan("::ffff:203.0.113.11"); got != nil {
		t.Errorf("unrelated mapped address was banned: %#v", got)
	}
	if got := cache.GetBan("not an ip"); got != nil {
		t.Errorf("garbage was banned: %#v", got)
	}
}

func TestCacheLenAndLastUpdate(t *testing.T) {
	cache := NewCache()
	if !cache.LastUpdate().IsZero() || cache.Len() != 0 {
		t.Fatal("a new cache should be empty and never updated")
	}
	// An empty response still proves that CrowdSec answered.
	cache.Apply(&models.DecisionsStreamResponse{})
	first := cache.LastUpdate()
	if first.IsZero() || cache.Len() != 0 {
		t.Fatalf("after an empty update: %v, %d", first, cache.Len())
	}
	a, b := decision(1, "ip", "203.0.113.10", "ban"), decision(2, "range", "198.51.100.0/24", "ban")
	cache.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{a, b}})
	if cache.Len() != 2 || cache.LastUpdate().Before(first) {
		t.Errorf("Len = %d, LastUpdate = %v", cache.Len(), cache.LastUpdate())
	}
	cache.Apply(&models.DecisionsStreamResponse{Deleted: []*models.Decision{a}})
	if cache.Len() != 1 {
		t.Errorf("Len after delete = %d", cache.Len())
	}
	cache.Apply(nil) // must not panic or count as an update
}
