package allowlist

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestCanonical(t *testing.T) {
	good := map[string]string{
		"203.0.113.5":          "203.0.113.5",
		" 203.0.113.0/24 ":     "203.0.113.0/24",
		"203.0.113.77/24":      "203.0.113.0/24",
		"203.0.113.5/32":       "203.0.113.5",
		"2001:db8::1":          "2001:db8::1",
		"::ffff:203.0.113.5":   "203.0.113.5",
		"Home.Example.COM.":    "home.example.com",
		"my-router.dyndns.org": "my-router.dyndns.org",
	}
	for in, want := range good {
		got, err := Canonical(in)
		if err != nil || got != want {
			t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "  ", "0.0.0.0/0", "10.0.0.0/7", "::/0", "300.1.1.1", "1.2.3.4/33", "localhost", "a b.com", "-x.example.com", "1.2.3.4.5", "fe80::1%eth0", "http://x.com"} {
		if got, err := Canonical(bad); err == nil {
			t.Errorf("Canonical(%q) = %q, want an error", bad, got)
		}
	}
}

func TestAddRemoveContainsPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.json")
	l := New(path, nil, nil)
	if err := l.Load(); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"203.0.113.5", "198.51.100.0/24", "2001:db8::/32", "203.0.113.5"} {
		if _, err := l.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if got := l.Entries(); len(got) != 3 {
		t.Fatalf("entries = %v", got)
	}
	for ip, want := range map[string]bool{
		"203.0.113.5": true, "203.0.113.6": false, "198.51.100.200": true, "198.51.101.1": false,
		"2001:db8::99": true, "2001:db9::1": false, "::ffff:203.0.113.5": true,
	} {
		if got := l.Contains(addr(ip)); got != want {
			t.Errorf("Contains(%s) = %v, want %v", ip, got, want)
		}
	}

	// A new List reading the same file sees the same entries.
	l2 := New(path, nil, nil)
	if err := l2.Load(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(l.Entries(), l2.Entries()) {
		t.Errorf("reloaded %v, want %v", l2.Entries(), l.Entries())
	}

	if ok, err := l.Remove("198.51.100.77/24"); err != nil || !ok {
		t.Fatalf("Remove = %v, %v", ok, err)
	}
	if l.Contains(addr("198.51.100.200")) {
		t.Error("removed range still allowed")
	}
	if ok, _ := l.Remove("198.51.100.0/24"); ok {
		t.Error("removing twice reported success")
	}
	if _, err := l.Add("0.0.0.0/0"); err == nil {
		t.Error("the whole Internet was accepted")
	}
}

func TestLoadIgnoresInvalidEntriesAndMissingFile(t *testing.T) {
	dir := t.TempDir()
	l := New(filepath.Join(dir, "missing.json"), nil, nil)
	if err := l.Load(); err != nil || len(l.Entries()) != 0 {
		t.Fatalf("missing file: %v %v", err, l.Entries())
	}
	p := filepath.Join(dir, "a.json")
	os.WriteFile(p, []byte(`{"entries":["203.0.113.5","0.0.0.0/0","nope nope","Home.Example.com","203.0.113.5"]}`), 0o644)
	l = New(p, nil, nil)
	if err := l.Load(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"203.0.113.5", "home.example.com"}; !slices.Equal(l.Entries(), want) {
		t.Errorf("entries = %v, want %v", l.Entries(), want)
	}
	os.WriteFile(p, []byte(`{not json`), 0o644)
	if err := New(p, nil, nil).Load(); err == nil {
		t.Error("a corrupt file was accepted")
	}
}

func TestIsPrivate(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true, "127.0.0.1": true, "169.254.1.1": true,
		"100.64.0.1": true, "100.127.255.255": true, "100.128.0.1": false, "::1": true, "fd00::1": true,
		"fe80::1": true, "::ffff:192.168.1.1": true, "8.8.8.8": false, "2001:db8::1": false, "203.0.113.5": false,
	} {
		if got := IsPrivate(addr(ip)); got != want {
			t.Errorf("IsPrivate(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestReason(t *testing.T) {
	l := New("", nil, nil)
	l.Add("203.0.113.5")
	for _, tc := range []struct {
		ip      string
		private bool
		want    string
	}{
		{"203.0.113.5", false, "allowlist"},
		{"192.168.1.1", true, "private network"},
		{"192.168.1.1", false, ""},
		{"8.8.8.8", true, ""},
	} {
		if got := l.Reason(addr(tc.ip), tc.private); got != tc.want {
			t.Errorf("Reason(%s, %v) = %q, want %q", tc.ip, tc.private, got, tc.want)
		}
	}
}

// fakeDNS answers lookups from a table that tests can change.
type fakeDNS struct {
	mu    sync.Mutex
	table map[string][]netip.Addr
	fail  bool
}

func (f *fakeDNS) set(host string, ips ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.table[host] = nil
	for _, s := range ips {
		f.table[host] = append(f.table[host], addr(s))
	}
}

func (f *fakeDNS) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, errors.New("dns is down")
	}
	return f.table[host], nil
}

func TestHostNamesFollowDNS(t *testing.T) {
	dns := &fakeDNS{table: map[string][]netip.Addr{}}
	dns.set("home.example.com", "203.0.113.10")
	l := New("", dns.lookup, nil)
	if _, err := l.Add("home.example.com"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if l.Contains(addr("203.0.113.10")) {
		t.Error("allowed before the name was resolved")
	}
	l.Resolve(ctx)
	if !l.Contains(addr("203.0.113.10")) {
		t.Fatal("resolved address not allowed")
	}

	// The IP changes (dynamic DNS): the new address is allowed, the old one is not.
	dns.set("home.example.com", "203.0.113.99", "2001:db8::7")
	l.Resolve(ctx)
	if l.Contains(addr("203.0.113.10")) || !l.Contains(addr("203.0.113.99")) || !l.Contains(addr("2001:db8::7")) {
		t.Error("allowlist did not follow the DNS change")
	}

	// A failing lookup keeps the last good addresses and reports the error.
	dns.fail = true
	l.Resolve(ctx)
	if !l.Contains(addr("203.0.113.99")) {
		t.Error("last good address dropped after a failed lookup")
	}
	if hs := l.Hosts(); len(hs) != 1 || hs[0].Error == "" || len(hs[0].IPs) != 2 {
		t.Errorf("Hosts() = %+v", hs)
	}

	// An empty answer is an error too, and removing the name forgets its addresses.
	dns.fail = false
	dns.set("home.example.com")
	l.Resolve(ctx)
	if !l.Contains(addr("203.0.113.99")) {
		t.Error("empty answer dropped the last good addresses")
	}
	if ok, err := l.Remove("home.example.com"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if l.Contains(addr("203.0.113.99")) || len(l.Hosts()) != 0 {
		t.Error("removed host name is still allowed")
	}
}

func TestRunResolvesAtStartAndOnChange(t *testing.T) {
	dns := &fakeDNS{table: map[string][]netip.Addr{}}
	dns.set("a.example.com", "203.0.113.1")
	dns.set("b.example.com", "203.0.113.2")
	l := New("", dns.lookup, nil)
	l.Add("a.example.com")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor(t, func() bool { return l.Contains(addr("203.0.113.1")) })
	l.Add("b.example.com") // signals the loop, no need to wait five minutes
	waitFor(t, func() bool { return l.Contains(addr("203.0.113.2")) })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		sleepShort()
	}
	t.Fatal("condition not reached in time")
}
