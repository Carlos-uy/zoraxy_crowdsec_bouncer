package stats

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestHostLabels(t *testing.T) {
	s := Open("", nil)
	for in, want := range map[string]string{
		"Example.COM": "example.com", "example.com:8443": "example.com", "[2001:db8::1]:443": "2001:db8::1",
		"": "unknown", "  ": "unknown", "example.com.": "example.com",
	} {
		if got := s.Host(in); got != want {
			t.Errorf("Host(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHostCardinalityIsBounded(t *testing.T) {
	s := Open("", nil)
	for i := 0; i < MaxHosts+50; i++ {
		h := s.Host(fmt.Sprintf("h%d.example.com", i))
		s.Processed(h)
	}
	if got := s.Host("brand-new.example.com"); got != OtherHost {
		t.Errorf("new host after the limit = %q, want %q", got, OtherHost)
	}
	if got := s.Host("h3.example.com"); got != "h3.example.com" {
		t.Errorf("known host after the limit = %q", got)
	}
	if n := len(s.Snapshot(0).Processed); n > MaxHosts+1 {
		t.Errorf("%d host labels", n)
	}
}

func TestCountersRecentAndTop(t *testing.T) {
	s := Open("", nil)
	for i := 0; i < 5; i++ {
		s.Processed("a.example.com")
	}
	s.Processed("b.example.com")
	for i := 0; i < MaxRecent+25; i++ {
		ip := "203.0.113.1"
		if i%3 == 0 {
			ip = "203.0.113.2"
		}
		s.Blocked(Block{IP: ip, Host: "a.example.com", Scenario: fmt.Sprint("n", i)})
	}
	snap := s.Snapshot(5)
	if snap.ProcessedTotal != 6 || snap.BlockedTotal != int64(MaxRecent+25) || snap.Processed["a.example.com"] != 5 {
		t.Errorf("counters = %+v", snap)
	}
	if len(snap.Recent) != MaxRecent {
		t.Fatalf("recent = %d", len(snap.Recent))
	}
	if snap.Recent[0].Scenario != fmt.Sprint("n", MaxRecent+24) || snap.Recent[MaxRecent-1].Scenario != fmt.Sprint("n", 25) {
		t.Errorf("recent not newest first: %s ... %s", snap.Recent[0].Scenario, snap.Recent[MaxRecent-1].Scenario)
	}
	if len(snap.TopIPs) != 2 || snap.TopIPs[0].IP != "203.0.113.1" || snap.TopIPs[0].Count+snap.TopIPs[1].Count != int64(MaxRecent+25) {
		t.Errorf("top = %+v", snap.TopIPs)
	}
	if len(s.Snapshot(1).TopIPs) != 1 {
		t.Error("topN not honoured")
	}
}

func TestPersistenceAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	s := Open(path, nil)
	s.Processed("a.example.com")
	s.Processed("a.example.com")
	for i := 0; i < MaxRecent+10; i++ {
		s.Blocked(Block{IP: fmt.Sprintf("203.0.113.%d", i%7), Host: "a.example.com", Scenario: fmt.Sprint("n", i)})
	}
	want := s.Snapshot(10)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("stat = %v, %v", st, err)
	}

	got := Open(path, nil).Snapshot(10)
	if got.ProcessedTotal != want.ProcessedTotal || got.BlockedTotal != want.BlockedTotal {
		t.Errorf("totals after restart: %v, want %v", got, want)
	}
	if len(got.Recent) != MaxRecent || got.Recent[0].Scenario != want.Recent[0].Scenario || got.Recent[MaxRecent-1].Scenario != want.Recent[MaxRecent-1].Scenario {
		t.Error("recent blocks differ after restart")
	}
	if len(got.TopIPs) != len(want.TopIPs) || got.TopIPs[0] != want.TopIPs[0] {
		t.Errorf("top IPs differ: %+v vs %+v", got.TopIPs, want.TopIPs)
	}

	// New blocks after a restart continue in order (the ring buffer position was restored).
	r := Open(path, nil)
	r.Blocked(Block{IP: "203.0.113.200", Host: "a.example.com", Scenario: "after"})
	snap := r.Snapshot(1)
	if snap.Recent[0].Scenario != "after" || snap.Recent[1].Scenario != want.Recent[0].Scenario || len(snap.Recent) != MaxRecent {
		t.Errorf("recent after restart: first %q second %q len %d", snap.Recent[0].Scenario, snap.Recent[1].Scenario, len(snap.Recent))
	}
}

func TestFlushOnlyWhenDirty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	s := Open(path, nil)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("an unchanged store wrote a file")
	}
	s.Processed("a.example.com")
	s.Flush()
	st1, _ := os.Stat(path)
	time.Sleep(20 * time.Millisecond)
	s.Flush() // nothing changed: must not rewrite
	st2, _ := os.Stat(path)
	if !st1.ModTime().Equal(st2.ModTime()) {
		t.Error("the file was rewritten although nothing changed")
	}
}

func TestCorruptFileIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	os.WriteFile(path, []byte("{broken"), 0o600)
	var logged string
	s := Open(path, func(f string, a ...any) { logged = fmt.Sprintf(f, a...) })
	if s.Snapshot(1).BlockedTotal != 0 || logged == "" {
		t.Errorf("corrupt file: logged %q", logged)
	}
}

func TestTopIsPruned(t *testing.T) {
	s := Open("", nil)
	for i := 0; i < maxTop+500; i++ {
		s.Blocked(Block{IP: fmt.Sprintf("ip-%d", i), Host: "h"})
	}
	if len(s.top) > maxTop {
		t.Errorf("top has %d entries", len(s.top))
	}
	// A heavy hitter survives pruning.
	for i := 0; i < 50; i++ {
		s.Blocked(Block{IP: "heavy", Host: "h"})
	}
	for i := 0; i < maxTop; i++ {
		s.Blocked(Block{IP: fmt.Sprintf("more-%d", i), Host: "h"})
	}
	if s.Snapshot(1).TopIPs[0].IP != "heavy" {
		t.Errorf("top = %+v", s.Snapshot(1).TopIPs)
	}
}

func TestConcurrentUse(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "stats.json"), nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				h := s.Host(fmt.Sprintf("h%d.example.com", i%10))
				s.Processed(h)
				if i%5 == 0 {
					s.Blocked(Block{IP: fmt.Sprintf("203.0.113.%d", g), Host: h})
				}
				if i%100 == 0 {
					s.Snapshot(5)
					s.Flush()
				}
			}
		}(g)
	}
	wg.Wait()
	if snap := s.Snapshot(0); snap.ProcessedTotal != 4000 || snap.BlockedTotal != 800 {
		t.Errorf("totals = %v", snap)
	}
}

func TestRunFlushesOnShutdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	s := Open(path, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	s.Blocked(Block{IP: "203.0.113.9", Host: "h"})
	cancel()
	<-done
	if Open(path, nil).Snapshot(1).BlockedTotal != 1 {
		t.Error("counters were not saved on shutdown")
	}
}
