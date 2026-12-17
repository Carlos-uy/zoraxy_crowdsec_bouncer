package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestParseAndCompare(t *testing.T) {
	for in, want := range map[string]Version{
		"v1.2.4": {1, 2, 4}, "1.2.4": {1, 2, 4}, "v3.3.6-rc1": {3, 3, 6}, " v10.0.1 ": {10, 0, 1}, "1.2.3+build": {1, 2, 3},
	} {
		if got, ok := ParseVersion(in); !ok || got != want {
			t.Errorf("ParseVersion(%q) = %v, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "v1.2", "1.2.3.4", "a.b.c", "v1.2.x", "-1.2.3"} {
		if _, ok := ParseVersion(bad); ok {
			t.Errorf("ParseVersion(%q) succeeded", bad)
		}
	}
	for _, tc := range []struct {
		latest, cur string
		newer       bool
	}{
		{"v1.2.10", "v1.2.9", true}, // numeric, not alphabetical
		{"v1.2.4", "v1.2.4", false},
		{"v1.2.3", "v1.2.4", false}, // installed is newer (a fork build): no banner
		{"v2.0.0", "v1.9.9", true},
		{"junk", "v1.0.0", false},
	} {
		if got := Newer(tc.latest, tc.cur); got != tc.newer {
			t.Errorf("Newer(%q, %q) = %v", tc.latest, tc.cur, got)
		}
	}
	if !AtLeast("3.3.6", "3.3.6") || !AtLeast("3.4.0", "3.3.6") || AtLeast("3.3.5", "3.3.6") || AtLeast("dev", "3.3.6") || AtLeast("", "3.3.6") {
		t.Error("AtLeast gave a wrong answer")
	}
}

func fakeGitHub(t *testing.T, status int, body string, hits *atomic.Int32) *Checker {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/repos/o/r/releases" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c := NewChecker("o/r")
	c.baseURL = srv.URL
	return c
}

func TestLatestPicksHighestVersionAndCaches(t *testing.T) {
	var hits atomic.Int32
	c := fakeGitHub(t, 200, `[
		{"tag_name":"v1.2.9","html_url":"https://x/9","draft":false},
		{"tag_name":"v1.2.10","html_url":"https://x/10","draft":false},
		{"tag_name":"v9.9.9","html_url":"https://x/draft","draft":true},
		{"tag_name":"nightly","html_url":"https://x/n","draft":false}]`, &hits)
	for i := 0; i < 5; i++ {
		rel, err := c.Latest(context.Background())
		if err != nil || rel.Tag != "v1.2.10" || rel.URL != "https://x/10" {
			t.Fatalf("Latest = %+v, %v", rel, err)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("GitHub was asked %d times, want 1", hits.Load())
	}
}

func TestErrorsAreCachedToo(t *testing.T) {
	var hits atomic.Int32
	c := fakeGitHub(t, 403, `rate limited`, &hits)
	for i := 0; i < 5; i++ {
		if _, err := c.Latest(context.Background()); err == nil {
			t.Fatal("expected an error")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("a failing GitHub was hit %d times, want 1", hits.Load())
	}
	var h2 atomic.Int32
	if _, err := fakeGitHub(t, 200, `[]`, &h2).Latest(context.Background()); err == nil {
		t.Error("no releases should be an error")
	}
	if _, err := fakeGitHub(t, 200, `{"not":"a list"}`, &h2).Latest(context.Background()); err == nil {
		t.Error("a malformed answer should be an error")
	}
}

func TestLatestConcurrent(t *testing.T) {
	var hits atomic.Int32
	c := fakeGitHub(t, 200, `[{"tag_name":"v1.0.0","html_url":"u"}]`, &hits)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rel, err := c.Latest(context.Background()); err != nil || rel.Tag != "v1.0.0" {
				t.Errorf("Latest = %+v, %v", rel, err)
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Errorf("hits = %d, want 1", hits.Load())
	}
}
