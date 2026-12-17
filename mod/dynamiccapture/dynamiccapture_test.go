package dynamiccapture

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/bouncer"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

var registerMetrics sync.Once

type env struct {
	h   *Handler
	dir string
}

// newEnv builds a Manager that is not connected to any CrowdSec: the tests load decisions into
// its cache directly.
func newEnv(t *testing.T, mutate func(*config.PluginConfig), zoraxyVersion string) *env {
	t.Helper()
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil { // config.yaml is written to the working directory
		t.Fatal(err)
	}
	cfg := &config.PluginConfig{AgentUrl: "http://127.0.0.1:8080"}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.PostProcess(); err != nil {
		t.Fatal(err)
	}
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	registerMetrics.Do(func() { /* the metrics handler works without registration */ })
	m, err := bouncer.New(bouncer.Options{Logger: logger, Config: cfg, ZoraxyVersion: zoraxyVersion, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	return &env{h: NewHandler(logger, m), dir: dir}
}

func str(s string) *string { return &s }

func (e *env) ban(id int64, scope, value, scenario string) {
	e.h.Manager.Cache().Apply(&models.DecisionsStreamResponse{New: []*models.Decision{{
		ID: id, Scope: str(scope), Value: str(value), Type: str("ban"), Origin: str("crowdsec"), Scenario: str(scenario),
	}}})
}

// request builds the payload Zoraxy would send, going through the same JSON decoding.
func request(t *testing.T, remote, clientIP, host string, headers map[string][]string) *plugin.DynamicSniffForwardRequest {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"hostname": host, "remote_addr": remote, "client_ip": clientIP, "header": headers, "request_uri": "/x",
	})
	p, err := plugin.DecodeForwardRequestPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestSniffBlocksBannedAddress(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	e.ban(1, "ip", "203.0.113.10", "crowdsecurity/ssh-bf")

	if got := e.h.Sniff(request(t, "203.0.113.10:5000", "", "a.example.com", nil)); got != plugin.SniffResultAccept {
		t.Errorf("banned address: result %v, want accept", got)
	}
	if got := e.h.Sniff(request(t, "203.0.113.11:5000", "", "a.example.com", nil)); got != plugin.SniffResultSkip {
		t.Errorf("clean address: result %v, want skip", got)
	}
	snap := e.h.Manager.Stats.Snapshot(5)
	if snap.ProcessedTotal != 2 || snap.BlockedTotal != 1 || snap.Recent[0].Scenario != "crowdsecurity/ssh-bf" || snap.Recent[0].IP != "203.0.113.10" {
		t.Errorf("stats = %+v", snap)
	}
}

// The core of the security fix: headers written by the client must not hide a banned address.
func TestSniffIgnoresSpoofedForwardingHeaders(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	e.ban(1, "ip", "203.0.113.10", "s")
	spoof := map[string][]string{
		"X-Forwarded-For": {"198.51.100.1"}, "X-Real-Ip": {"198.51.100.1"}, "Cf-Connecting-Ip": {"198.51.100.1"},
	}
	if got := e.h.Sniff(request(t, "203.0.113.10:5000", "", "a.example.com", spoof)); got != plugin.SniffResultAccept {
		t.Errorf("a banned client escaped by sending headers: result %v", got)
	}
	// ...and with Zoraxy's own resolved address.
	if got := e.h.Sniff(request(t, "203.0.113.10:5000", "203.0.113.10", "a.example.com", spoof)); got != plugin.SniffResultAccept {
		t.Errorf("a banned client escaped by sending headers (ClientIP): result %v", got)
	}
}

func TestSniffBehindCloudflare(t *testing.T) {
	e := newEnv(t, func(c *config.PluginConfig) { c.IsProxiedBehindCloudflare = true }, "3.3.4")
	e.ban(1, "ip", "203.0.113.10", "s")
	cfPeer := "172.69.10.20:4444"
	if got := e.h.Sniff(request(t, cfPeer, "", "a.example.com", map[string][]string{"Cf-Connecting-Ip": {"203.0.113.10"}})); got != plugin.SniffResultAccept {
		t.Errorf("banned visitor behind Cloudflare: result %v", got)
	}
	if got := e.h.Sniff(request(t, cfPeer, "", "a.example.com", map[string][]string{"Cf-Connecting-Ip": {"203.0.113.99"}})); got != plugin.SniffResultSkip {
		t.Errorf("clean visitor behind Cloudflare: result %v", got)
	}
	// Zoraxy 3.3.5+ without a trusted-proxy rule reports the Cloudflare address: still works.
	if got := e.h.Sniff(request(t, cfPeer, "172.69.10.20", "a.example.com", map[string][]string{"Cf-Connecting-Ip": {"203.0.113.10"}})); got != plugin.SniffResultAccept {
		t.Errorf("ClientIP == Cloudflare peer: result %v", got)
	}
}

func TestSniffExemptions(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	e.ban(1, "range", "203.0.113.0/24", "s")
	e.ban(2, "range", "192.168.0.0/16", "s")
	if _, err := e.h.Manager.Allow.Add("203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if got := e.h.Sniff(request(t, "203.0.113.7:1", "", "a.example.com", nil)); got != plugin.SniffResultSkip {
		t.Errorf("allowlisted address was blocked: %v", got)
	}
	if got := e.h.Sniff(request(t, "203.0.113.8:1", "", "a.example.com", nil)); got != plugin.SniffResultAccept {
		t.Errorf("neighbour of the allowlisted address should still be blocked: %v", got)
	}
	if got := e.h.Sniff(request(t, "192.168.1.5:1", "", "a.example.com", nil)); got != plugin.SniffResultSkip {
		t.Errorf("private address was blocked: %v", got)
	}
	if e.h.Manager.Stats.Snapshot(1).BlockedTotal != 1 {
		t.Error("an exempt request was counted as blocked")
	}
}

func TestSniffPrivateCanBeBlockedWhenConfigured(t *testing.T) {
	off := false
	e := newEnv(t, func(c *config.PluginConfig) { c.AllowPrivateIPs = &off }, "3.3.5")
	e.ban(1, "range", "192.168.0.0/16", "s")
	if got := e.h.Sniff(request(t, "192.168.1.5:1", "", "a.example.com", nil)); got != plugin.SniffResultAccept {
		t.Errorf("allow_private_ips: false should block private addresses: %v", got)
	}
}

func TestSniffIPv4MappedAddressIsBlocked(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	e.ban(1, "ip", "203.0.113.10", "s")
	if got := e.h.Sniff(request(t, "[::ffff:203.0.113.10]:5000", "", "a.example.com", nil)); got != plugin.SniffResultAccept {
		t.Errorf("IPv4-mapped IPv6 address escaped the IPv4 ban: %v", got)
	}
}

func TestSniffWithoutAddressSkips(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	if got := e.h.Sniff(request(t, "", "", "a.example.com", nil)); got != plugin.SniffResultSkip {
		t.Errorf("result %v", got)
	}
}

func TestSniffHostLabelsAreBounded(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	for i := 0; i < 400; i++ {
		e.h.Sniff(request(t, "198.51.100.1:1", "", "h"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+".example.com", nil))
	}
	if n := len(e.h.Manager.Stats.Snapshot(0).Processed); n > 201 {
		t.Errorf("%d host labels", n)
	}
}

func TestDenyMode(t *testing.T) {
	deny := func(c *config.PluginConfig) { c.BlockMode = config.BlockModeDeny }

	e := newEnv(t, deny, "3.3.6")
	e.ban(1, "ip", "203.0.113.10", "crowdsecurity/http probing")
	got := e.h.Sniff(request(t, "203.0.113.10:5000", "", "a.example.com", nil))
	if got != plugin.SniffResultDeny {
		t.Fatalf("deny mode on a supporting Zoraxy: %v", got)
	}
	if e.h.Pending.Len() != 0 {
		t.Error("deny mode should not wait for a capture request")
	}

	// An older Zoraxy would let a "deny" through, so the plugin must fall back to capture.
	old := newEnv(t, deny, "3.3.5")
	old.ban(1, "ip", "203.0.113.10", "s")
	if got := old.h.Sniff(request(t, "203.0.113.10:5000", "", "a.example.com", nil)); got != plugin.SniffResultAccept {
		t.Errorf("deny mode on an old Zoraxy must fall back to accept, got %v", got)
	}
	unknown := newEnv(t, deny, "")
	unknown.ban(1, "ip", "203.0.113.10", "s")
	if got := unknown.h.Sniff(request(t, "203.0.113.10:5000", "", "a.example.com", nil)); got != plugin.SniffResultAccept {
		t.Errorf("deny mode with an unknown Zoraxy version must fall back to accept, got %v", got)
	}
}

func TestDenyReason(t *testing.T) {
	for in, want := range map[string]string{
		"": "crowdsec", "crowdsecurity/ssh-bf": "crowdsec-crowdsecurity-ssh-bf", "a b\r\nX: y": "crowdsec-a-b--X--y",
	} {
		if got := denyReason(in); got != want {
			t.Errorf("denyReason(%q) = %q, want %q", in, got, want)
		}
	}
	if got := denyReason(strings.Repeat("x", 200)); len(got) != 64 {
		t.Errorf("long reason has %d chars", len(got))
	}
}

func TestCaptureShowsRealIPAndScenario(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	os.WriteFile(filepath.Join(e.dir, "block.html"), []byte("<p>{{IP}} / {{SCENARIO}} / {{HOST}}</p>"), 0o644)
	e.h.Manager.Page.Invalidate()
	e.h.Pending.Put("req-1", BlockInfo{IP: "203.0.113.10", Scenario: "crowdsecurity/<b>ssh-bf"})

	req := httptest.NewRequest("GET", "http://a.example.com/path", nil)
	req.Header.Set("X-Zoraxy-RequestID", "req-1")
	rec := httptest.NewRecorder()
	e.h.Capture(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q (it must be set before WriteHeader)", ct)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers = %v", rec.Header())
	}
	if want := "<p>203.0.113.10 / crowdsecurity/&lt;b&gt;ssh-bf / a.example.com</p>"; rec.Body.String() != want {
		t.Errorf("body = %q, want %q", rec.Body.String(), want)
	}
	if e.h.Pending.Len() != 0 {
		t.Error("the pending entry was not consumed")
	}
}

func TestCaptureWithoutSniffInfoStillBlocks(t *testing.T) {
	e := newEnv(t, nil, "3.3.5")
	rec := httptest.NewRecorder()
	e.h.Capture(rec, httptest.NewRequest("GET", "http://a.example.com/", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "403 Forbidden") {
		t.Errorf("status %d body %q", rec.Code, rec.Body.String())
	}
}

func TestPending(t *testing.T) {
	p := NewPending()
	now := time.Now()
	p.now = func() time.Time { return now }
	p.Put("", BlockInfo{IP: "x"})
	if p.Len() != 0 {
		t.Error("an empty id was stored")
	}
	p.Put("a", BlockInfo{IP: "1.1.1.1"})
	if info, ok := p.Take("a"); !ok || info.IP != "1.1.1.1" {
		t.Errorf("Take = %+v, %v", info, ok)
	}
	if _, ok := p.Take("a"); ok {
		t.Error("an entry was returned twice")
	}
	p.Put("b", BlockInfo{IP: "2.2.2.2"})
	now = now.Add(pendingTTL + time.Second)
	if _, ok := p.Take("b"); ok {
		t.Error("an expired entry was returned")
	}
	// A flood without capture requests cannot grow the store without limit.
	for i := 0; i < pendingMax*2; i++ {
		p.Put(string(rune(i+1000))+"-"+time.Duration(i).String(), BlockInfo{})
	}
	if p.Len() > pendingMax {
		t.Errorf("%d entries", p.Len())
	}
	now = now.Add(time.Hour)
	p.Put("fresh", BlockInfo{IP: "3.3.3.3"}) // expired entries are cleaned when it fills up
	if _, ok := p.Take("fresh"); !ok {
		t.Error("a fresh entry was refused after the flood expired")
	}
}
