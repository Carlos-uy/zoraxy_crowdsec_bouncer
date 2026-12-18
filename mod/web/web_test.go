package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/bouncer"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/stats"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

func newServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	cfg := &config.PluginConfig{AgentUrl: "http://127.0.0.1:1"}
	if err := cfg.PostProcess(); err != nil {
		t.Fatal(err)
	}
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	m, err := bouncer.New(bouncer.Options{Logger: logger, Config: cfg, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Logger: logger, Manager: m}
	mux := http.NewServeMux()
	s.Handler(mux)
	return s, mux
}

func do(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStateChangingEndpointsArePOSTOnly(t *testing.T) {
	_, h := newServer(t)
	for _, p := range []string{"/api/allow-add?ip=203.0.113.1", "/api/allow-remove?ip=203.0.113.1", "/api/config"} {
		if p != "/api/config" {
			if rec := do(h, http.MethodGet, p, ""); rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("GET %s = %d", p, rec.Code)
			}
		}
	}
	if rec := do(h, http.MethodPut, "/api/config", "{}"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT config = %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/status", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d", rec.Code)
	}
}

func TestStatusNeverContainsTheAPIKey(t *testing.T) {
	s, h := newServer(t)
	rec := do(h, http.MethodPost, "/api/config", `{"api_key":"super-secret-key-123","agent_url":"http://127.0.0.1:1"}`)
	if rec.Code != 200 {
		t.Fatalf("config POST = %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"/api/status", "/api/config"} {
		out := do(h, http.MethodGet, p, "").Body.String()
		if strings.Contains(out, "super-secret") {
			t.Errorf("%s leaks the API key", p)
		}
	}
	var st StatusResponse
	if err := json.Unmarshal(do(h, http.MethodGet, "/api/status", "").Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Config.APIKeySet || st.Onboarding {
		t.Errorf("status after setting the key: %+v", st.Status)
	}
	if s.Manager.Config().APIKey != "super-secret-key-123" {
		t.Error("key not stored")
	}
	if fi, err := os.Stat("config.yaml"); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("config.yaml: %v %v", fi, err)
	}
}

func TestConfigValidationAndKeepKey(t *testing.T) {
	s, h := newServer(t)
	do(h, http.MethodPost, "/api/config", `{"api_key":"k1"}`)
	if rec := do(h, http.MethodPost, "/api/config", `{"agent_url":"ftp://x"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid URL accepted: %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/config", `{"unknown_field":1}`); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field accepted: %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/config", `{"ip_source":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid ip_source accepted: %d", rec.Code)
	}
	if got := s.Manager.Config().IPSource; got == "bogus" {
		t.Error("an invalid config was applied")
	}
	if rec := do(h, http.MethodPost, "/api/config", `{"api_key":"","log_level":"info"}`); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if s.Manager.Config().APIKey != "k1" {
		t.Error("an empty api_key must keep the current key")
	}
}

func TestAllowlistAndCheck(t *testing.T) {
	s, h := newServer(t)
	s.Manager.Cache().Apply(&models.DecisionsStreamResponse{New: []*models.Decision{{
		ID: 1, Scope: ptr("ip"), Value: ptr("203.0.113.10"), Type: ptr("ban"), Origin: ptr("crowdsec"), Scenario: ptr("x/y"),
	}}})
	var res struct {
		Banned   bool   `json:"banned"`
		Exempt   string `json:"exempt"`
		Scenario string `json:"scenario"`
	}
	get := func() {
		res.Banned, res.Exempt, res.Scenario = false, "", ""
		_ = json.Unmarshal(do(h, http.MethodGet, "/api/check-ip?ip=203.0.113.10", "").Body.Bytes(), &res)
	}
	get()
	if !res.Banned || res.Exempt != "" || res.Scenario != "x/y" {
		t.Errorf("check = %+v", res)
	}
	if rec := do(h, http.MethodPost, "/api/allow-add?ip=203.0.113.10", ""); rec.Code != 200 {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	get()
	if res.Exempt != "allowlist" {
		t.Errorf("check after add = %+v", res)
	}
	if rec := do(h, http.MethodPost, "/api/allow-add?ip=0.0.0.0/0", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("a range matching everyone was accepted: %d", rec.Code)
	}
	if rec := do(h, http.MethodPost, "/api/allow-remove?ip=203.0.113.10", ""); rec.Code != 200 {
		t.Errorf("remove = %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/api/check-ip?ip=nope", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid IP = %d", rec.Code)
	}
}

func TestBlockPageEndpoint(t *testing.T) {
	_, h := newServer(t)
	var out struct{ HTML string }
	rec := do(h, http.MethodGet, "/api/block-page", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !strings.Contains(out.HTML, "203.0.113.10") {
		t.Errorf("preview lacks the sample IP: %q", out.HTML)
	}
	rec = do(h, http.MethodGet, "/api/block-page?default=1", "")
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !strings.Contains(out.HTML, "{{IP}}") {
		t.Error("the template must keep its placeholders")
	}
}

func ptr(s string) *string { return &s }

func TestActiveBlocked(t *testing.T) {
	now := time.Now()
	active := map[string]bool{"198.51.100.1": true, "198.51.100.2": true}
	lookup := func(ip string) *models.Decision {
		if active[ip] {
			return &models.Decision{}
		}
		return nil
	}
	recent := []stats.Block{
		{Time: now.Add(-time.Hour), IP: "198.51.100.1"},
		{Time: now.Add(-2 * time.Hour), IP: "198.51.100.1"},  // same IP, counted once
		{Time: now.Add(-3 * time.Hour), IP: "198.51.100.9"},  // ban already removed
		{Time: now.Add(-30 * time.Hour), IP: "198.51.100.2"}, // older than 24 h
	}
	if got := activeBlocked(recent, lookup, now); got != 1 {
		t.Fatalf("activeBlocked = %d, want 1", got)
	}
}
