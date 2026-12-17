package bouncer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
)

func probeCfg(url, key string) *config.PluginConfig {
	return &config.PluginConfig{AgentUrl: url, APIKey: key}
}

func TestDiagnose(t *testing.T) {
	var gotKey, gotMethod, gotPath string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotMethod, gotPath = r.Header.Get("X-Api-Key"), r.Method, r.URL.Path
		w.WriteHeader(status)
	}))
	defer srv.Close()

	d := Diagnose(context.Background(), probeCfg(srv.URL+"/", "secret"))
	if !d.OK || d.Code != "ok" {
		t.Errorf("ok case: %+v", d)
	}
	if gotKey != "secret" || gotMethod != http.MethodHead || gotPath != "/v1/decisions/stream" {
		t.Errorf("request was %s %s with key %q", gotMethod, gotPath, gotKey)
	}

	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		status = code
		if d := Diagnose(context.Background(), probeCfg(srv.URL, "bad")); d.OK || d.Code != "invalid_key" {
			t.Errorf("HTTP %d: %+v", code, d)
		}
	}
	status = http.StatusNotFound
	if d := Diagnose(context.Background(), probeCfg(srv.URL, "k")); d.OK || d.Code != "http_error" || !strings.Contains(d.Message, "404") {
		t.Errorf("404: %+v", d)
	}
}

func TestDiagnoseUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens any more
	d := Diagnose(context.Background(), probeCfg(url, "k"))
	if d.OK || d.Code != "unreachable" {
		t.Errorf("%+v", d)
	}
	if strings.Contains(d.Message, "k\"") {
		t.Error("the message must not repeat secrets")
	}
}

func TestDiagnoseTLSErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	if d := Diagnose(context.Background(), probeCfg(srv.URL, "k")); d.Code != "tls" {
		t.Errorf("an untrusted certificate must be reported as tls: %+v", d)
	}
	cfg := probeCfg(srv.URL, "k")
	cfg.LAPIInsecureSkipVerify = true
	if d := Diagnose(context.Background(), cfg); d.Code != "http_error" { // 404 from the handler: connected
		t.Errorf("with lapi_insecure_skip_verify: %+v", d)
	}
	cfg = probeCfg(srv.URL, "k")
	cfg.LAPICAPath = "/does/not/exist.pem"
	if d := Diagnose(context.Background(), cfg); d.Code != "tls" {
		t.Errorf("missing CA file: %+v", d)
	}
}
