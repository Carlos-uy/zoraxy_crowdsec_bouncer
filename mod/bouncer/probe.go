package bouncer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
)

// The stream client only writes failures to the log, so the UI could not say why nothing
// arrives. The probe asks the Local API a question that needs the bouncer key (HEAD
// /v1/decisions/stream, which the API documents for bouncer keys) and turns the answer into a
// short explanation.

// Diagnosis is the result of the last probe.
type Diagnosis struct {
	Checked time.Time `json:"checked"`
	OK      bool      `json:"ok"`
	Code    string    `json:"code"`    // ok, unreachable, tls, invalid_key, http_error
	Message string    `json:"message"` // human readable
	Latency int64     `json:"latencyMs"`
}

const probeEvery = 30 * time.Second

// Diagnose probes the Local API with cfg. It never returns an error: a failure is the result.
func Diagnose(ctx context.Context, cfg *config.PluginConfig) Diagnosis {
	d := Diagnosis{Checked: time.Now()}
	client, err := httpClient(cfg)
	if err != nil {
		d.Code, d.Message = "tls", "cannot use the TLS files: "+err.Error()
		return d
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	url := strings.TrimRight(cfg.AgentUrl, "/") + "/v1/decisions/stream"
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		d.Code, d.Message = "unreachable", "invalid LAPI URL: "+err.Error()
		return d
	}
	req.Header.Set("X-Api-Key", cfg.EffectiveAPIKey())
	req.Header.Set("User-Agent", info.BOUNCER_USER_AGENT)

	start := time.Now()
	resp, err := client.Do(req)
	d.Latency = time.Since(start).Milliseconds()
	if err != nil {
		d.Code, d.Message = classify(err)
		return d
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		d.OK, d.Code, d.Message = true, "ok", "CrowdSec answered and accepted the API key"
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		d.Code, d.Message = "invalid_key", fmt.Sprintf("CrowdSec is reachable but refused the API key (HTTP %d): check api_key, or whether the bouncer was deleted with cscli", resp.StatusCode)
	default:
		d.Code, d.Message = "http_error", fmt.Sprintf("CrowdSec answered HTTP %d: is agent_url really the Local API (usually port 8080)?", resp.StatusCode)
	}
	return d
}

func classify(err error) (code, msg string) {
	var cert x509.UnknownAuthorityError
	var host x509.HostnameError
	var inval x509.CertificateInvalidError
	switch {
	case errors.As(err, &cert), errors.As(err, &host), errors.As(err, &inval):
		return "tls", "TLS certificate problem: " + err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "unreachable", "CrowdSec did not answer within 8 seconds: check agent_url and the network between both containers"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "unreachable", "cannot resolve the host of agent_url: " + dns.Name
	}
	if errors.Is(err, context.Canceled) {
		return "unreachable", "check cancelled"
	}
	return "unreachable", "cannot connect to CrowdSec: " + trimErr(err)
}

func trimErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && strings.Contains(s, "dial tcp") {
		return s[strings.Index(s, "dial tcp"):]
	}
	return s
}

// httpClient builds a client with the same TLS options the stream uses.
func httpClient(cfg *config.PluginConfig) (*http.Client, error) {
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if cfg.LAPIInsecureSkipVerify {
		tr.TLSClientConfig.InsecureSkipVerify = true
	}
	if cfg.LAPICAPath != "" {
		pem, err := os.ReadFile(cfg.LAPICAPath)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificate found in lapi_ca_cert_path")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	if cfg.LAPICertPath != "" && cfg.LAPIKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(cfg.LAPICertPath, cfg.LAPIKeyPath)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, nil
}

// probeLoop keeps the diagnosis fresh while the plugin is configured.
func (m *Manager) probeLoop(ctx context.Context) {
	t := time.NewTicker(probeEvery)
	defer t.Stop()
	for {
		m.probeOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.probeNow:
		}
	}
}

func (m *Manager) probeOnce(ctx context.Context) {
	cfg := m.Config()
	if len(cfg.MissingRequiredFields()) > 0 {
		m.diag.Store(nil)
		return
	}
	d := Diagnose(ctx, cfg)
	m.diag.Store(&d)
}

// Diagnosis returns the last probe result (nil before the first probe or while unconfigured).
func (m *Manager) Diagnosis() *Diagnosis { return m.diag.Load() }
