package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/blockpage"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/bouncer"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/stats"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/update"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"
)

//go:embed www/*
var content embed.FS

const maxBody = 64 << 10

// Server serves the plugin UI and its JSON API. Everything that changes state is POST-only.
type Server struct {
	Logger  *logrus.Logger
	Manager *bouncer.Manager
}

// ConfigView is the configuration as the UI sees it. The API key is never returned.
type ConfigView struct {
	AgentURL               string   `json:"agent_url"`
	APIKeySet              bool     `json:"api_key_set"`
	APIKeyFromEnv          bool     `json:"api_key_from_env"`
	APIKeyEnvName          string   `json:"api_key_env_name"`
	StreamUpdateFrequency  string   `json:"stream_update_frequency"`
	LogLevel               string   `json:"log_level"`
	IsProxiedBehindCF      bool     `json:"is_proxied_behind_cloudflare"`
	IPSource               string   `json:"ip_source"`
	TrustedProxies         []string `json:"trusted_proxies"`
	AllowPrivateIPs        bool     `json:"allow_private_ips"`
	BlockMode              string   `json:"block_mode"`
	BlockPageFile          string   `json:"block_page_file"`
	Origins                []string `json:"origins"`
	LAPICAPath             string   `json:"lapi_ca_cert_path"`
	LAPICertPath           string   `json:"lapi_cert_path"`
	LAPIKeyPath            string   `json:"lapi_key_path"`
	LAPIInsecureSkipVerify bool     `json:"lapi_insecure_skip_verify"`
}

// ConfigUpdate is what the UI sends. A missing field stays unchanged; api_key "" keeps the
// current key.
type ConfigUpdate struct {
	AgentURL               *string   `json:"agent_url"`
	APIKey                 *string   `json:"api_key"`
	StreamUpdateFrequency  *string   `json:"stream_update_frequency"`
	LogLevel               *string   `json:"log_level"`
	IsProxiedBehindCF      *bool     `json:"is_proxied_behind_cloudflare"`
	IPSource               *string   `json:"ip_source"`
	TrustedProxies         *[]string `json:"trusted_proxies"`
	AllowPrivateIPs        *bool     `json:"allow_private_ips"`
	BlockMode              *string   `json:"block_mode"`
	BlockPageFile          *string   `json:"block_page_file"`
	Origins                *[]string `json:"origins"`
	LAPICAPath             *string   `json:"lapi_ca_cert_path"`
	LAPICertPath           *string   `json:"lapi_cert_path"`
	LAPIKeyPath            *string   `json:"lapi_key_path"`
	LAPIInsecureSkipVerify *bool     `json:"lapi_insecure_skip_verify"`
}

func viewOf(c *config.PluginConfig) ConfigView {
	return ConfigView{
		AgentURL: c.AgentUrl, APIKeySet: c.EffectiveAPIKey() != "" && c.EffectiveAPIKey() != config.PlaceholderAPIKey,
		APIKeyFromEnv: config.APIKeyFromEnv(), APIKeyEnvName: config.EnvAPIKey,
		StreamUpdateFrequency: c.StreamUpdateFrequency, LogLevel: c.LogLevelString,
		IsProxiedBehindCF: c.IsProxiedBehindCloudflare, IPSource: c.IPSource,
		TrustedProxies: nonNil(c.TrustedProxies), AllowPrivateIPs: c.PrivateAllowed(),
		BlockMode: c.BlockMode, BlockPageFile: c.BlockPageFile, Origins: nonNil(c.Origins),
		LAPICAPath: c.LAPICAPath, LAPICertPath: c.LAPICertPath, LAPIKeyPath: c.LAPIKeyPath,
		LAPIInsecureSkipVerify: c.LAPIInsecureSkipVerify,
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Apply returns a copy of base with the update merged in.
func (u ConfigUpdate) Apply(base *config.PluginConfig) *config.PluginConfig {
	c := base.Clone()
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = strings.TrimSpace(*src)
		}
	}
	set(&c.AgentUrl, u.AgentURL)
	if u.APIKey != nil && strings.TrimSpace(*u.APIKey) != "" {
		c.APIKey = strings.TrimSpace(*u.APIKey)
	}
	set(&c.StreamUpdateFrequency, u.StreamUpdateFrequency)
	set(&c.LogLevelString, u.LogLevel)
	if u.IsProxiedBehindCF != nil {
		c.IsProxiedBehindCloudflare = *u.IsProxiedBehindCF
	}
	set(&c.IPSource, u.IPSource)
	if u.TrustedProxies != nil {
		c.TrustedProxies = *u.TrustedProxies
	}
	if u.AllowPrivateIPs != nil {
		v := *u.AllowPrivateIPs
		c.AllowPrivateIPs = &v
	}
	set(&c.BlockMode, u.BlockMode)
	set(&c.BlockPageFile, u.BlockPageFile)
	if u.Origins != nil {
		c.Origins = *u.Origins
	}
	set(&c.LAPICAPath, u.LAPICAPath)
	set(&c.LAPICertPath, u.LAPICertPath)
	set(&c.LAPIKeyPath, u.LAPIKeyPath)
	if u.LAPIInsecureSkipVerify != nil {
		c.LAPIInsecureSkipVerify = *u.LAPIInsecureSkipVerify
	}
	return c
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// post wraps a handler so that only POST is accepted.
func post(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeErr(w, http.StatusMethodNotAllowed, errors.New("use POST"))
			return
		}
		h(w, r)
	}
}

func get(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", http.MethodGet)
			writeErr(w, http.StatusMethodNotAllowed, errors.New("use GET"))
			return
		}
		h(w, r)
	}
}

// StatusResponse is what /api/status returns.
type StatusResponse struct {
	bouncer.Status
	Version   string         `json:"version"`
	BlockPage blockpage.Info `json:"blockPage"`
	Config    ConfigView     `json:"config"`
	Hosts     any            `json:"allowHosts"`
	Allowlist []string       `json:"allowlist"`
	Stats     any            `json:"stats"`
	// ActiveBlocked is how many distinct IPs blocked in the last 24 hours (among the recent
	// blocks kept) still have an active ban in CrowdSec right now.
	ActiveBlocked int               `json:"activeBlocked"`
	Update        *UpdateInfo       `json:"update,omitempty"`
	Extra         map[string]string `json:"extra,omitempty"`
}

// UpdateInfo is the result of the (cached) version check.
type UpdateInfo struct {
	Latest     string `json:"latest,omitempty"`
	URL        string `json:"url,omitempty"`
	Newer      bool   `json:"newer"`
	CheckError string `json:"checkError,omitempty"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	m := s.Manager
	snap := m.Stats.Snapshot(15)
	writeJSON(w, http.StatusOK, StatusResponse{
		Status:        m.Status(),
		Version:       info.VERSION_STRING,
		BlockPage:     m.Page.Status(),
		Config:        viewOf(m.Config()),
		Hosts:         m.Allow.Hosts(),
		Allowlist:     nonNil(m.Allow.Entries()),
		Stats:         snap,
		ActiveBlocked: activeBlocked(snap.Recent, m.Cache().GetBan, time.Now()),
	})
}

// activeBlocked counts the distinct IPs blocked within the last 24 hours whose ban is still
// active according to lookup (the decision cache).
func activeBlocked(recent []stats.Block, lookup func(string) *models.Decision, now time.Time) int {
	seen := make(map[string]struct{})
	for _, b := range recent {
		if now.Sub(b.Time) > 24*time.Hour {
			continue
		}
		if _, ok := seen[b.IP]; ok {
			continue
		}
		if lookup(b.IP) != nil {
			seen[b.IP] = struct{}{}
		}
	}
	return len(seen)
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	out := UpdateInfo{}
	rel, err := s.Manager.Updates.Latest(ctx)
	if err != nil {
		out.CheckError = err.Error()
	} else {
		out.Latest, out.URL = rel.Tag, rel.URL
		out.Newer = update.Newer(rel.Tag, info.VERSION_STRING)
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": info.VERSION_STRING, "update": out})
}

func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, viewOf(s.Manager.Config()))
}

func (s *Server) handleConfigPost(w http.ResponseWriter, r *http.Request) {
	var u ConfigUpdate
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&u); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON: %w", err))
		return
	}
	next := u.Apply(s.Manager.Config())
	if err := s.Manager.Apply(next); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	s.Logger.Info("configuration updated from the UI")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": viewOf(s.Manager.Config()), "status": s.Manager.Status()})
}

func (s *Server) handleAllowAdd(w http.ResponseWriter, r *http.Request) {
	entry, err := s.Manager.Allow.Add(r.URL.Query().Get("ip"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": entry})
}

func (s *Server) handleAllowRemove(w http.ResponseWriter, r *http.Request) {
	removed, err := s.Manager.Allow.Remove(r.URL.Query().Get("ip"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	res := s.Manager.Check(r.URL.Query().Get("ip"))
	if !res.Valid {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "not a valid IP address", "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleBlockPage returns the page in use, or the built-in template with ?default=1, as JSON
// so the UI can show it inline (the plugin frame cannot open pop-ups or download files).
func (s *Server) handleBlockPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("default") == "1" {
		writeJSON(w, http.StatusOK, map[string]any{"html": blockpage.Builtin, "name": blockpage.DefaultFile})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"info": s.Manager.Page.Status(),
		"html": string(blockpage.Render(s.Manager.Page.Get(), blockpage.Values{
			IP: "203.0.113.10", Host: "example.com", Scenario: "crowdsecurity/ssh-bf", Time: time.Now(),
		})),
	})
}

// Handler builds the HTTP routes (without the embedded UI).
func (s *Server) Handler(mux *http.ServeMux) {
	p := info.UI_PATH + "api/"
	mux.HandleFunc(p+"status", get(s.handleStatus))
	mux.HandleFunc(p+"version", get(s.handleVersion))
	mux.HandleFunc(p+"config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.handleConfigPost(w, r)
			return
		}
		get(s.handleConfigGet)(w, r)
	})
	mux.HandleFunc(p+"allow-add", post(s.handleAllowAdd))
	mux.HandleFunc(p+"allow-remove", post(s.handleAllowRemove))
	mux.HandleFunc(p+"check-ip", get(s.handleCheck))
	mux.HandleFunc(p+"block-page", get(s.handleBlockPage))
}

// InitWebServer serves the plugin UI on 127.0.0.1:port and shuts it down with ctx.
func InitWebServer(logger *logrus.Logger, g *errgroup.Group, ctx context.Context, port int, m *bouncer.Manager) *http.Server {
	mux := http.DefaultServeMux
	embedWebRouter := zoraxy_plugin.NewPluginEmbedUIRouter(info.PLUGIN_ID, &content, info.WEB_ROOT, info.UI_PATH)
	embedWebRouter.AttachHandlerToMux(mux)
	(&Server{Logger: logger, Manager: m}).Handler(mux)

	serverAddr := fmt.Sprintf("127.0.0.1:%d", port)
	server := &http.Server{Addr: serverAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	g.Go(func() error {
		fmt.Printf("Zoraxy Crowdsec Bouncer started at http://%s%s\n", serverAddr, info.UI_PATH)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("web server failed: %w", err)
		}
		return nil
	})
	g.Go(func() error {
		<-ctx.Done()
		return ShutdownWebServer(server, 30*time.Second)
	})
	return server
}

// ShutdownWebServer gracefully shuts down the web server with a timeout
func ShutdownWebServer(server *http.Server, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	logrus.Info("Shutting down web server...")
	if err := server.Shutdown(ctx); err != nil {
		return fmt.Errorf("web server shutdown failed: %w", err)
	}
	logrus.Info("Web server shutdown complete")
	return nil
}
