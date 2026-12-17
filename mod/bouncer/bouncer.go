// Package bouncer owns everything that changes while the plugin runs: the configuration, the
// client-address resolver, the CrowdSec connection and the decision cache. The request handlers
// read it without locks (atomic pointers); the web UI can change the configuration and the
// connection to CrowdSec is restarted when needed, without restarting the plugin.
package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/allowlist"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/blockpage"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/clientip"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/metrics"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/stats"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/update"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
	"github.com/sirupsen/logrus"
)

// MinZoraxyForDeny is the first Zoraxy version where a sniff handler can reject a request itself.
const MinZoraxyForDeny = "3.3.6"

// Options are the things the Manager needs from main.
type Options struct {
	Logger        *logrus.Logger
	Config        *config.PluginConfig // already loaded and post-processed
	ZoraxyVersion string               // from Zoraxy's runtime constants, may be empty
	DataDir       string               // where config.yaml, stats.json, allowlist.json and block.html live
}

// Manager is the live state of the bouncer.
type Manager struct {
	logger  *logrus.Logger
	dataDir string
	zoraxy  string

	Stats   *stats.Store
	Allow   *allowlist.List
	Page    *blockpage.Page
	Metrics *metrics.MetricsHandler
	Updates *update.Checker

	cfg      atomic.Pointer[config.PluginConfig]
	resolver atomic.Pointer[clientip.Resolver]
	cache    atomic.Pointer[decisions.Cache]
	state    atomic.Pointer[state]
	diag     atomic.Pointer[Diagnosis]
	probeNow chan struct{} // asks the probe loop to run again (after a configuration change)

	mu      sync.Mutex // serialises Apply and the connection restarts
	ctx     context.Context
	cancel  context.CancelFunc // stops the current connection to CrowdSec
	started time.Time
}

type state struct {
	Running bool
	Error   string
	Since   time.Time
}

// New builds the Manager. Nothing is started until Start.
func New(o Options) (*Manager, error) {
	m := &Manager{logger: o.Logger, dataDir: o.DataDir, zoraxy: o.ZoraxyVersion, started: time.Now(), probeNow: make(chan struct{}, 1)}
	logf := func(format string, args ...any) { o.Logger.Infof(format, args...) }

	m.Stats = stats.Open(filepath.Join(o.DataDir, "stats.json"), logf)
	m.Allow = allowlist.New(filepath.Join(o.DataDir, "allowlist.json"), nil, logf)
	if err := m.Allow.Load(); err != nil {
		o.Logger.Warnf("%v", err)
	}
	m.Page = blockpage.New(o.DataDir, func() string { return m.Config().BlockPageFile }, logf)
	m.Metrics = metrics.NewMetricsHandler(o.Logger)
	m.Updates = update.NewChecker(info.PLUGIN_REPO)
	m.cache.Store(decisions.NewCache())
	m.state.Store(&state{Since: time.Now()})

	cfg := o.Config.Clone()
	if err := cfg.Validate(); err != nil {
		// Stay up so the UI can show the problem and let the user fix it.
		m.setState(false, "invalid configuration: "+strings.ReplaceAll(err.Error(), "\n", "; "))
		o.Logger.Errorf("invalid configuration, blocking is disabled until it is fixed: %v", err)
		m.cfg.Store(cfg)
		m.resolver.Store(fallbackResolver(cfg))
		return m, nil
	}
	m.install(cfg)
	return m, nil
}

// fallbackResolver is used while the configuration is invalid: only trust the direct peer.
func fallbackResolver(cfg *config.PluginConfig) *clientip.Resolver {
	r, _ := clientip.New("auto", cfg.IsProxiedBehindCloudflare, nil)
	return r
}

// install makes cfg the active configuration (it must be valid).
func (m *Manager) install(cfg *config.PluginConfig) {
	r, err := clientip.New(cfg.IPSource, cfg.IsProxiedBehindCloudflare, cfg.TrustedProxies)
	if err != nil { // Validate already checked this
		r = fallbackResolver(cfg)
	}
	m.cfg.Store(cfg)
	m.resolver.Store(r)
	m.logger.SetLevel(cfg.LogLevel)
	m.Page.Invalidate()
	if cfg.BlockMode == config.BlockModeDeny && !m.DenySupported() {
		m.logger.Warnf("block_mode is %q but Zoraxy %q does not support it (needs %s or newer): using %q instead",
			config.BlockModeDeny, m.zoraxy, MinZoraxyForDeny, config.BlockModeCapture)
	}
}

// Config returns the active configuration. The value is never modified; use Clone to change it.
func (m *Manager) Config() *config.PluginConfig { return m.cfg.Load() }

// Resolver returns the active client-address resolver.
func (m *Manager) Resolver() *clientip.Resolver { return m.resolver.Load() }

// Cache returns the active decision cache.
func (m *Manager) Cache() *decisions.Cache { return m.cache.Load() }

// ZoraxyVersion is the version Zoraxy reported (may be empty).
func (m *Manager) ZoraxyVersion() string { return m.zoraxy }

// DenySupported reports whether this Zoraxy can reject a request from the sniff step.
func (m *Manager) DenySupported() bool { return update.AtLeast(m.zoraxy, MinZoraxyForDeny) }

// EffectiveBlockMode is the mode actually used: "deny" only when configured and supported.
func (m *Manager) EffectiveBlockMode() string {
	if m.Config().BlockMode == config.BlockModeDeny && m.DenySupported() {
		return config.BlockModeDeny
	}
	return config.BlockModeCapture
}

func (m *Manager) setState(running bool, errText string) {
	m.state.Store(&state{Running: running, Error: errText, Since: time.Now()})
}

// Start begins protecting (when the configuration is complete) and keeps the background jobs
// tied to ctx.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctx = ctx
	go m.Stats.Run(ctx)
	go m.Allow.Run(ctx)
	go m.probeLoop(ctx)
	if m.state.Load().Error == "" {
		m.connectLocked(m.Config())
	}
}

// Apply validates and saves a new configuration and applies it right away. The connection to
// CrowdSec is only restarted when a setting that concerns it changed.
func (m *Manager) Apply(next *config.PluginConfig) error {
	next = next.Clone()
	if err := next.PostProcess(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := next.Save(); err != nil {
		return fmt.Errorf("saving config.yaml: %w", err)
	}
	prev := m.Config()
	m.install(next)
	select {
	case m.probeNow <- struct{}{}:
	default:
	}
	if m.ctx == nil {
		return nil // not started yet
	}
	if m.state.Load().Error != "" || prev.LAPIChanged(next) || !m.state.Load().Running {
		m.connectLocked(next)
	}
	return nil
}

// connectLocked (re)starts the connection to CrowdSec. m.mu must be held.
func (m *Manager) connectLocked(cfg *config.PluginConfig) {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if missing := cfg.MissingRequiredFields(); len(missing) > 0 {
		m.setState(false, "")
		return
	}

	sb := &csbouncer.StreamBouncer{
		APIKey:              cfg.EffectiveAPIKey(),
		APIUrl:              cfg.AgentUrl,
		UserAgent:           info.BOUNCER_USER_AGENT,
		TickerInterval:      cfg.StreamUpdateFrequency,
		Scopes:              []string{"ip", "range"},
		Origins:             cfg.Origins,
		CAPath:              cfg.LAPICAPath,
		CertPath:            cfg.LAPICertPath,
		KeyPath:             cfg.LAPIKeyPath,
		RetryInitialConnect: true,
	}
	if cfg.LAPIInsecureSkipVerify {
		yes := true
		sb.InsecureSkipVerify = &yes
	}
	if err := sb.Init(); err != nil {
		m.logger.Errorf("unable to initialize bouncer: %v", err)
		m.setState(false, "cannot connect to CrowdSec: "+err.Error())
		return
	}

	bctx, cancel := context.WithCancel(m.ctx)
	m.cancel = cancel
	m.setState(true, "")

	// A new cache replaces the active one when the first response arrives, so there is no
	// moment without protection (and decisions of a previous setting do not linger).
	fresh := decisions.NewCache()
	go func() {
		if err := sb.Run(bctx); err != nil && !errors.Is(err, context.Canceled) {
			m.logger.Errorf("CrowdSec stream stopped: %v", err)
			if bctx.Err() == nil {
				m.setState(false, "CrowdSec stream stopped: "+err.Error())
			}
		}
	}()
	go func() {
		first := true
		for {
			select {
			case <-bctx.Done():
				return
			case resp, ok := <-sb.Stream:
				if !ok {
					return
				}
				fresh.Apply(resp)
				if first {
					first = false
					m.cache.Store(fresh)
				}
			}
		}
	}()

	provider, err := csbouncer.NewMetricsProvider(sb.APIClient, info.BOUNCER_TYPE, m.Metrics.MetricsUpdater, m.logger)
	if err != nil {
		m.logger.Errorf("unable to initialize metrics provider (metrics will not be sent to CrowdSec): %v", err)
		return
	}
	go func() {
		if err := provider.Run(bctx); err != nil && !errors.Is(err, context.Canceled) {
			m.logger.Errorf("metrics provider stopped: %v", err)
		}
	}()
}

// Status is a snapshot of the state, safe to show in the UI (no secrets).
type Status struct {
	Onboarding    bool                `json:"onboarding"`
	MissingFields []string            `json:"missingFields,omitempty"`
	Running       bool                `json:"running"`
	Error         string              `json:"error,omitempty"`
	Decisions     int                 `json:"decisions"`
	LastUpdate    time.Time           `json:"lastUpdate"`
	Stale         bool                `json:"stale"`
	ZoraxyVersion string              `json:"zoraxyVersion,omitempty"`
	BlockMode     string              `json:"blockMode"` // the mode in use
	DenyPossible  bool                `json:"denySupported"`
	IPSource      string              `json:"ipSource"`
	Uptime        int64               `json:"uptimeSeconds"`
	Breakdown     decisions.Breakdown `json:"breakdown"`
	Diagnosis     *Diagnosis          `json:"diagnosis,omitempty"`
}

// Status reports the current state.
func (m *Manager) Status() Status {
	cfg := m.Config()
	st := m.state.Load()
	cache := m.Cache()
	s := Status{
		Running: st.Running, Error: st.Error, Decisions: cache.Len(), LastUpdate: cache.LastUpdate(),
		ZoraxyVersion: m.zoraxy, BlockMode: m.EffectiveBlockMode(), DenyPossible: m.DenySupported(),
		IPSource: string(m.Resolver().Mode()), Uptime: int64(time.Since(m.started).Seconds()),
		Breakdown: cache.Breakdown(), Diagnosis: m.Diagnosis(),
	}
	if missing := cfg.MissingRequiredFields(); len(missing) > 0 {
		s.Onboarding, s.MissingFields = true, missing
	}
	if s.Running {
		limit := 3 * m.updateEvery(cfg)
		if limit < time.Minute {
			limit = time.Minute
		}
		switch {
		case s.LastUpdate.IsZero():
			s.Stale = time.Since(st.Since) > limit
		default:
			s.Stale = time.Since(s.LastUpdate) > limit
		}
	}
	return s
}

func (m *Manager) updateEvery(cfg *config.PluginConfig) time.Duration {
	d, err := time.ParseDuration(cfg.StreamUpdateFrequency)
	if err != nil || d <= 0 {
		return 10 * time.Second
	}
	return d
}

// CheckResult explains what would happen to a request from an address.
type CheckResult struct {
	IP         string `json:"ip"`
	Valid      bool   `json:"valid"`
	Exempt     string `json:"exempt,omitempty"` // "allowlist" or "private network"
	Banned     bool   `json:"banned"`
	Decision   string `json:"decision,omitempty"` // the banned IP or range
	Scenario   string `json:"scenario,omitempty"`
	Origin     string `json:"origin,omitempty"`
	WouldBlock bool   `json:"wouldBlock"`
}

// Check looks an address up without touching the counters.
func (m *Manager) Check(raw string) CheckResult {
	res := CheckResult{IP: strings.TrimSpace(raw)}
	addr, ok := clientip.ParseAddr(raw)
	if !ok {
		return res
	}
	res.Valid, res.IP = true, addr.String()
	res.Exempt = m.Allow.Reason(addr, m.Config().PrivateAllowed())
	if d := m.Cache().GetBanAddr(addr); d != nil {
		res.Banned = true
		res.Decision, res.Scenario, res.Origin = deref(d.Value), deref(d.Scenario), deref(d.Origin)
	}
	res.WouldBlock = res.Banned && res.Exempt == "" && m.state.Load().Running
	return res
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Exempt tells whether addr must not be blocked, and why.
func (m *Manager) Exempt(addr netip.Addr) string {
	return m.Allow.Reason(addr, m.Config().PrivateAllowed())
}
