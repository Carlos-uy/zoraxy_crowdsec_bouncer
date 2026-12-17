package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/blockpage"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/clientip"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"
)

const DefaultStreamUpdateFrequency = "10s"
const PlaceholderAPIKey = "<CROWDSEC_BOUNCER_API_KEY>"

// EnvAPIKey, when set, replaces api_key from config.yaml. It is a variable of this plugin (not
// of CrowdSec) and is read from Zoraxy's own environment, which plugins inherit.
const EnvAPIKey = "CROWDSEC_BOUNCER_API_KEY"

// Block modes: see PluginConfig.BlockMode.
const (
	BlockModeCapture = "capture"
	BlockModeDeny    = "deny"
)

var ErrConfigCreated = errors.New("config file created")

type PluginConfig struct {
	APIKey                    string `yaml:"api_key"`
	AgentUrl                  string `yaml:"agent_url"`
	StreamUpdateFrequency     string `yaml:"stream_update_frequency"`
	LogLevelString            string `yaml:"log_level"`
	IsProxiedBehindCloudflare bool   `yaml:"is_proxied_behind_cloudflare"`

	// IPSource says where the client address comes from: "auto" (default) uses the address
	// Zoraxy resolved and falls back to the direct peer plus the headers of trusted proxies;
	// "zoraxy" only trusts Zoraxy; "headers" ignores Zoraxy's address.
	IPSource string `yaml:"ip_source"`
	// TrustedProxies are IPs/CIDRs of proxies in front of Zoraxy whose forwarding headers are
	// believed (Cloudflare is added automatically by is_proxied_behind_cloudflare).
	TrustedProxies []string `yaml:"trusted_proxies"`
	// AllowPrivateIPs never blocks private, loopback, link-local and CGNAT addresses (default on).
	AllowPrivateIPs *bool `yaml:"allow_private_ips"`

	// BlockMode is "capture" (default: the plugin answers with the block page) or "deny"
	// (Zoraxy answers 403 itself; needs Zoraxy 3.3.6 or newer).
	BlockMode string `yaml:"block_mode"`
	// BlockPageFile is an .html file shown to blocked visitors (default: block.html if present).
	BlockPageFile string `yaml:"block_page_file"`

	// Origins limits which decision origins are enforced (e.g. crowdsec, cscli, CAPI). Empty = all.
	Origins []string `yaml:"origins"`

	// TLS towards the CrowdSec Local API.
	LAPICAPath             string `yaml:"lapi_ca_cert_path"`
	LAPICertPath           string `yaml:"lapi_cert_path"`
	LAPIKeyPath            string `yaml:"lapi_key_path"`
	LAPIInsecureSkipVerify bool   `yaml:"lapi_insecure_skip_verify"`

	LogLevel logrus.Level `yaml:"-"`
}

// Clone returns an independent copy.
func (p *PluginConfig) Clone() *PluginConfig {
	c := *p
	c.TrustedProxies = slices.Clone(p.TrustedProxies)
	c.Origins = slices.Clone(p.Origins)
	if p.AllowPrivateIPs != nil {
		v := *p.AllowPrivateIPs
		c.AllowPrivateIPs = &v
	}
	return &c
}

// EffectiveAPIKey is the key to use: the environment variable if set, else api_key.
func (p *PluginConfig) EffectiveAPIKey() string {
	if v := strings.TrimSpace(os.Getenv(EnvAPIKey)); v != "" {
		return v
	}
	return strings.TrimSpace(p.APIKey)
}

// APIKeyFromEnv reports whether the environment variable is the source of the key.
func APIKeyFromEnv() bool { return strings.TrimSpace(os.Getenv(EnvAPIKey)) != "" }

// PrivateAllowed reports the effective allow_private_ips (on unless set to false).
func (p *PluginConfig) PrivateAllowed() bool { return p.AllowPrivateIPs == nil || *p.AllowPrivateIPs }

func (p *PluginConfig) MissingRequiredFields() []string {
	missing := make([]string, 0, 2)

	key := p.EffectiveAPIKey()
	if key == "" || key == PlaceholderAPIKey {
		missing = append(missing, "api_key")
	}

	if strings.TrimSpace(p.AgentUrl) == "" {
		missing = append(missing, "agent_url")
	}

	return missing
}

func (p *PluginConfig) PostProcess() error {
	// This function can be used to perform any post-processing on the configuration
	// For now, it populates the LogLevel based on the LogLevelString
	// parse the log level string into a logrus Level
	if p.LogLevelString == "" {
		p.LogLevelString = "warning"
	}

	level, err := logrus.ParseLevel(p.LogLevelString)
	if err != nil {
		return fmt.Errorf("unable to parse log level: %w", err)
	}
	p.LogLevel = level

	if p.StreamUpdateFrequency == "" {
		p.StreamUpdateFrequency = DefaultStreamUpdateFrequency
	}
	if p.IPSource == "" {
		p.IPSource = string(clientip.ModeAuto)
	}
	if p.BlockMode == "" {
		p.BlockMode = BlockModeCapture
	}
	p.AgentUrl = strings.TrimSpace(p.AgentUrl)
	p.BlockPageFile = strings.TrimSpace(p.BlockPageFile)
	p.TrustedProxies = cleanList(p.TrustedProxies)
	p.Origins = cleanList(p.Origins)
	return nil
}

func cleanList(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// Validate checks every setting and reports all the problems at once. It does not need the
// CrowdSec connection, so it can run before anything is started.
func (p *PluginConfig) Validate() error {
	var errs []error
	if p.AgentUrl != "" {
		u, err := url.Parse(p.AgentUrl)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("agent_url must be an http:// or https:// address (got %q)", p.AgentUrl))
		}
	}
	if d, err := time.ParseDuration(p.StreamUpdateFrequency); err != nil || d < time.Second {
		errs = append(errs, fmt.Errorf("stream_update_frequency must be a duration of at least 1s, like 10s (got %q)", p.StreamUpdateFrequency))
	}
	if _, err := clientip.New(p.IPSource, p.IsProxiedBehindCloudflare, p.TrustedProxies); err != nil {
		errs = append(errs, err)
	}
	switch p.BlockMode {
	case BlockModeCapture, BlockModeDeny:
	default:
		errs = append(errs, fmt.Errorf("block_mode must be %s or %s (got %q)", BlockModeCapture, BlockModeDeny, p.BlockMode))
	}
	if p.BlockPageFile != "" {
		if err := blockpage.ValidName(p.BlockPageFile); err != nil {
			errs = append(errs, fmt.Errorf("block_page_file: %w", err))
		}
	}
	for _, o := range p.Origins {
		if strings.ContainsAny(o, " ,\t") {
			errs = append(errs, fmt.Errorf("origins: %q must not contain spaces or commas", o))
		}
	}
	if (p.LAPICertPath == "") != (p.LAPIKeyPath == "") {
		errs = append(errs, errors.New("lapi_cert_path and lapi_key_path must be set together"))
	}
	for name, path := range map[string]string{"lapi_ca_cert_path": p.LAPICAPath, "lapi_cert_path": p.LAPICertPath, "lapi_key_path": p.LAPIKeyPath} {
		if path == "" {
			continue
		}
		if st, err := os.Stat(path); err != nil || st.IsDir() {
			errs = append(errs, fmt.Errorf("%s: %q is not a readable file", name, path))
		}
	}
	return errors.Join(errs...)
}

// LAPIChanged reports whether the settings that need a new connection to CrowdSec differ.
func (p *PluginConfig) LAPIChanged(o *PluginConfig) bool {
	return p.EffectiveAPIKey() != o.EffectiveAPIKey() || p.AgentUrl != o.AgentUrl ||
		p.StreamUpdateFrequency != o.StreamUpdateFrequency || !slices.Equal(p.Origins, o.Origins) ||
		p.LAPICAPath != o.LAPICAPath || p.LAPICertPath != o.LAPICertPath || p.LAPIKeyPath != o.LAPIKeyPath ||
		p.LAPIInsecureSkipVerify != o.LAPIInsecureSkipVerify
}

func yamlLine(key string, value any) string {
	out, err := yaml.Marshal(map[string]any{key: value})
	if err != nil {
		return fmt.Sprintf("# %s: <cannot be written: %v>\n", key, err)
	}
	return string(out)
}

// Render writes the configuration as a commented config.yaml.
func (p *PluginConfig) Render() []byte {
	var b strings.Builder
	w := func(comment string, lines ...string) {
		for _, l := range strings.Split(comment, "\n") {
			b.WriteString("# " + l + "\n")
		}
		for _, l := range lines {
			b.WriteString(l)
		}
		b.WriteString("\n")
	}

	b.WriteString("# Crowdsec Bouncer Configuration\n\n")
	if k := strings.TrimSpace(p.APIKey); k == "" || k == PlaceholderAPIKey {
		w("CrowdSec bouncer key: sudo cscli bouncers add zoraxy-crowdsec-bouncer\nAlternatively set the "+EnvAPIKey+" environment variable (it takes precedence).",
			"# api_key: \"YOUR_CROWDSEC_BOUNCER_API_KEY\"\n")
	} else {
		w("CrowdSec bouncer key (the "+EnvAPIKey+" environment variable, if set, takes precedence).", yamlLine("api_key", p.APIKey))
	}
	w("Address of the CrowdSec Local API.", yamlLine("agent_url", p.AgentUrl))
	w("How frequently to request decision deltas from CrowdSec's stream endpoint.", yamlLine("stream_update_frequency", p.StreamUpdateFrequency))
	w("Log level for the bouncer, options: trace, debug, info, warning, error", yamlLine("log_level", p.LogLevelString))
	w("Set to true if zoraxy is proxied behind Cloudflare", yamlLine("is_proxied_behind_cloudflare", p.IsProxiedBehindCloudflare))
	w("Where the client address comes from:\n  auto   - the address Zoraxy resolved (3.3.5+), else the direct peer plus headers of trusted proxies\n  zoraxy - only the address Zoraxy resolved\n  headers - the direct peer plus headers of trusted proxies",
		yamlLine("ip_source", p.IPSource))
	w("IPs or CIDRs of other proxies in front of Zoraxy whose X-Forwarded-For / X-Real-IP is believed.\nCloudflare is added automatically by is_proxied_behind_cloudflare.",
		yamlLine("trusted_proxies", nonNil(p.TrustedProxies)))
	w("Never block private, loopback, link-local and CGNAT addresses (protects you from locking yourself out).",
		yamlLine("allow_private_ips", p.PrivateAllowed()))
	w("capture: the plugin answers blocked visitors with the block page.\ndeny: Zoraxy answers 403 itself, saving a hop (needs Zoraxy 3.3.6 or newer; no block page).",
		yamlLine("block_mode", p.BlockMode))
	w("HTML file shown to blocked visitors (placeholders {{IP}} {{HOST}} {{TIME}} {{SCENARIO}}).\nEmpty: use block.html in the plugin folder if it exists, else the built-in page.",
		yamlLine("block_page_file", p.BlockPageFile))
	w("Only enforce decisions from these origins (e.g. crowdsec, cscli, CAPI). Empty: all of them.",
		yamlLine("origins", nonNil(p.Origins)))
	w("TLS towards the CrowdSec Local API (optional).",
		yamlLine("lapi_ca_cert_path", p.LAPICAPath), yamlLine("lapi_cert_path", p.LAPICertPath),
		yamlLine("lapi_key_path", p.LAPIKeyPath), yamlLine("lapi_insecure_skip_verify", p.LAPIInsecureSkipVerify))
	return []byte(b.String())
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// defaultConfig is written the first time the plugin runs.
func defaultConfig() *PluginConfig {
	p := &PluginConfig{
		AgentUrl:                  "http://127.0.0.1:8080",
		StreamUpdateFrequency:     DefaultStreamUpdateFrequency,
		LogLevelString:            "warning",
		IsProxiedBehindCloudflare: true,
	}
	_ = p.PostProcess()
	return p
}

// WriteFile saves the configuration atomically with permissions that keep the API key private.
func WriteFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Save validates the configuration and writes it to config.yaml.
func (p *PluginConfig) Save() error {
	if err := p.PostProcess(); err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	return WriteFile(info.CONFIGURATION_FILE, p.Render())
}

func (p *PluginConfig) LoadConfig() error {
	configFile, err := os.Open(info.CONFIGURATION_FILE)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			def := defaultConfig()
			if writeErr := WriteFile(info.CONFIGURATION_FILE, def.Render()); writeErr != nil {
				return fmt.Errorf("unable to create default config file: %w", writeErr)
			}
			*p = *def // the plugin keeps running with the defaults until the key is set in the UI
			return fmt.Errorf("%w: %s (set api_key and agent_url in the plugin UI or in that file)", ErrConfigCreated, info.CONFIGURATION_FILE)
		}
		return fmt.Errorf("unable to open config file: %w", err)
	}
	defer configFile.Close()

	content, err := io.ReadAll(configFile)
	if err != nil {
		return fmt.Errorf("unable to read configuration: %w", err)
	}

	if err := yaml.Unmarshal(content, p); err != nil {
		return fmt.Errorf("unable to unmarshal config file: %w", err)
	}

	// The file holds the API key: older versions created it readable by everybody.
	if st, err := configFile.Stat(); err == nil && st.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(info.CONFIGURATION_FILE, 0o600)
	}

	// parse the log level string into a logrus Level
	if err := p.PostProcess(); err != nil {
		return fmt.Errorf("unable to post-process config: %w", err)
	}

	return nil
}
