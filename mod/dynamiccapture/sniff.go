package dynamiccapture

import (
	"net/http"
	"strings"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/bouncer"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/clientip"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/stats"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

// Handler holds what the sniff and capture handlers need.
type Handler struct {
	Logger  *logrus.Logger
	Manager *bouncer.Manager
	Pending *Pending
}

// NewHandler creates the handlers for a Manager.
func NewHandler(logger *logrus.Logger, m *bouncer.Manager) *Handler {
	return &Handler{Logger: logger, Manager: m, Pending: NewPending()}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Sniff is what decides whether to accept or skip a request. It is called for each request.
//
// A request is accepted (and then blocked by the capture handler, or denied right here when the
// block mode is "deny") only if its client address has a CrowdSec ban and is not exempt.
// Everything else is skipped so that the next plugin or Zoraxy itself handles it. A problem
// inside the plugin never blocks traffic: the request is skipped and the problem is logged.
func (h *Handler) Sniff(dsfr *plugin.DynamicSniffForwardRequest) (result plugin.SniffResult) {
	m := h.Manager
	host := m.Stats.Host(dsfr.Hostname)
	defer func() {
		m.Metrics.MarkRequestProcessed(host)
		m.Stats.Processed(host)
	}()
	defer func() {
		if r := recover(); r != nil {
			h.Logger.Errorf("unexpected error while checking a request, letting it through: %v", r)
			result = plugin.SniffResultSkip
		}
	}()

	addr, source, err := m.Resolver().Resolve(clientip.Request{
		ClientIP: dsfr.ClientIP, RemoteAddr: dsfr.RemoteAddr, Header: dsfr.Header,
	})
	if err != nil {
		h.Logger.Warnf("could not find the client address (%v) for request %s", err, dsfr.RequestURI)
		return plugin.SniffResultSkip // Skip the request if there is an error
	}

	decision := m.Cache().GetBanAddr(addr)
	if decision == nil {
		h.Logger.Debugf("No decision found for IP: %s (%s)", addr, source)
		return plugin.SniffResultSkip // Skip the request if there is no decision
	}
	if why := m.Exempt(addr); why != "" {
		h.Logger.Debugf("IP %s has a decision but is exempt (%s)", addr, why)
		return plugin.SniffResultSkip
	}

	h.Logger.Debugf("Decision found for IP: %s (%s)", addr, source)
	h.record(host, addr.String(), decision)

	if m.EffectiveBlockMode() == config.BlockModeDeny {
		return dsfr.Deny(http.StatusForbidden, denyReason(deref(decision.Scenario)))
	}
	h.Pending.Put(dsfr.GetRequestUUID(), BlockInfo{IP: addr.String(), Scenario: deref(decision.Scenario)})
	return plugin.SniffResultAccept // Accept the request to be handled by the Capture handler
}

func (h *Handler) record(host, ip string, d *models.Decision) {
	h.Manager.Stats.Blocked(stats.Block{
		IP: ip, Host: host, Scenario: deref(d.Scenario), Origin: deref(d.Origin), Decision: deref(d.Value),
	})
	h.Manager.Metrics.MarkRequestDropped(host, d)
}

// denyReason builds the short reason Zoraxy shows in its log: "crowdsec-<scenario>" limited to
// letters, digits, '.', '_' and '-'.
func denyReason(scenario string) string {
	var b strings.Builder
	b.WriteString("crowdsec")
	if scenario != "" {
		b.WriteByte('-')
		for _, r := range scenario {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
				b.WriteRune(r)
			default:
				b.WriteByte('-')
			}
		}
	}
	if s := b.String(); len(s) > 64 {
		return s[:64]
	}
	return b.String()
}
