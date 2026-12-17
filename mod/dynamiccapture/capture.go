package dynamiccapture

import (
	"net/http"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/blockpage"
)

// Capture handles the requests that were accepted by the Sniff handler: it answers 403 with the
// block page (see mod/blockpage). The client address and the scenario come from the sniff step,
// matched through the X-Zoraxy-RequestID header that Zoraxy adds to both calls.
//
// TODO: implement a way to present a captcha if the decision is to present a captcha
func (h *Handler) Capture(w http.ResponseWriter, r *http.Request) {
	info, _ := h.Pending.Take(r.Header.Get("X-Zoraxy-RequestID"))
	body := blockpage.Render(h.Manager.Page.Get(), blockpage.Values{IP: info.IP, Host: r.Host, Scenario: info.Scenario})

	// Headers must be set before WriteHeader, or they are ignored.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(body)

	h.Logger.Infof("Request blocked: ip=%s host=%q scenario=%s", orDash(info.IP), r.Host, orDash(info.Scenario))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
