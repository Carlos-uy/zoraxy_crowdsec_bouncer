// Package clientip decides which IP address a request really comes from.
//
// Request headers such as X-Forwarded-For are written by the client, so they are only honoured
// when the connection comes from a proxy that is trusted to set them (Cloudflare, or the
// addresses listed in the configuration). Zoraxy 3.3.5+ also reports its own trusted-proxy
// resolved address (ClientIP), which is preferred when it is available.
//
// The package only depends on the standard library.
package clientip

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Mode selects where the client address comes from.
type Mode string

const (
	// ModeAuto uses the address resolved by Zoraxy when it is provided and falls back to the
	// direct peer plus trusted-proxy headers otherwise (older Zoraxy versions).
	ModeAuto Mode = "auto"
	// ModeZoraxy only trusts the address resolved by Zoraxy (falls back to the direct peer).
	ModeZoraxy Mode = "zoraxy"
	// ModeHeaders ignores the address resolved by Zoraxy and decides from the direct peer and
	// the headers of trusted proxies.
	ModeHeaders Mode = "headers"
)

// Source says how an address was found. It is meant for logs and debugging.
type Source string

const (
	SourceZoraxy       Source = "zoraxy"
	SourceCloudflare   Source = "cf-connecting-ip"
	SourceForwardedFor Source = "x-forwarded-for"
	SourceRealIP       Source = "x-real-ip"
	SourcePeer         Source = "peer"
)

// ParseMode validates a configured mode. The empty string means ModeAuto.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case "", ModeAuto:
		return ModeAuto, nil
	case ModeZoraxy, ModeHeaders:
		return m, nil
	}
	return "", fmt.Errorf("ip_source must be auto, zoraxy or headers (got %q)", s)
}

// Request is the information about a request that matters for finding the client.
type Request struct {
	ClientIP   string              // address resolved by Zoraxy (empty on older versions)
	RemoteAddr string              // address of the direct TCP peer, with or without port
	Header     map[string][]string // request headers, any capitalisation
}

// Resolver finds client addresses. It is immutable and safe for concurrent use.
type Resolver struct {
	mode       Mode
	cloudflare bool
	trusted    []netip.Prefix
}

var errNoAddress = errors.New("no valid client address found")

// cloudflareRanges is the list Zoraxy itself ships as its default trusted proxies
// (src/mod/access/default_trusted_proxies.csv).
var cloudflareRanges = []string{
	"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/13", "104.24.0.0/14",
	"108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15", "172.64.0.0/13",
	"173.245.48.0/20", "188.114.96.0/20", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"2400:cb00::/32", "2405:8100::/32", "2405:b500::/32", "2606:4700::/32", "2803:f800::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

// CloudflareRanges returns the built-in Cloudflare proxy ranges.
func CloudflareRanges() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cloudflareRanges))
	for _, s := range cloudflareRanges {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// ParseTrusted parses one trusted-proxy entry (IP or CIDR). Prefixes broader than /8 (IPv4) or
// /16 (IPv6) are refused so that a typo cannot make every client "trusted".
func ParseTrusted(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("empty entry")
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid IP %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = unmapPrefix(p).Masked()
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
		return netip.Prefix{}, fmt.Errorf("%q is too broad to be a trusted proxy", s)
	}
	return p, nil
}

// unmapPrefix turns ::ffff:a.b.c.d/N into a.b.c.d/(N-96).
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// New builds a Resolver. When cloudflare is true the Cloudflare ranges are trusted in addition
// to extra (IPs or CIDRs of other proxies in front of Zoraxy).
func New(mode string, cloudflare bool, extra []string) (*Resolver, error) {
	m, err := ParseMode(mode)
	if err != nil {
		return nil, err
	}
	r := &Resolver{mode: m, cloudflare: cloudflare}
	if cloudflare {
		r.trusted = append(r.trusted, CloudflareRanges()...)
	}
	for _, s := range extra {
		p, err := ParseTrusted(s)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %w", err)
		}
		r.trusted = append(r.trusted, p)
	}
	return r, nil
}

// Mode returns the configured mode.
func (r *Resolver) Mode() Mode { return r.mode }

func (r *Resolver) isTrusted(a netip.Addr) bool {
	for _, p := range r.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Resolve returns the client address of a request. The result never has an IPv4-in-IPv6 form.
func (r *Resolver) Resolve(req Request) (netip.Addr, Source, error) {
	peer, peerOK := ParseAddr(req.RemoteAddr)
	zx, zxOK := ParseAddr(req.ClientIP)

	switch r.mode {
	case ModeZoraxy:
		if zxOK {
			return zx, SourceZoraxy, nil
		}
		if peerOK {
			return peer, SourcePeer, nil
		}
	case ModeHeaders:
		return r.fromPeer(req, peer, peerOK)
	default:
		if zxOK {
			// When Zoraxy has no trusted-proxy rule it simply reports the peer. If that peer is
			// one of our trusted proxies (Cloudflare), its headers still tell the real client.
			if peerOK && zx == peer && r.isTrusted(peer) {
				if a, src, ok := r.fromHeaders(req.Header); ok {
					return a, src, nil
				}
			}
			return zx, SourceZoraxy, nil
		}
		return r.fromPeer(req, peer, peerOK)
	}
	return netip.Addr{}, "", errNoAddress
}

func (r *Resolver) fromPeer(req Request, peer netip.Addr, peerOK bool) (netip.Addr, Source, error) {
	if !peerOK {
		return netip.Addr{}, "", errNoAddress
	}
	if r.isTrusted(peer) {
		if a, src, ok := r.fromHeaders(req.Header); ok {
			return a, src, nil
		}
	}
	return peer, SourcePeer, nil
}

// fromHeaders is only called for requests that come from a trusted proxy.
func (r *Resolver) fromHeaders(h map[string][]string) (netip.Addr, Source, bool) {
	if r.cloudflare {
		if a, ok := ParseAddr(headerValue(h, "CF-Connecting-IP")); ok {
			return a, SourceCloudflare, true
		}
	}
	// X-Forwarded-For lists the chain from the client to the last proxy. Walking it from the
	// right and skipping trusted hops finds the first address that a trusted proxy saw; anything
	// further left was written by the client and is not believed.
	if v := headerValue(h, "X-Forwarded-For"); v != "" {
		parts := strings.Split(v, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			a, ok := ParseAddr(parts[i])
			if !ok {
				break
			}
			if r.isTrusted(a) {
				continue
			}
			return a, SourceForwardedFor, true
		}
	}
	if a, ok := ParseAddr(headerValue(h, "X-Real-IP")); ok {
		return a, SourceRealIP, true
	}
	return netip.Addr{}, "", false
}

// headerValue joins all values of a header, looking the name up case-insensitively (Go
// canonicalises incoming header names, so "X-Real-IP" arrives as "X-Real-Ip").
func headerValue(h map[string][]string, name string) string {
	var vals []string
	for k, v := range h {
		if strings.EqualFold(k, name) {
			vals = append(vals, v...)
		}
	}
	return strings.TrimSpace(strings.Join(vals, ","))
}

// ParseAddr parses an address written as "1.2.3.4", "1.2.3.4:80", "[::1]:80" or "[::1]". It
// rejects zoned addresses and returns the IPv4 form of IPv4-in-IPv6 addresses.
func ParseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	var a netip.Addr
	if ap, err := netip.ParseAddrPort(s); err == nil {
		a = ap.Addr()
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		var err error
		if a, err = netip.ParseAddr(s[1 : len(s)-1]); err != nil {
			return netip.Addr{}, false
		}
	} else {
		var err error
		if a, err = netip.ParseAddr(s); err != nil {
			return netip.Addr{}, false
		}
	}
	if a.Zone() != "" || !a.IsValid() {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
