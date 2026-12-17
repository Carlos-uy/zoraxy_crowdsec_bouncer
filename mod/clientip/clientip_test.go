package clientip

import (
	"net/netip"
	"testing"
)

func mustNew(t *testing.T, mode string, cf bool, extra ...string) *Resolver {
	t.Helper()
	r, err := New(mode, cf, extra)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func h(kv ...string) map[string][]string {
	m := map[string][]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = append(m[kv[i]], kv[i+1])
	}
	return m
}

func TestResolve(t *testing.T) {
	const cfPeer = "172.69.10.20:4444"  // inside 172.64.0.0/13 (Cloudflare)
	const direct = "198.51.100.7:51000" // a normal client connecting directly
	const lanProxy = "192.168.1.2:3333" // a proxy listed in trusted_proxies
	tests := []struct {
		name string
		r    *Resolver
		req  Request
		want string
		src  Source
	}{
		{
			name: "direct client cannot spoof X-Forwarded-For",
			r:    mustNew(t, "auto", false),
			req:  Request{RemoteAddr: direct, Header: h("X-Forwarded-For", "1.1.1.1")},
			want: "198.51.100.7", src: SourcePeer,
		},
		{
			name: "direct client cannot spoof X-Real-IP (any capitalisation)",
			r:    mustNew(t, "auto", false),
			req:  Request{RemoteAddr: direct, Header: h("X-Real-Ip", "1.1.1.1", "x-real-ip", "2.2.2.2")},
			want: "198.51.100.7", src: SourcePeer,
		},
		{
			name: "direct client cannot spoof CF-Connecting-IP even with Cloudflare enabled",
			r:    mustNew(t, "auto", true),
			req:  Request{RemoteAddr: direct, Header: h("Cf-Connecting-Ip", "1.1.1.1")},
			want: "198.51.100.7", src: SourcePeer,
		},
		{
			name: "Cloudflare peer: CF-Connecting-IP is believed",
			r:    mustNew(t, "auto", true),
			req:  Request{RemoteAddr: cfPeer, Header: h("Cf-Connecting-Ip", "203.0.113.9")},
			want: "203.0.113.9", src: SourceCloudflare,
		},
		{
			name: "Cloudflare peer without CF header falls back to the forwarded chain",
			r:    mustNew(t, "auto", true),
			req:  Request{RemoteAddr: cfPeer, Header: h("X-Forwarded-For", "203.0.113.9")},
			want: "203.0.113.9", src: SourceForwardedFor,
		},
		{
			name: "CF-Connecting-IP is ignored when Cloudflare mode is off",
			r:    mustNew(t, "auto", false, "172.69.0.0/16"),
			req:  Request{RemoteAddr: cfPeer, Header: h("Cf-Connecting-Ip", "203.0.113.9")},
			want: "172.69.10.20", src: SourcePeer,
		},
		{
			name: "forwarded chain: client-written entries on the left are not believed",
			r:    mustNew(t, "auto", false, "192.168.1.0/24"),
			req:  Request{RemoteAddr: lanProxy, Header: h("X-Forwarded-For", "9.9.9.9, 203.0.113.9, 192.168.1.2")},
			want: "203.0.113.9", src: SourceForwardedFor,
		},
		{
			name: "forwarded chain split over several header lines",
			r:    mustNew(t, "auto", false, "192.168.1.0/24"),
			req:  Request{RemoteAddr: lanProxy, Header: h("X-Forwarded-For", "9.9.9.9", "X-Forwarded-For", "203.0.113.9")},
			want: "203.0.113.9", src: SourceForwardedFor,
		},
		{
			name: "garbage in the chain is not believed",
			r:    mustNew(t, "auto", false, "192.168.1.0/24"),
			req:  Request{RemoteAddr: lanProxy, Header: h("X-Forwarded-For", "1.1.1.1, not-an-ip")},
			want: "192.168.1.2", src: SourcePeer,
		},
		{
			name: "trusted proxy with X-Real-IP",
			r:    mustNew(t, "auto", false, "192.168.1.2"),
			req:  Request{RemoteAddr: lanProxy, Header: h("X-Real-Ip", "203.0.113.50:1234")},
			want: "203.0.113.50", src: SourceRealIP,
		},
		{
			name: "Zoraxy's ClientIP wins over headers",
			r:    mustNew(t, "auto", false),
			req:  Request{ClientIP: "203.0.113.5", RemoteAddr: direct, Header: h("X-Forwarded-For", "1.1.1.1")},
			want: "203.0.113.5", src: SourceZoraxy,
		},
		{
			name: "ClientIP equal to the Cloudflare peer: headers still find the visitor",
			r:    mustNew(t, "auto", true),
			req:  Request{ClientIP: "172.69.10.20", RemoteAddr: cfPeer, Header: h("Cf-Connecting-Ip", "203.0.113.9")},
			want: "203.0.113.9", src: SourceCloudflare,
		},
		{
			name: "ClientIP equal to a non-trusted peer is kept",
			r:    mustNew(t, "auto", true),
			req:  Request{ClientIP: "198.51.100.7", RemoteAddr: direct, Header: h("Cf-Connecting-Ip", "1.1.1.1")},
			want: "198.51.100.7", src: SourceZoraxy,
		},
		{
			name: "zoraxy mode ignores trusted-proxy headers",
			r:    mustNew(t, "zoraxy", true),
			req:  Request{ClientIP: "172.69.10.20", RemoteAddr: cfPeer, Header: h("Cf-Connecting-Ip", "203.0.113.9")},
			want: "172.69.10.20", src: SourceZoraxy,
		},
		{
			name: "zoraxy mode on old Zoraxy falls back to the peer",
			r:    mustNew(t, "zoraxy", true),
			req:  Request{RemoteAddr: direct, Header: h("X-Forwarded-For", "1.1.1.1")},
			want: "198.51.100.7", src: SourcePeer,
		},
		{
			name: "headers mode ignores ClientIP",
			r:    mustNew(t, "headers", true),
			req:  Request{ClientIP: "1.2.3.4", RemoteAddr: cfPeer, Header: h("Cf-Connecting-Ip", "203.0.113.9")},
			want: "203.0.113.9", src: SourceCloudflare,
		},
		{
			name: "IPv4-in-IPv6 is unmapped",
			r:    mustNew(t, "auto", false),
			req:  Request{RemoteAddr: "[::ffff:198.51.100.7]:80"},
			want: "198.51.100.7", src: SourcePeer,
		},
		{
			name: "IPv6 peer with port",
			r:    mustNew(t, "auto", false),
			req:  Request{RemoteAddr: "[2001:db8::1]:8080"},
			want: "2001:db8::1", src: SourcePeer,
		},
		{
			name: "peer without port",
			r:    mustNew(t, "auto", false),
			req:  Request{RemoteAddr: "198.51.100.7"},
			want: "198.51.100.7", src: SourcePeer,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, src, err := tc.r.Resolve(tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if got != netip.MustParseAddr(tc.want) || src != tc.src {
				t.Errorf("got %v via %s, want %s via %s", got, src, tc.want, tc.src)
			}
		})
	}
}

func TestResolveErrors(t *testing.T) {
	r := mustNew(t, "auto", true)
	for _, req := range []Request{
		{},
		{RemoteAddr: "garbage"},
		{RemoteAddr: "fe80::1%eth0"},
		{RemoteAddr: "[fe80::1%eth0]:80"},
	} {
		if a, _, err := r.Resolve(req); err == nil {
			t.Errorf("Resolve(%+v) = %v, want an error", req, a)
		}
	}
}

func TestNewValidation(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "2001::/8", "nope", "1.2.3.4/33", ""} {
		if _, err := New("auto", false, []string{bad}); err == nil {
			t.Errorf("trusted proxy %q was accepted", bad)
		}
	}
	for _, good := range []string{"10.0.0.0/8", "192.168.1.2", "2001:db8::/32", "::ffff:10.1.2.3"} {
		if _, err := New("auto", false, []string{good}); err != nil {
			t.Errorf("trusted proxy %q rejected: %v", good, err)
		}
	}
	if _, err := New("sometimes", false, nil); err == nil {
		t.Error("an unknown mode was accepted")
	}
	if m, err := ParseMode(""); err != nil || m != ModeAuto {
		t.Errorf("ParseMode(\"\") = %v, %v", m, err)
	}
}

func TestCloudflareRangesAreValid(t *testing.T) {
	if n := len(CloudflareRanges()); n != len(cloudflareRanges) || n < 20 {
		t.Fatalf("got %d ranges", n)
	}
}
