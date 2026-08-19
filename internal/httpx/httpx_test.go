package httpx

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func mustPrefixes(t *testing.T, cidrs ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("ParsePrefix(%q): %v", c, err)
		}
		out = append(out, p)
	}
	return out
}

func TestClientIPIgnoresForwardedHeaderWithoutTrustedProxies(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.7:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.99")

	if got := ClientIP(r, nil); got != "198.51.100.7" {
		t.Errorf("ClientIP = %q, want the real remote address", got)
	}
}

func TestClientIPIgnoresForwardedHeaderFromUntrustedRemote(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.7:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.99")

	if got := ClientIP(r, mustPrefixes(t, "172.16.0.0/12")); got != "198.51.100.7" {
		t.Errorf("ClientIP = %q, want the real remote address", got)
	}
}

func TestClientIPUsesForwardedHeaderFromTrustedProxy(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "172.18.0.5:5555"
	r.Header.Set("X-Forwarded-For", "203.0.113.99, 172.18.0.4")

	if got := ClientIP(r, mustPrefixes(t, "172.16.0.0/12")); got != "203.0.113.99" {
		t.Errorf("ClientIP = %q, want the rightmost untrusted hop", got)
	}
}

func TestClientIPFallsBackWhenForwardedHeaderIsGarbage(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "172.18.0.5:5555"
	r.Header.Set("X-Forwarded-For", "not-an-address")

	if got := ClientIP(r, mustPrefixes(t, "172.16.0.0/12")); got != "172.18.0.5" {
		t.Errorf("ClientIP = %q", got)
	}
}
