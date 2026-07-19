package reverseproxy

import (
	"net/http/httputil"
	"net/url"
	"testing"
)

func newTestProxies(t *testing.T, hosts ...string) map[string]*httputil.ReverseProxy {
	t.Helper()

	proxies := make(map[string]*httputil.ReverseProxy, len(hosts))
	for i, h := range hosts {
		u, err := url.Parse("http://backend" + string(rune('a'+i)) + ":8080")
		if err != nil {
			t.Fatalf("parse target: %v", err)
		}
		proxies[normalizeHost(h)] = httputil.NewSingleHostReverseProxy(u)
	}
	return proxies
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"example.com:443", "example.com"},
		{"EXAMPLE.com", "example.com"},
		{"[::1]:8443", "::1"},
		{"[::1]", "::1"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"*.Example.COM", "*.example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := normalizeHost(tt.in); got != tt.want {
				t.Errorf("normalizeHost(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// Map iteration order is randomized, so a single pass could pass by luck; repeat enough
// that a first-match implementation would reliably be caught.
func TestFindProxyMostSpecificWildcardWins(t *testing.T) {
	proxies := newTestProxies(t, "*.example.com", "*.api.example.com")
	rp := &ReverseProxy{proxies: proxies}
	want := proxies["*.api.example.com"]

	for i := 0; i < 200; i++ {
		if got := rp.findProxy("x.api.example.com"); got != want {
			t.Fatalf("iteration %d: matched a less specific pattern", i)
		}
	}
}

func TestFindProxyMatching(t *testing.T) {
	proxies := newTestProxies(t, "example.com", "*.example.com")
	rp := &ReverseProxy{proxies: proxies}

	tests := []struct {
		name string
		host string
		want *httputil.ReverseProxy
	}{
		{"exact match", "example.com", proxies["example.com"]},
		{"exact match beats wildcard", "example.com:443", proxies["example.com"]},
		{"wildcard match", "api.example.com", proxies["*.example.com"]},
		{"case insensitive", "API.EXAMPLE.COM", proxies["*.example.com"]},
		// The retained leading dot stops "*.example.com" swallowing a lookalike domain.
		{"suffix lookalike does not match", "myexample.com", nil},
		{"unrelated host", "other.org", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rp.findProxy(tt.host); got != tt.want {
				t.Errorf("findProxy(%q) mismatch", tt.host)
			}
		})
	}
}
