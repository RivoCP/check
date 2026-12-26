package checker

import (
	"net"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	got, err := NormalizeDomain("  HTTPS://Lechner-Widmann.EU/path ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "lechner-widmann.eu" {
		t.Fatalf("got %q, want lechner-widmann.eu", got)
	}

	for _, bad := range []string{"", "localhost", "127.0.0.1", "foo..bar", "-bad.com"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestIsPublicIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fc00::1"}
	for _, s := range blocked {
		if IsPublicIP(net.ParseIP(s)) {
			t.Errorf("expected %s to be blocked by SSRF guard", s)
		}
	}
	if !IsPublicIP(net.ParseIP("51.77.78.51")) {
		t.Errorf("expected 51.77.78.51 to be allowed as public IP")
	}
}
