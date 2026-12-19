package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIsBlockedIP(t *testing.T) {
	tests := []struct {
		name    string
		addr    netip.Addr
		blocked bool
	}{
		{"invalid", netip.Addr{}, true},
		{"zero_net", netip.MustParseAddr("0.0.0.0"), true},
		{"zero_net_host", netip.MustParseAddr("0.255.255.254"), true},
		{"rfc1918_10", netip.MustParseAddr("10.0.0.1"), true},
		{"cgnat_start", netip.MustParseAddr("100.64.0.1"), true},
		{"cgnat_end", netip.MustParseAddr("100.127.255.254"), true},
		{"cgnat_outside", netip.MustParseAddr("100.128.0.1"), false},
		{"loopback_v4", netip.MustParseAddr("127.0.0.1"), true},
		{"metadata_v4", netip.MustParseAddr("169.254.169.254"), true},
		{"rfc1918_172", netip.MustParseAddr("172.16.0.1"), true},
		{"rfc1918_172_outside", netip.MustParseAddr("172.32.0.1"), false},
		{"rfc1918_192", netip.MustParseAddr("192.168.1.1"), true},
		{"multicast_v4", netip.MustParseAddr("224.0.0.1"), true},
		{"reserved_v4", netip.MustParseAddr("240.0.0.1"), true},
		{"public_v4_cloudflare", netip.MustParseAddr("1.1.1.1"), false},
		{"public_v4_google", netip.MustParseAddr("8.8.8.8"), false},
		{"v6_unspecified", netip.MustParseAddr("::"), true},
		{"v6_loopback", netip.MustParseAddr("::1"), true},
		{"v6_ula_fc", netip.MustParseAddr("fc00::1"), true},
		{"v6_ula_fd", netip.MustParseAddr("fd12:3456::1"), true},
		{"v6_link_local", netip.MustParseAddr("fe80::1"), true},
		{"v6_zoned", netip.MustParseAddr("fe80::1%eth0"), true},
		{"v6_multicast", netip.MustParseAddr("ff02::1"), true},
		{"v6_nat64_private", netip.MustParseAddr("64:ff9b::127.0.0.1"), true},
		{"v6_nat64_public", netip.MustParseAddr("64:ff9b::8.8.8.8"), true},
		{"v4_mapped_loopback", netip.MustParseAddr("::ffff:127.0.0.1"), true},
		{"v4_mapped_metadata", netip.MustParseAddr("::ffff:169.254.169.254"), true},
		{"v4_mapped_public", netip.MustParseAddr("::ffff:8.8.8.8"), false},
		{"public_v6", netip.MustParseAddr("2606:4700:4700::1111"), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsBlockedIP(tc.addr); got != tc.blocked {
				t.Fatalf("IsBlockedIP(%v) = %v, want %v", tc.addr, got, tc.blocked)
			}
		})
	}
}

func TestIsBlockedHost(t *testing.T) {
	tests := []struct {
		host    string
		blocked bool
	}{
		{"", true},
		{"localhost", true},
		{"LOCALHOST.", true},
		{"api.localhost", true},
		{"db.local", true},
		{"metadata.google.internal", true},
		{"nas.home.arpa.", true},
		{"api.example.com", false},
		{"localhost.example.com", false},
	}
	for _, tc := range tests {
		t.Run(tc.host, func(t *testing.T) {
			if got := IsBlockedHost(tc.host); got != tc.blocked {
				t.Fatalf("IsBlockedHost(%q) = %v, want %v", tc.host, got, tc.blocked)
			}
		})
	}
}

func TestValidateHTTPURL(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		opts    Options
		wantErr error
	}{
		{"public_https", "https://api.example.com/v1/health", Options{}, nil},
		{"public_http", "http://93.184.216.34/status", Options{}, nil},
		{"bad_scheme_ftp", "ftp://example.com/file", Options{}, ErrInvalidURL},
		{"bad_scheme_file", "file:///etc/passwd", Options{}, ErrInvalidURL},
		{"embedded_creds", "https://user:secret@api.example.com/", Options{}, ErrInvalidURL},
		{"embedded_creds_even_private", "http://user:pass@127.0.0.1/", Options{AllowPrivateIPs: true}, ErrInvalidURL},
		{"missing_host", "https:///path", Options{}, ErrInvalidURL},
		{"localhost_blocked", "http://localhost:8080/health", Options{}, ErrBlockedAddress},
		{"internal_suffix_blocked", "http://svc.internal/metrics", Options{}, ErrBlockedAddress},
		{"loopback_v4_blocked", "http://127.0.0.1:8080/", Options{}, ErrBlockedAddress},
		{"metadata_blocked", "http://169.254.169.254/latest/meta-data/", Options{}, ErrBlockedAddress},
		{"cgnat_blocked", "http://100.64.0.1/", Options{}, ErrBlockedAddress},
		{"v6_loopback_blocked", "http://[::1]:8080/", Options{}, ErrBlockedAddress},
		{"v6_mapped_blocked", "http://[::ffff:127.0.0.1]/", Options{}, ErrBlockedAddress},
		{"v6_compat_loopback_blocked", "http://[::127.0.0.1]/", Options{}, ErrBlockedAddress},
		{"v6_compat_metadata_blocked", "http://[::169.254.169.254]/", Options{}, ErrBlockedAddress},
		{"v6_rfc2765_blocked", "http://[::ffff:0:7f00:1]/", Options{}, ErrBlockedAddress},
		{"v6_nat64_blocked", "http://[64:ff9b::10.0.0.1]/", Options{}, ErrBlockedAddress},
		{"v6_nat64_local_blocked", "http://[64:ff9b:1::7f00:1]/", Options{}, ErrBlockedAddress},
		{"v6_6to4_blocked", "http://[2002:7f00:1::]/", Options{}, ErrBlockedAddress},
		{"v6_teredo_blocked", "http://[2001::1]/", Options{}, ErrBlockedAddress},
		{"v6_sitelocal_blocked", "http://[fec0::1]/", Options{}, ErrBlockedAddress},
		{"v6_discard_blocked", "http://[100::1]/", Options{}, ErrBlockedAddress},
		{"v4_test_net_blocked", "http://192.0.2.1/", Options{}, ErrBlockedAddress},
		{"v4_benchmark_blocked", "http://198.18.0.1/", Options{}, ErrBlockedAddress},
		{"private_allowed_when_opted_in", "http://127.0.0.1:8080/health", Options{AllowPrivateIPs: true}, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, err := ValidateHTTPURL(tc.rawURL, tc.opts)
			if tc.wantErr == nil {
				if err != nil || u == nil {
					t.Fatalf("ValidateHTTPURL(%q) unexpected err=%v", tc.rawURL, err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateHTTPURL(%q) err=%v, want %v", tc.rawURL, err, tc.wantErr)
			}
		})
	}
}

func TestNewDialContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	strictDial := NewDialContext(&net.Dialer{Timeout: time.Second}, Options{AllowPrivateIPs: false})
	if _, err := strictDial(ctx, "tcp", ln.Addr().String()); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for loopback, got %v", err)
	}
	if _, err := strictDial(ctx, "tcp", "localhost:80"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for localhost, got %v", err)
	}
	if _, err := strictDial(ctx, "unix", "/tmp/pg.sock"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for unix socket, got %v", err)
	}

	permissiveDial := NewDialContext(&net.Dialer{Timeout: time.Second}, Options{AllowPrivateIPs: true})
	c, err := permissiveDial(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("expected loopback dial to succeed with AllowPrivateIPs, got %v", err)
	}
	_ = c.Close()
}

func TestNewHTTPClientRedirectsAndAuthStrip(t *testing.T) {
	var seenAuthOnTarget, seenAPIKeyOnHop2, seenCustomOnHop2 string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bounce" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		seenAuthOnTarget = r.Header.Get("Authorization")
		seenAPIKeyOnHop2 = r.Header.Get("X-Api-Key")
		seenCustomOnHop2 = r.Header.Get("X-Hasura-Admin-Secret")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/bounce", http.StatusFound)
	}))
	defer redirector.Close()

	// Strict client rejects redirect to private/blocked IP even in CheckRedirect.
	strictClient := NewHTTPClient(2*time.Second, Options{AllowPrivateIPs: false}, 5)
	reqBlocked, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest", nil)
	if err := strictClient.CheckRedirect(reqBlocked, []*http.Request{{URL: reqBlocked.URL}}); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("CheckRedirect to metadata IP = %v, want ErrBlockedAddress", err)
	}

	// Permissive client allows loopback redirect, strips Authorization and arbitrary custom headers even on 2nd hop.
	permClient := NewHTTPClient(2*time.Second, Options{AllowPrivateIPs: true}, 5)
	req, _ := http.NewRequest(http.MethodGet, redirector.URL, nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("X-Api-Key", "api-top-secret")
	req.Header.Set("X-Hasura-Admin-Secret", "hasura-secret")
	resp, err := permClient.Do(req)
	if err != nil {
		t.Fatalf("Do redirect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if seenAuthOnTarget != "" || seenAPIKeyOnHop2 != "" || seenCustomOnHop2 != "" {
		t.Fatalf("sensitive headers leaked on 2-hop redirect: auth=%q apiKey=%q custom=%q", seenAuthOnTarget, seenAPIKeyOnHop2, seenCustomOnHop2)
	}

	// Exceeding maxRedirects fails.
	loopClient := NewHTTPClient(2*time.Second, Options{AllowPrivateIPs: true}, 1)
	var selfLoop *httptest.Server
	selfLoop = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, selfLoop.URL+"/next", http.StatusFound)
	}))
	defer selfLoop.Close()
	if resp2, err := loopClient.Get(selfLoop.URL); err == nil {
		_ = resp2.Body.Close()
		t.Fatal("expected redirect limit error, got nil")
	}
}
