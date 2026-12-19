package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrBlockedAddress indicates a target host or IP is disallowed by SSRF policy.
	ErrBlockedAddress = errors.New("netguard: blocked address")
	// ErrInvalidURL indicates a malformed or unsupported URL or redirect chain.
	ErrInvalidURL = errors.New("netguard: invalid url")
)

// Options configures SSRF validation and dialing behavior.
type Options struct {
	AllowPrivateIPs bool
}

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"), netip.MustParsePrefix("ff00::/8"),
}

// IsBlockedIP reports whether ip is invalid, zoned, or inside a private/reserved range.
func IsBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// IsBlockedHost reports whether host is an internal/reserved DNS name.
func IsBlockedHost(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || h == "localhost" {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

// ValidateHTTPURL parses rawURL and verifies scheme, absence of userinfo, and SSRF policy.
func ValidateHTTPURL(rawURL string, opts Options) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme", ErrInvalidURL)
	}
	if u.User != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid authority", ErrInvalidURL)
	}
	host := u.Hostname()
	if !opts.AllowPrivateIPs {
		if IsBlockedHost(host) {
			return nil, fmt.Errorf("%w: host %s", ErrBlockedAddress, host)
		}
		if ip, err := netip.ParseAddr(host); err == nil && IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: ip %s", ErrBlockedAddress, ip)
		}
	}
	return u, nil
}

// NewDialContext returns a DialContext that resolves DNS and verifies every IP before dialing.
func NewDialContext(base *net.Dialer, opts Options) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 10 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			if !opts.AllowPrivateIPs {
				return nil, fmt.Errorf("%w: disallowed network %s", ErrBlockedAddress, network)
			}
			return base.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
		}
		if !opts.AllowPrivateIPs && IsBlockedHost(host) {
			return nil, fmt.Errorf("%w: blocked host", ErrBlockedAddress)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if !opts.AllowPrivateIPs && IsBlockedIP(ip) {
				return nil, fmt.Errorf("%w: blocked ip", ErrBlockedAddress)
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: no resolved addresses", ErrBlockedAddress)
		}
		if !opts.AllowPrivateIPs {
			for _, ip := range ips {
				if IsBlockedIP(ip) {
					return nil, fmt.Errorf("%w: resolved to blocked ip", ErrBlockedAddress)
				}
			}
		}
		var lastErr error
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			conn, dialErr := base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// NewHTTPClient returns an HTTP client with SSRF-safe dialing and redirect validation.
func NewHTTPClient(timeout time.Duration, opts Options, maxRedirects int) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if maxRedirects == 0 {
		maxRedirects = 5
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           NewDialContext(dialer, opts),
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if maxRedirects < 0 {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return fmt.Errorf("%w: too many redirects", ErrInvalidURL)
			}
			if _, err := ValidateHTTPURL(req.URL.String(), opts); err != nil {
				return err
			}
			if len(via) > 0 {
				prev := via[len(via)-1].URL
				if strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
					return fmt.Errorf("%w: https downgrade rejected", ErrInvalidURL)
				}
				for _, v := range via {
					if !strings.EqualFold(v.URL.Scheme, req.URL.Scheme) || !strings.EqualFold(v.URL.Host, req.URL.Host) {
						allow := map[string]bool{"Accept": true, "Accept-Encoding": true, "Accept-Language": true, "User-Agent": true, "Cache-Control": true}
						for k := range req.Header {
							if !allow[http.CanonicalHeaderKey(k)] {
								req.Header.Del(k)
							}
						}
						break
					}
				}
			}
			return nil
		},
	}
}
