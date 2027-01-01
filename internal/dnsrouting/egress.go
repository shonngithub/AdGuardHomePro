package dnsrouting

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ProxyURL validates an explicit proxy address.  Requiring a numeric IP
// prevents an implicit bootstrap DNS lookup before connecting to the proxy.
func ProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("proxy must be http://IP:port or socks5://IP:port without credentials")
	}
	switch u.Scheme {
	case "http":
	case "socks5", "socks5h":
		// Go's HTTP transport sends the target hostname in the SOCKS request.
		u.Scheme = "socks5h"
	default:
		return nil, fmt.Errorf("unsupported proxy scheme")
	}
	addr, err := netip.ParseAddrPort(u.Host)
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.Addr().IsUnspecified() {
		return nil, fmt.Errorf("proxy requires an explicit numeric IP and nonzero port")
	}
	u.Host = addr.String()
	return u, nil
}

// ProxyDoHURL accepts HTTPS DNS-message endpoints only.  No UDP, H3, DNS
// stamps, credentials or fragments are accepted by this transport.
func ProxyDoHURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("proxied upstream must be an https:// DoH URL without credentials or fragment")
	}
	if port := u.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			return nil, fmt.Errorf("invalid DoH port")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("empty DoH port")
	}
	if u.Path == "" {
		u.Path = "/dns-query"
	}
	return u, nil
}

// ValidateProxyGroup verifies every primary and fallback uses the same proxy
// and supported transport; comments and blank lines are ignored.
func ValidateProxyGroup(g Group) error {
	if _, err := ProxyURL(g.Proxy); err != nil {
		return err
	}
	for _, lines := range [][]string{g.Upstreams, g.Fallbacks} {
		n := 0
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if _, err := ProxyDoHURL(line); err != nil {
				return err
			}
			n++
		}
		if len(lines) > 0 && n == 0 {
			return fmt.Errorf("empty proxied upstream list")
		}
	}
	return nil
}
