package dnsforward

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dnsrouting"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

const routingDNSMediaType = "application/dns-message"

// proxyDoH is an RFC 8484 DNS-message upstream.  The standard Go HTTP
// transport performs HTTP CONNECT / SOCKS5 and TLS; no direct dial or local
// bootstrap of the DoH hostname is permitted.
type proxyDoH struct {
	target *url.URL
	client *http.Client
	transport *http.Transport
}

var _ upstream.Upstream = (*proxyDoH)(nil)

func newProxyDoH(target, egress *url.URL, opts *upstream.Options) *proxyDoH {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10*time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30*time.Second}
	proxyAddr := netip.MustParseAddrPort(egress.Host)
	tr := &http.Transport{
		Proxy: http.ProxyURL(egress),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Defense in depth: even if the HTTP transport ever tries to dial
			// a target directly, fail before sending traffic or resolving it.
			ap, err := netip.ParseAddrPort(addr)
			if err != nil || ap != proxyAddr ||
				(network != "tcp" && network != "tcp4" && network != "tcp6") {
				return nil, fmt.Errorf("DNS proxy egress forbids non-proxy dial")
			}
			return dialer.DialContext(ctx, network, proxyAddr.String())
		},
		TLSClientConfig: &tls.Config{
			RootCAs: opts.RootCAs,
			CipherSuites: opts.CipherSuites,
			MinVersion: tls.VersionTLS12,
			ClientSessionCache: tls.NewLRUClientSessionCache(0),
			VerifyPeerCertificate: opts.VerifyServerCertificate,
			VerifyConnection: opts.VerifyConnection,
		},
		ForceAttemptHTTP2: true,
		DisableCompression: true,
		MaxIdleConns: 4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout: 90*time.Second,
		TLSHandshakeTimeout: timeout,
		ResponseHeaderTimeout: timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &proxyDoH{
		target: target,
		transport: tr,
		client: &http.Client{
			Transport: tr,
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (u *proxyDoH) Address() string { return u.target.Redacted() }

func (u *proxyDoH) Close() error {
	u.transport.CloseIdleConnections()
	return nil
}

func (u *proxyDoH) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, fmt.Errorf("packing DoH query: %w", err)
	}
	// RFC 8484 recommends a zero DNS ID.  Do not mutate the caller's message.
	binary.BigEndian.PutUint16(wire, 0)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, u.target.String(), bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", routingDNSMediaType)
	request.Header.Set("Accept", routingDNSMediaType)
	request.Header.Set("User-Agent", "")
	response, err := u.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("proxied DoH request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxied DoH status %d", response.StatusCode)
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != routingDNSMediaType {
		return nil, fmt.Errorf("invalid DoH content type")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > dns.MaxMsgSize {
		return nil, fmt.Errorf("oversized DoH response")
	}
	resp := new(dns.Msg)
	if err = resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("invalid DNS response: %w", err)
	}
	if !resp.Response || resp.Id != 0 || resp.Opcode != req.Opcode ||
		len(resp.Question) != len(req.Question) {
		return nil, fmt.Errorf("DoH response does not match request")
	}
	for i, q := range req.Question {
		got := resp.Question[i]
		if !strings.EqualFold(got.Name, q.Name) || got.Qtype != q.Qtype || got.Qclass != q.Qclass {
			return nil, fmt.Errorf("DoH response question does not match request")
		}
	}
	resp.Id = req.Id
	return resp, nil
}

// parseProxyDoHUpstreams builds a group using only HTTPS through the selected
// proxy, including fallbacks.  Unsupported protocols fail rather than silently
// using the ordinary dnsproxy dialer.
func parseProxyDoHUpstreams(
	lines []string,
	rawProxy string,
	opts *upstream.Options,
	self addrPortSet,
) (*proxy.UpstreamConfig, error) {
	egress, err := dnsrouting.ProxyURL(rawProxy)
	if err != nil {
		return nil, err
	}
	if self.Has(netip.MustParseAddrPort(egress.Host)) {
		return nil, fmt.Errorf("proxy points to this DNS listener")
	}
	uc := &proxy.UpstreamConfig{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		target, e := dnsrouting.ProxyDoHURL(line)
		if e != nil {
			_ = uc.Close()
			return nil, e
		}
		// If the target is a numeric IP, also reject a direct self-reference.
		if addr, e := netip.ParseAddr(target.Hostname()); e == nil {
			port := target.Port()
			if port == "" {
				port = "443"
			}
			ap, e := netip.ParseAddrPort(net.JoinHostPort(addr.String(), port))
			if e != nil {
				_ = uc.Close()
				return nil, fmt.Errorf("invalid numeric DoH target")
			}
			if self.Has(ap) {
				_ = uc.Close()
				return nil, fmt.Errorf("DoH target points to this DNS listener")
			}
		}
		uc.Upstreams = append(uc.Upstreams, newProxyDoH(target, egress, opts))
	}
	if len(uc.Upstreams) == 0 {
		return nil, fmt.Errorf("empty proxied upstreams")
	}
	return uc, nil
}
