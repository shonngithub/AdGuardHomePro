package dnsforward

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dnsrouting"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

// relayTestTunnel connects two sockets until either direction closes.
func relayTestTunnel(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(a, b)
		close(done)
	}()
	_, _ = io.Copy(b, a)
	_ = a.Close()
	_ = b.Close()
	<-done
}

func routingTestDoH(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := new(atomic.Int32)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != routingDNSMediaType {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(body) != nil || q.Id != 0 {
			http.Error(w, "invalid DNS message", http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg).SetReply(q)
		resp.RecursionAvailable = true
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A: net.IPv4(192, 0, 2, 99),
		}}
		wire, err := resp.Pack()
		if err != nil { http.Error(w, "bad response", 500); return }
		w.Header().Set("Content-Type", routingDNSMediaType)
		_, _ = w.Write(wire)
	}))
	t.Cleanup(s.Close)
	return s, calls
}

func routingTestCONNECT(t *testing.T, backend string, target chan<- string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect { http.Error(w, "CONNECT required", 400); return }
		target <- r.Host
		remote, err := net.Dial("tcp", backend)
		if err != nil { http.Error(w, "bad backend", 502); return }
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil { _ = remote.Close(); return }
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		if err = rw.Flush(); err != nil { _ = conn.Close(); _ = remote.Close(); return }
		relayTestTunnel(conn, remote)
	}))
	t.Cleanup(s.Close)
	return s
}

func routingTestSOCKS(t *testing.T, backend string, target chan<- string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		conn, e := l.Accept()
		if e != nil { return }
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5*time.Second))
		var hello [2]byte
		if _, e = io.ReadFull(conn, hello[:]); e != nil || hello[0] != 5 { return }
		methods := make([]byte, int(hello[1]))
		if _, e = io.ReadFull(conn, methods); e != nil { return }
		if _, e = conn.Write([]byte{5, 0}); e != nil { return }
		var header [4]byte
		if _, e = io.ReadFull(conn, header[:]); e != nil || header != [4]byte{5, 1, 0, 3} { return }
		var length [1]byte
		if _, e = io.ReadFull(conn, length[:]); e != nil { return }
		addr := make([]byte, int(length[0])+2)
		if _, e = io.ReadFull(conn, addr); e != nil { return }
		port := binary.BigEndian.Uint16(addr[len(addr)-2:])
		target <- net.JoinHostPort(string(addr[:len(addr)-2]), strconv.Itoa(int(port)))
		remote, e := net.Dial("tcp", backend)
		if e != nil { return }
		if _, e = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); e != nil {
			_ = remote.Close()
			return
		}
		_ = conn.SetDeadline(time.Time{})
		relayTestTunnel(conn, remote)
	}()
	return l
}

func TestRoutingProxyDoHTunnels(t *testing.T) {
	backend, calls := routingTestDoH(t)
	roots := x509.NewCertPool()
	roots.AddCert(backend.Certificate())
	// Use the test certificate's DNS name, not a numeric IP.  The mock proxy
	// maps it to the local test backend without local DNS resolution.
	host := backend.Certificate().DNSNames[0]
	targetURL, err := dnsrouting.ProxyDoHURL("https://"+host+"/dns-query")
	if err != nil { t.Fatal(err) }
	q := new(dns.Msg).SetQuestion("www.google.com.", dns.TypeA)
	id := q.Id
	for _, scheme := range []string{"http", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			target := make(chan string, 2)
			raw := ""
			if scheme == "http" {
				raw = routingTestCONNECT(t, backend.Listener.Addr().String(), target).URL
			} else {
				l := routingTestSOCKS(t, backend.Listener.Addr().String(), target)
				raw = "socks5://"+l.Addr().String()
			}
			egress, e := dnsrouting.ProxyURL(raw)
			if e != nil { t.Fatal(e) }
			u := newProxyDoH(targetURL, egress, &upstream.Options{RootCAs: roots, Timeout: 5*time.Second})
			defer u.Close()
			resp, e := u.Exchange(context.Background(), q)
			if e != nil || resp == nil || resp.Id != id || q.Id != id || len(resp.Answer) != 1 {
				t.Fatalf("invalid proxied DoH result: %v, %v", resp, e)
			}
			select {
			case got := <-target:
				if want := net.JoinHostPort(host, "443"); got != want {
					t.Fatalf("proxy target %q, want hostname %q", got, want)
				}
			default: t.Fatal("proxy was bypassed")
			}
		})
	}
	if calls.Load() != 2 { t.Fatalf("backend calls: %d", calls.Load()) }

	// A CONNECT tunnel cannot disable TLS verification.
	target := make(chan string, 2)
	egress, err := dnsrouting.ProxyURL(routingTestCONNECT(t, backend.Listener.Addr().String(), target).URL)
	if err != nil { t.Fatal(err) }
	u := newProxyDoH(targetURL, egress, &upstream.Options{RootCAs: x509.NewCertPool(), Timeout: 5*time.Second})
	defer u.Close()
	if _, err = u.Exchange(context.Background(), q); err == nil { t.Fatal("untrusted certificate accepted") }
	if calls.Load() != 2 { t.Fatal("sent DNS data despite invalid TLS") }
}

func TestRoutingInheritedAndProxyFailure(t *testing.T) {
	backend, calls := routingTestDoH(t)
	roots := x509.NewCertPool()
	roots.AddCert(backend.Certificate())
	// A directly reachable TLS endpoint, but a closed proxy port.
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	raw := dead.URL
	dead.Close()
	group := dnsrouting.Group{
		Proxy: raw, Upstreams: []string{backend.URL+"/dns-query"}, Fallbacks: []string{backend.URL+"/dns-query"},
	}
	c := &dnsrouting.Config{
		Enabled: true, DefaultPolicy: "smart",
		Groups: map[string]dnsrouting.Group{"domestic": {Source: "inherit"}, "foreign": group},
		Policies: map[string][]string{"smart": {"DOMAIN-SUFFIX,google.com,foreign", "MATCH,domestic"}},
	}
	plan, err := dnsrouting.Compile(c)
	if err != nil { t.Fatal(err) }
	opts := &upstream.Options{RootCAs: roots, Timeout: time.Second}
	uc, err := parseProxyDoHUpstreams(group.Upstreams, group.Proxy, opts, emptyAddrPortSet{})
	if err != nil { t.Fatal(err) }
	fb, err := parseProxyDoHUpstreams(group.Fallbacks, group.Proxy, opts, emptyAddrPortSet{})
	if err != nil { t.Fatal(err) }
	prx, err := proxy.New(&proxy.Config{UpstreamConfig: uc, Fallbacks: fb})
	if err != nil { t.Fatal(err) }
	s := &Server{
		logger: slog.Default(),
		routing: &routingRuntime{
			plan: plan, inherited: map[string]bool{"domestic": true},
			groups: map[string]*routingResolver{"foreign": {proxy: prx, upstreams: uc, fallbacks: fb}},
		},
	}
	t.Cleanup(func() { s.closeRouting(context.Background()) })
	q := func(name string) *proxy.DNSContext {
		return &proxy.DNSContext{Addr: netip.MustParseAddrPort("192.0.2.10:5353"),
			Req: new(dns.Msg).SetQuestion(name, dns.TypeA), Proto: proxy.ProtoUDP}
	}
	handled, policy, selected, err := s.resolveRouted(context.Background(), slog.Default(), q("www.baidu.com."), "")
	if handled || policy != "smart" || selected != "domestic" || err != nil {
		t.Fatalf("domestic must use original AGH: %t %s %s %v", handled, policy, selected, err)
	}
	d := q("www.google.com.")
	handled, policy, selected, err = s.resolveRouted(context.Background(), slog.Default(), d, "")
	if !handled || policy != "smart" || selected != "foreign" ||
		(err == nil && (d.Res == nil || d.Res.Rcode != dns.RcodeServerFailure)) {
		t.Fatalf("proxy failure did not fail closed: %t %s %s %v", handled, policy, selected, err)
	}
	if calls.Load() != 0 { t.Fatal("failed proxy leaked a direct DNS request") }
}
