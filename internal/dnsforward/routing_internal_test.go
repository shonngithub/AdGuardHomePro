package dnsforward

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/dnsrouting"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

type routingTestUpstream struct {
	addr string
	answer net.IP
	calls atomic.Int32
	fail atomic.Bool
}

func (u *routingTestUpstream) Address() string { return u.addr }

func (u *routingTestUpstream) Close() error { return nil }

func (u *routingTestUpstream) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	u.calls.Add(1)
	if u.fail.Load() {
		return nil, errors.New("test upstream unavailable")
	}
	res := new(dns.Msg).SetReply(req)
	res.RecursionAvailable = true
	res.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A: u.answer,
	}}
	return res, nil
}

func TestRoutingResolverIsolation(t *testing.T) {
	plan, err := dnsrouting.Compile(&dnsrouting.Config{
		Enabled: true,
		Groups: map[string]dnsrouting.Group{
			"one": {Upstreams: []string{"192.0.2.1"}},
			"two": {Upstreams: []string{"192.0.2.2"}},
		},
		Policies: map[string][]string{"p1": {"MATCH,one"}, "p2": {"MATCH,two"}},
		Clients: map[string]string{"192.0.2.10": "p1", "192.0.2.20": "p2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	one := &routingTestUpstream{addr: "192.0.2.1", answer: net.IPv4(192, 0, 2, 101)}
	two := &routingTestUpstream{addr: "192.0.2.2", answer: net.IPv4(192, 0, 2, 102)}
	makeResolver := func(u upstream.Upstream) *routingResolver {
		uc := &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{u}}
		p, e := proxy.New(&proxy.Config{UpstreamConfig: uc, CacheEnabled: true, CacheSizeBytes: 64 * 1024})
		if e != nil {
			t.Fatal(e)
		}
		return &routingResolver{proxy: p, upstreams: uc}
	}
	s := &Server{
		routing: &routingRuntime{
			plan: plan,
			groups: map[string]*routingResolver{"one": makeResolver(one), "two": makeResolver(two)},
			protected: map[string]bool{"lan": true},
		},
		logger: slog.Default(),
	}
	t.Cleanup(func() { s.closeRouting(context.Background()) })
	query := func(ip, name string) (bool, *dns.Msg, error) {
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		d := &proxy.DNSContext{
			Addr: netip.MustParseAddrPort(ip+":5353"),
			Req: req,
			Proto: proxy.ProtoUDP,
		}
		handled, policy, group, e := s.resolveRouted(context.Background(), slog.Default(), d, "")
		if handled && (policy == "" || group == "") {
			t.Fatal("routed query lacks policy/group metadata")
		}
		return handled, d.Res, e
	}
	for _, tc := range []struct {
		ip string
		want net.IP
	}{
		{"192.0.2.10", one.answer},
		{"192.0.2.20", two.answer},
		{"192.0.2.10", one.answer},
		{"192.0.2.20", two.answer},
	} {
		handled, res, e := query(tc.ip, "same.example.")
		if e != nil || !handled || res == nil || len(res.Answer) != 1 {
			t.Fatalf("unexpected result: %t, %v, %v", handled, res, e)
		}
		a, ok := res.Answer[0].(*dns.A)
		if !ok || !a.A.Equal(tc.want) {
			t.Fatalf("wrong group response: %v; want %v", res.Answer[0], tc.want)
		}
	}
	if one.calls.Load() != 1 || two.calls.Load() != 1 {
		t.Fatalf("group caches were not isolated: %d, %d", one.calls.Load(), two.calls.Load())
	}
	one.fail.Store(true)
	handled, res, e := query("192.0.2.10", "uncached.example.")
	if !handled || (e == nil && (res == nil || res.Rcode != dns.RcodeServerFailure)) || two.calls.Load() != 1 {
		t.Fatalf("failed group leaked or bypassed: handled=%t, result=%v, err=%v", handled, res, e)
	}
	for _, name := range []string{"host.lan.", "localhost."} {
		if handled, _, _ := query("192.0.2.10", name); handled {
			t.Fatalf("local name was routed: %s", name)
		}
	}
	if handled, _, _ := query("192.0.2.30", "same.example."); handled {
		t.Fatal("legacy client was routed")
	}
}
