package dnsforward

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsrouting"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/c2h5oh/datasize"
	"github.com/miekg/dns"
)

// routingResolver owns a listener-free proxy and its upstream connections.
// A separate proxy per group isolates caches, in-flight queries, and fallbacks.
type routingResolver struct {
	proxy *proxy.Proxy
	upstreams *proxy.UpstreamConfig
	fallbacks *proxy.UpstreamConfig
}

type routingRuntime struct {
	plan *dnsrouting.Plan
	groups map[string]*routingResolver
	inherited map[string]bool
	protected map[string]bool
}

func (s *Server) prepareRouting(ctx context.Context, base *proxy.Config) error {
	rt, err := s.buildRouting(ctx, s.conf.Routing, base)
	if err != nil {
		return err
	}

	s.replaceRouting(ctx, rt)
	s.routingBase = base

	return nil
}

// replaceRouting waits for active queries before closing the previous groups.
func (s *Server) replaceRouting(ctx context.Context, rt *routingRuntime) {
	s.routingMu.Lock()
	defer s.routingMu.Unlock()

	if s.routing != nil {
		s.routing.close(ctx, s.logger)
	}
	s.routing = rt
}

// buildRouting creates and validates a complete candidate without touching
// active resolvers.  The caller must hold serverLock or be preparing the server.
func (s *Server) buildRouting(
	ctx context.Context,
	c *dnsrouting.Config,
	base *proxy.Config,
) (rt *routingRuntime, err error) {
	plan, err := s.compileRouting(ctx, c, false)
	if err != nil {
		return nil, err
	}
	return s.buildRoutingPlan(ctx, c, base, plan)
}

func (s *Server) compileRouting(ctx context.Context, c *dnsrouting.Config, preview bool) (*dnsrouting.Plan, error) {
	if s.subscriptions == nil {
		return dnsrouting.Compile(c)
	}
	return s.subscriptions.Compile(ctx, c, false, preview)
}

func (s *Server) buildRoutingPlan(ctx context.Context, c *dnsrouting.Config, base *proxy.Config, plan *dnsrouting.Plan) (rt *routingRuntime, err error) {
	if plan == nil {
		return nil, nil
	}
	rt = &routingRuntime{
		plan: plan,
		groups: make(map[string]*routingResolver),
		inherited: make(map[string]bool),
		protected: make(map[string]bool),
	}
	// Existing domain-specific upstreams must continue to win over new rules.
	if base.UpstreamConfig != nil {
		for name := range base.UpstreamConfig.DomainReservedUpstreams {
			rt.protected[dnsrouting.Normalize(name)] = true
		}
		for name := range base.UpstreamConfig.SpecifiedDomainUpstreams {
			rt.protected[dnsrouting.Normalize(name)] = true
		}
	}
	for _, name := range []string{"lan", "local", "localhost", "home.arpa", "arpa", s.localDomainSuffix} {
		rt.protected[strings.Trim(dnsrouting.Normalize(name), ".")] = true
	}
	self, err := s.conf.ourAddrsSet(ctx, s.logger)
	if err != nil {
		return nil, err
	}
	// Divide a single cache budget among groups rather than multiplying it.
	customCount := 0
	for _, group := range c.Groups {
		if group.Source != "inherit" {
			customCount++
		}
	}
	var size datasize.ByteSize
	if customCount > 0 {
		size = base.CacheSizeBytes / datasize.ByteSize(customCount)
	}
	for id, group := range c.Groups {
		if group.Source == "inherit" {
			rt.inherited[id] = true
			continue
		}
		res, e := s.newRoutingResolver(group, base, size, self)
		if e != nil {
			rt.close(ctx, s.logger)
			return nil, fmt.Errorf("group %q: %w", id, e)
		}
		rt.groups[id] = res
	}
	return rt, nil
}

func (s *Server) newRoutingResolver(
	group dnsrouting.Group,
	base *proxy.Config,
	size datasize.ByteSize,
	self addrPortSet,
) (r *routingResolver, err error) {
	opts := &upstream.Options{
		Logger: s.baseLogger,
		Bootstrap: s.bootstrap,
		Timeout: s.conf.UpstreamTimeout,
		HTTPVersions: aghnet.UpstreamHTTPVersions(s.conf.UseHTTP3Upstreams),
		PreferIPv6: s.conf.BootstrapPreferIPv6,
		RootCAs: s.tlsManager.RootCAs(),
		CipherSuites: s.conf.TLSCiphers,
	}
	r = &routingResolver{}
	parse := func(lines []string) (*proxy.UpstreamConfig, error) {
		if group.Proxy != "" {
			return parseProxyDoHUpstreams(lines, group.Proxy, opts, self)
		}
		return parseRoutingUpstreams(lines, opts, self)
	}
	r.upstreams, err = parse(group.Upstreams)
	if err != nil {
		return nil, err
	}
	if len(group.Fallbacks) != 0 {
		r.fallbacks, err = parse(group.Fallbacks)
		if err != nil {
			_ = r.upstreams.Close()
			return nil, err
		}
	}
	// No incoming listeners, no global fallbacks or shared caches.  Resolve
	// is invoked by AGH after its usual request filtering.
	mode := base.UpstreamMode
	if group.Proxy != "" && mode == proxy.UpstreamModeFastestAddr {
		// Fastest-address mode probes returned IPs directly.  A proxied DNS
		// group must not create those independent network connections.
		mode = proxy.UpstreamModeParallel
	}
	r.proxy, err = proxy.New(&proxy.Config{
		Logger: base.Logger,
		UpstreamConfig: r.upstreams,
		Fallbacks: r.fallbacks,
		UpstreamMode: mode,
		FastestPingTimeout: base.FastestPingTimeout,
		CacheEnabled: base.CacheEnabled && size >= 4096,
		CacheSizeBytes: size,
		CacheMinTTL: base.CacheMinTTL,
		CacheMaxTTL: base.CacheMaxTTL,
		EnableEDNSClientSubnet: base.EnableEDNSClientSubnet,
		EDNSAddr: base.EDNSAddr,
		DNSSECEnabled: base.DNSSECEnabled,
		UseDNS64: base.UseDNS64,
		DNS64Prefs: base.DNS64Prefs,
		PrivateSubnets: base.PrivateSubnets,
		BogusNXDomain: base.BogusNXDomain,
		MessageConstructor: base.MessageConstructor,
	})
	if err != nil {
		_ = r.upstreams.Close()
		if r.fallbacks != nil {
			_ = r.fallbacks.Close()
		}
		return nil, err
	}
	return r, nil
}

func parseRoutingUpstreams(
	lines []string,
	opts *upstream.Options,
	self addrPortSet,
) (*proxy.UpstreamConfig, error) {
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "[") {
			return nil, fmt.Errorf("group upstreams must be plain upstream addresses")
		}
	}
	uc, err := proxy.ParseUpstreamsConfig(lines, opts)
	if err != nil {
		if uc != nil {
			_ = uc.Close()
		}
		return nil, err
	}
	if len(uc.Upstreams) == 0 {
		_ = uc.Close()
		return nil, fmt.Errorf("empty group upstreams")
	}
	for _, u := range uc.Upstreams {
		addr, e := aghnet.ParseAddrPort(u.Address(), defaultPlainDNSPort)
		if e == nil && self.Has(addr) {
			_ = uc.Close()
			return nil, fmt.Errorf("group upstream points to this DNS listener")
		}
	}
	return uc, nil
}

func (rt *routingRuntime) close(ctx context.Context, l *slog.Logger) {
	// These proxies are deliberately never Start'ed.  Shutdown would not
	// close their upstreams, so close the owned configs explicitly.
	for _, group := range rt.groups {
		logCloserErr(ctx, group.upstreams, "closing routing upstreams", l)
		if group.fallbacks != nil {
			logCloserErr(ctx, group.fallbacks, "closing routing fallbacks", l)
		}
	}
	rt.groups = nil
}

func (s *Server) closeRouting(ctx context.Context) {
	s.routingMu.Lock()
	defer s.routingMu.Unlock()
	if s.routing != nil {
		s.routing.close(ctx, s.logger)
	}
}

func (s *Server) clearRoutingCache() {
	s.routingMu.RLock()
	defer s.routingMu.RUnlock()
	if s.routing != nil {
		for _, g := range s.routing.groups {
			g.proxy.ClearCache()
		}
	}
}

func (rt *routingRuntime) protectedName(name string) bool {
	name = dnsrouting.Normalize(name)
	if !strings.Contains(name, ".") {
		return true
	}
	for n := name; n != ""; {
		if rt.protected[n] {
			return true
		}
		_, n, _ = strings.Cut(n, ".")
	}
	return false
}

// resolveRouted returns false only if the original AGH resolver should be used.
func (s *Server) resolveRouted(
	ctx context.Context,
	l *slog.Logger,
	d *proxy.DNSContext,
	clientID string,
) (handled bool, policy, group string, err error) {
	s.routingMu.RLock()
	defer s.routingMu.RUnlock()
	rt := s.routing
	if rt == nil || d.CustomUpstreamConfig != nil || !d.Addr.IsValid() ||
		d.RequestedPrivateRDNS != (netip.Prefix{}) {
		return false, "", "", nil
	}
	q := d.Req.Question[0]
	if q.Qtype == dns.TypePTR || rt.protectedName(q.Name) {
		return false, "", "", nil
	}
	policy, group = rt.plan.Select(clientID, d.Addr.Addr(), q.Name)
	if group == "" {
		return false, "", "", nil
	}
	if rt.inherited[group] {
		return false, policy, group, nil
	}
	r := rt.groups[group]
	if r == nil {
		return true, policy, group, fmt.Errorf("routing resolver unavailable")
	}
	l.DebugContext(ctx, "DNS routing", "policy", policy, "group", group)
	return true, policy, group, r.proxy.Resolve(ctx, d)
}
