// Package dnsrouting implements opt-in DNS-only routing policies.
package dnsrouting

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Config is an optional extension of the existing DNS configuration.
type Config struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	DefaultPolicy string `yaml:"default_policy" json:"default_policy"`
	Groups map[string]Group `yaml:"groups" json:"groups"`
	Policies map[string][]string `yaml:"policies" json:"policies"`
	Clients map[string]string `yaml:"clients" json:"clients"`
	Providers map[string]Provider `yaml:"providers" json:"providers"`
}

// Group is an independently resolved set of upstreams and optional fallbacks.
type Group struct {
	// Source is empty/custom for independent upstreams, or inherit for the original AGH resolver.
	Source string `yaml:"source,omitempty" json:"source,omitempty"`
	// Proxy is an explicit SOCKS5 or HTTP CONNECT URL.  Empty means direct.
	Proxy string `yaml:"proxy,omitempty" json:"proxy,omitempty"`
	Upstreams []string `yaml:"upstreams,omitempty" json:"upstreams,omitempty"`
	Fallbacks []string `yaml:"fallbacks,omitempty" json:"fallbacks,omitempty"`
}

// Provider is a local file or remote rule subscription.
type Provider struct {
	Path string `yaml:"path,omitempty" json:"path,omitempty"`
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	UpdateIntervalHours uint `yaml:"update_interval_hours,omitempty" json:"update_interval_hours,omitempty"`
	Format string `yaml:"format" json:"format"`
	Behavior string `yaml:"behavior,omitempty" json:"behavior,omitempty"`
	Category string `yaml:"category,omitempty" json:"category,omitempty"`
}

type matcher func(string) bool

type rule struct {
	match matcher
	group string
}

type clientPrefix struct {
	prefix netip.Prefix
	policy string
}

// Plan contains immutable, precompiled policies.
type Plan struct {
	defaultPolicy string
	policies map[string][]rule
	ids map[string]string
	prefixes []clientPrefix
}

// Normalize returns the canonical ASCII DNS question name.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func suffixMatch(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

func domainMatcher(kind, value string) (matcher, error) {
	if value == "" {
		return nil, fmt.Errorf("empty %s operand", kind)
	}
	if kind != "DOMAIN-REGEX" {
		value = Normalize(value)
	}
	switch kind {
	case "DOMAIN":
		return func(name string) bool { return name == value }, nil
	case "DOMAIN-SUFFIX":
		return func(name string) bool { return suffixMatch(name, value) }, nil
	case "DOMAIN-KEYWORD":
		return func(name string) bool { return strings.Contains(name, value) }, nil
	case "DOMAIN-REGEX":
		if len(value) > 4096 {
			return nil, fmt.Errorf("regular expression too long")
		}
		re, err := regexp.Compile(value)
		if err != nil {
			return nil, err
		}
		return re.MatchString, nil
	default:
		return nil, fmt.Errorf("unsupported rule %q", kind)
	}
}

// Compile validates and compiles the configuration.  Legacy is reserved for
// clients that should continue to use the original AGH upstream settings.
func Compile(c *Config) (p *Plan, err error) {
	return compile(c, loadProvider)
}

func compile(c *Config, load func(Provider) (matcher, error)) (p *Plan, err error) {
	if c == nil || !c.Enabled {
		return nil, nil
	}
	if len(c.Groups) == 0 || len(c.Groups) > 32 {
		return nil, fmt.Errorf("dns routing requires 1 to 32 groups")
	}
	for id, group := range c.Groups {
		if id == "" || id == "legacy" {
			return nil, fmt.Errorf("invalid group %q", id)
		}
		switch group.Source {
		case "inherit":
			if len(group.Upstreams) != 0 || len(group.Fallbacks) != 0 || group.Proxy != "" {
				return nil, fmt.Errorf("inherited group %q cannot override upstreams, fallbacks or proxy", id)
			}
		case "", "custom":
			if len(group.Upstreams) == 0 {
				return nil, fmt.Errorf("empty group %q", id)
			}
		default:
			return nil, fmt.Errorf("unknown source for group %q", id)
		}
		if group.Proxy != "" {
			if e := ValidateProxyGroup(group); e != nil {
				return nil, fmt.Errorf("group %q: %w", id, e)
			}
		}
	}
	p = &Plan{
		defaultPolicy: c.DefaultPolicy,
		policies: make(map[string][]rule),
		ids: make(map[string]string),
	}
	if p.defaultPolicy == "" {
		p.defaultPolicy = "legacy"
	}
	providers := make(map[string]matcher)
	for name, provider := range c.Providers {
		if name == "" {
			return nil, fmt.Errorf("empty provider name")
		}
		m, e := load(provider)
		if e != nil {
			return nil, fmt.Errorf("provider %q: %w", name, e)
		}
		providers[name] = m
	}
	for id, lines := range c.Policies {
		if id == "" || id == "legacy" || len(lines) == 0 {
			return nil, fmt.Errorf("invalid or empty policy %q", id)
		}
		for i, line := range lines {
			kind, rest, ok := strings.Cut(line, ",")
			kind = strings.TrimSpace(kind)
			if !ok {
				return nil, fmt.Errorf("policy %q: malformed rule %d", id, i+1)
			}
			var m matcher
			group := strings.TrimSpace(rest)
			if kind == "MATCH" {
				if i != len(lines)-1 {
					return nil, fmt.Errorf("policy %q: MATCH must be last", id)
				}
				m = func(string) bool { return true }
			} else {
				j := strings.LastIndex(rest, ",")
				if j < 1 {
					return nil, fmt.Errorf("policy %q: malformed rule %d", id, i+1)
				}
				value := strings.TrimSpace(rest[:j])
				group = strings.TrimSpace(rest[j+1:])
				if kind == "GEOSITE" || kind == "RULE-SET" {
					m = providers[value]
					if m == nil {
						return nil, fmt.Errorf("policy %q: unknown provider %q", id, value)
					}
				} else {
					m, err = domainMatcher(kind, value)
					if err != nil {
						return nil, fmt.Errorf("policy %q: rule %d: %w", id, i+1, err)
					}
				}
			}
			if _, ok = c.Groups[group]; !ok {
				return nil, fmt.Errorf("policy %q: unknown group %q", id, group)
			}
			p.policies[id] = append(p.policies[id], rule{match: m, group: group})
		}
		if !strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "MATCH,") {
			return nil, fmt.Errorf("policy %q: missing terminal MATCH", id)
		}
	}
	validPolicy := func(id string) bool { return id == "legacy" || len(p.policies[id]) != 0 }
	if !validPolicy(p.defaultPolicy) {
		return nil, fmt.Errorf("unknown default policy %q", p.defaultPolicy)
	}
	seen := make(map[netip.Prefix]bool)
	for selector, policy := range c.Clients {
		if !validPolicy(policy) {
			return nil, fmt.Errorf("unknown client policy %q", policy)
		}
		if id, ok := strings.CutPrefix(selector, "id:"); ok {
			if id == "" || p.ids[strings.ToLower(id)] != "" {
				return nil, fmt.Errorf("invalid or duplicate client ID")
			}
			p.ids[strings.ToLower(id)] = policy
			continue
		}
		prefix, e := netip.ParsePrefix(selector)
		if e != nil {
			addr, ae := netip.ParseAddr(selector)
			if ae != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("invalid client selector %q", selector)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("use IPv4 notation for %q", selector)
		}
		prefix = prefix.Masked()
		if seen[prefix] {
			return nil, fmt.Errorf("duplicate client prefix %q", selector)
		}
		seen[prefix] = true
		p.prefixes = append(p.prefixes, clientPrefix{prefix: prefix, policy: policy})
	}
	return p, nil
}

// Select returns the first matching group, or an empty group for legacy.
func (p *Plan) Select(clientID string, addr netip.Addr, qname string) (policy, group string) {
	policy = p.ids[strings.ToLower(clientID)]
	if policy == "" {
		policy = p.defaultPolicy
		bits := -1
		for _, entry := range p.prefixes {
			if entry.prefix.Bits() > bits && entry.prefix.Contains(addr.Unmap()) {
				policy, bits = entry.policy, entry.prefix.Bits()
			}
		}
	}
	name := Normalize(qname)
	for _, r := range p.policies[policy] {
		if r.match(name) {
			return policy, r.group
		}
	}
	return policy, ""
}
