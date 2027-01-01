package dnsrouting

import (
	"net/netip"
	"testing"
)

func TestGroupSources(t *testing.T) {
	c := &Config{
		Enabled: true,
		DefaultPolicy: "smart",
		Groups: map[string]Group{
			"domestic": {Source: "inherit"},
			"foreign": {Source: "custom", Proxy: "socks5://192.168.0.2:7890", Upstreams: []string{"https://dns.google/dns-query"}},
		},
		Policies: map[string][]string{"smart": {"DOMAIN-SUFFIX,google.com,foreign", "MATCH,domestic"}},
	}
	plan, err := Compile(c)
	if err != nil { t.Fatal(err) }
	for name, want := range map[string]string{"www.google.com.": "foreign", "www.baidu.com.": "domestic"} {
		_, group := plan.Select("", netip.MustParseAddr("192.168.0.110"), name)
		if group != want { t.Fatalf("%s: got %q, want %q", name, group, want) }
	}
	for _, invalid := range []Group{
		{Source: "inherit", Upstreams: []string{"1.1.1.1"}},
		{Source: "inherit", Proxy: "http://192.168.0.2:7890"},
		{Source: "inherit", Fallbacks: []string{"1.1.1.1"}},
		{Source: "unknown", Upstreams: []string{"1.1.1.1"}},
		{Proxy: "socks5://proxy.example:7890", Upstreams: []string{"https://dns.google/dns-query"}},
		{Proxy: "http://192.168.0.2:7890", Upstreams: []string{"h3://dns.google/dns-query"}},
		{Proxy: "http://192.168.0.2:7890", Upstreams: []string{"https://dns.google/dns-query"}, Fallbacks: []string{"8.8.8.8"}},
		{Proxy: "socks5://user:pass@192.168.0.2:7890", Upstreams: []string{"https://dns.google/dns-query"}},
	} {
		c.Groups["foreign"] = invalid
		if _, e := Compile(c); e == nil { t.Fatalf("accepted invalid group: %+v", invalid) }
	}
}
