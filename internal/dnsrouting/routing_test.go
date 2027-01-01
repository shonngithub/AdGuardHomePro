package dnsrouting

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestSelect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, []byte("payload:\n  - '+.foreign.example'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plan, err := Compile(&Config{
		Enabled: true,
		Groups: map[string]Group{
			"domestic": {Upstreams: []string{"127.0.0.1:5301"}},
			"foreign": {Upstreams: []string{"127.0.0.1:5302"}},
		},
		Providers: map[string]Provider{
			"outside": {Path: path, Format: "yaml", Behavior: "domain"},
		},
		Policies: map[string][]string{
			"smart": {
				"DOMAIN-SUFFIX,example.cn,domestic",
				"RULE-SET,outside,foreign",
				"DOMAIN-KEYWORD,remote,foreign",
				"DOMAIN-REGEX,^test[0-9]+\\.net$,foreign",
				"MATCH,domestic",
			},
		},
		Clients: map[string]string{"192.0.2.0/24": "smart", "192.0.2.5": "legacy", "id:phone": "smart"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		ip string
		id string
		want string
	}{
		{"WWW.EXAMPLE.CN.", "192.0.2.1", "", "domestic"},
		{"a.foreign.example.", "192.0.2.1", "", "foreign"},
		{"notforeign.example.", "192.0.2.1", "", "domestic"},
		{"remote.example.", "192.0.2.1", "", "foreign"},
		{"test123.net.", "192.0.2.1", "", "foreign"},
		{"remote.example.", "192.0.2.5", "", ""},
		{"remote.example.", "198.51.100.5", "", ""},
		{"remote.example.", "198.51.100.5", "PHONE", "foreign"},
	} {
		_, got := plan.Select(tc.id, netip.MustParseAddr(tc.ip), tc.name)
		if got != tc.want {
			t.Errorf("%s/%s: group %q; want %q", tc.ip, tc.name, got, tc.want)
		}
	}
}

func TestInvalidRouting(t *testing.T) {
	for _, rules := range [][]string{
		{"DOMAIN,example.com,known"},
		{"GEOIP,CN,known", "MATCH,known"},
		{"MATCH,missing"},
		{"MATCH,known", "MATCH,known"},
	} {
		_, err := Compile(&Config{
			Enabled: true,
			Groups: map[string]Group{"known": {Upstreams: []string{"127.0.0.1"}}},
			Policies: map[string][]string{"test": rules},
		})
		if err == nil {
			t.Errorf("accepted invalid rules %v", rules)
		}
	}
	if p, err := Compile(&Config{}); p != nil || err != nil {
		t.Fatalf("disabled routing must be a no-op: %v, %v", p, err)
	}
}

func TestGeoSite(t *testing.T) {
	// GeoSiteList{entry:{country_code:"CN", domain:{type:RootDomain,value:"example.cn"}}}.
	data := []byte{0x0a, 0x14, 0x0a, 0x02, 'C', 'N', 0x12, 0x0e,
		0x08, 0x02, 0x12, 0x0a, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'n'}
	set := newRuleSet()
	if err := readGeoSite(data, "cn", set); err != nil {
		t.Fatal(err)
	}
	if !set.match("www.example.cn") || set.match("notexample.cn") {
		t.Fatal("incorrect GeoSite suffix semantics")
	}
	if err := readGeoSite(data[:len(data)-1], "cn", newRuleSet()); err == nil {
		t.Fatal("accepted truncated input")
	}
}
