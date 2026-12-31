package dnsrouting

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubscriptionRefresh(t *testing.T) {
	var body atomic.Value
	body.Store("payload:\n  - '+.first.example'\n")
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = fmt.Fprint(w, body.Load().(string))
	}))
	defer server.Close()
	c := &Config{
		Enabled: true,
		DefaultPolicy: "smart",
		Groups: map[string]Group{
			"local": {Upstreams: []string{"192.0.2.1"}},
			"remote": {Upstreams: []string{"192.0.2.2"}},
		},
		Providers: map[string]Provider{"rules": {URL: server.URL, Format: "auto"}},
		Policies: map[string][]string{"smart": {"RULE-SET,rules,remote", "MATCH,local"}},
	}
	ctx := context.Background()
	dir := t.TempDir()
	store := NewSubscriptionStore(dir)
	check := func(s *SubscriptionStore, force bool, name, want string) {
		t.Helper()
		plan, err := s.Compile(ctx, c, force, false)
		if err != nil {
			t.Fatal(err)
		}
		_, got := plan.Select("", netip.MustParseAddr("192.0.2.3"), name)
		if got != want {
			t.Fatalf("group = %q, want %q", got, want)
		}
	}
	check(store, false, "a.first.example", "remote")
	if got := store.Status(c)["rules"]; got.Count != 1 || got.Error != "" || got.UpdatedAt.IsZero() {
		t.Fatalf("unexpected status: %+v", got)
	}
	check(store, false, "a.first.example", "remote")
	if calls.Load() != 1 || store.Due(c) {
		t.Fatal("fresh rules should not download again")
	}
	p := c.Providers["rules"]
	st := store.get(p)
	st.UpdatedAt = time.Now().Add(-25*time.Hour)
	store.put(p, st)
	if !store.Due(c) {
		t.Fatal("expired rules should be due")
	}
	body.Store("+.second.example\n")
	check(store, true, "a.second.example", "remote")
	check(store, false, "a.first.example", "local")
	body.Store("<html>bad download</html>")
	check(store, true, "a.second.example", "remote")
	if store.Status(c)["rules"].Error == "" {
		t.Fatal("expected parse failure status")
	}
	server.Close()
	restarted := NewSubscriptionStore(dir)
	check(restarted, false, "a.second.example", "remote")
	check(restarted, true, "a.second.example", "remote")
	if restarted.Status(c)["rules"].Error == "" {
		t.Fatal("expected network failure status while retaining cache")
	}
}

func TestSubscriptionInvalid(t *testing.T) {
	store := NewSubscriptionStore(t.TempDir())
	for _, p := range []Provider{
		{URL: "file:///etc/passwd", Format: "text"},
		{URL: "https://user:password@example.com", Format: "text"},
		{URL: "https://example.com", Path: "/tmp/rules", Format: "text"},
		{URL: "https://example.com", UpdateIntervalHours: 721, Format: "text"},
	} {
		c := &Config{Providers: map[string]Provider{"bad": p}}
		if _, err := store.Compile(context.Background(), c, false, true); err == nil {
			t.Fatalf("accepted invalid provider: %+v", p)
		}
	}
}
