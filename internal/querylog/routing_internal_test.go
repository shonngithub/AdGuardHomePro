package querylog

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/miekg/dns"
)

func TestRoutingLogMetadata(t *testing.T) {
	params := &AddParams{
		Question: new(dns.Msg).SetQuestion("example.org.", dns.TypeA),
		Result: &filtering.Result{},
		RoutingPolicy: "smart",
		RoutingGroup: "foreign",
	}
	entry := newLogEntry(context.Background(), slog.Default(), params)
	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}

	var fields map[string]any
	if err = json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}

	decoded := &logEntry{}
	for _, key := range []string{"RoutingPolicy", "RoutingGroup"} {
		if err = logEntryHandlers[key](fields[key], decoded); err != nil {
			t.Fatal(err)
		}
	}
	if decoded.RoutingPolicy != "smart" || decoded.RoutingGroup != "foreign" {
		t.Fatalf("routing metadata lost: %q, %q", decoded.RoutingPolicy, decoded.RoutingGroup)
	}
}
