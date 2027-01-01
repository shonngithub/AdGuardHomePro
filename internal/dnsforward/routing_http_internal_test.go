package dnsforward

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
)

func TestRoutingHTTPValidation(t *testing.T) {
	s := &Server{logger: slog.Default()}
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"unknown_field", `{"enabled":false,"typo":true}`, http.StatusBadRequest},
		{"null", "null", http.StatusBadRequest},
		{"trailing", `{"enabled":false} {}`, http.StatusBadRequest},
		{"stopped", `{"enabled":false}`, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/control/dns_routing_config", strings.NewReader(tc.body))
			s.handleSetRouting(w, r)
			if w.Code != tc.want {
				t.Errorf("status = %d, want %d", w.Code, tc.want)
			}
			if s.conf.Routing != nil {
				t.Fatal("failed request changed routing configuration")
			}
		})
	}
}

// TestRoutingHTTPRegistration exercises the actual path-only AGH registrar.
// Before the fix, the duplicate route panicked when registering the handlers.
func TestRoutingHTTPRegistration(t *testing.T) {
	wasRegistered := webRegistered
	webRegistered = false
	t.Cleanup(func() { webRegistered = wasRegistered })

	mux := http.NewServeMux()
	s := &Server{logger: slog.Default()}
	s.conf.HTTPReg = aghhttp.NewDefaultRegistrar(mux, func(method string, h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != method {
				w.WriteHeader(http.StatusMethodNotAllowed)

				return
			}

			h(w, r)
		})
	})

	s.registerHandlers()
	// Like the real server, registration must also tolerate a reconfigure.
	s.registerHandlers()

	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, "/control/dns_routing", "", http.StatusOK},
		{http.MethodGet, "/control/dns_routing_status", "", http.StatusOK},
		{http.MethodPost, "/control/dns_routing_refresh", "", http.StatusBadRequest},
		{http.MethodPost, "/control/dns_routing_config", "null", http.StatusBadRequest},
		{http.MethodPost, "/control/dns_routing", "{}", http.StatusMethodNotAllowed},
		{http.MethodGet, "/control/dns_routing_config", "", http.StatusMethodNotAllowed},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		mux.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}
