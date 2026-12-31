package dnsforward

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
			r := httptest.NewRequest(http.MethodPost, "/control/dns_routing", strings.NewReader(tc.body))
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
