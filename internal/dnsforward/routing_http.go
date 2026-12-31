package dnsforward

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsrouting"
)

// handleGetRouting returns a snapshot of the optional routing configuration.
func (s *Server) handleGetRouting(w http.ResponseWriter, r *http.Request) {
	s.serverLock.RLock()
	c := s.conf.Routing
	s.serverLock.RUnlock()

	if c == nil {
		c = &dnsrouting.Config{
			DefaultPolicy: "legacy",
			Groups:        map[string]dnsrouting.Group{},
			Policies:      map[string][]string{},
			Clients:       map[string]string{},
			Providers:     map[string]dnsrouting.Provider{},
		}
	}
	aghhttp.WriteJSONResponseOK(r.Context(), s.logger, w, r, c)
}

// handleSetRouting validates the new routing configuration and atomically
// replaces the running group resolvers.  Existing AGH settings are unchanged.
func (s *Server) handleSetRouting(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := s.logger
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	var c *dnsrouting.Config
	if err := dec.Decode(&c); err != nil || c == nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "invalid routing configuration: %v", err)
		return
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "unexpected data after routing configuration")
		return
	}

	s.serverLock.RLock()
	running := s.isRunning
	s.serverLock.RUnlock()
	if !running {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "DNS server is not running")
		return
	}
	plan, err := s.compileRouting(ctx, c, true)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "invalid routing configuration: %s", err)
		return
	}

	s.serverLock.Lock()
	if !s.isRunning || s.routingBase == nil {
		s.serverLock.Unlock()
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusServiceUnavailable, "DNS server is not running")
		return
	}

	rt, err := s.buildRoutingPlan(ctx, c, s.routingBase, plan)
	if err != nil {
		s.serverLock.Unlock()
		aghhttp.ErrorAndLog(ctx, l, r, w, http.StatusBadRequest, "invalid routing configuration: %s", err)
		return
	}
	s.replaceRouting(ctx, rt)
	s.conf.Routing = c
	modifier := s.conf.ConfModifier
	s.serverLock.Unlock()

	modifier.Apply(ctx)
	aghhttp.WriteJSONResponseOK(ctx, l, w, r, c)
}

// handleRoutingStatus returns subscription metadata without changing the configuration.
func (s *Server) handleRoutingStatus(w http.ResponseWriter, r *http.Request) {
	aghhttp.WriteJSONResponseOK(r.Context(), s.logger, w, r, s.subscriptionStatus())
}

// handleRefreshRouting refreshes all saved remote providers.
func (s *Server) handleRefreshRouting(w http.ResponseWriter, r *http.Request) {
	if err := s.refreshRouting(r.Context(), true); err != nil {
		aghhttp.ErrorAndLog(r.Context(), s.logger, r, w, http.StatusBadRequest, "refreshing DNS routing: %s", err)
		return
	}
	aghhttp.WriteJSONResponseOK(r.Context(), s.logger, w, r, s.subscriptionStatus())
}
