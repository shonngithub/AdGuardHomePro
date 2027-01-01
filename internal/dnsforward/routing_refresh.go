package dnsforward

import (
	"context"
	"fmt"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dnsrouting"
)

// startRoutingRefresh is called under serverLock.  Network requests must not
// hold that lock or routingMu: active DNS queries keep their original plan.
func (s *Server) startRoutingRefresh() {
	if s.subscriptions == nil || s.routingRefreshCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.routingRefreshCancel = cancel
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := s.refreshRouting(ctx, false); err != nil && ctx.Err() == nil {
					s.logger.WarnContext(ctx, "refreshing DNS routing subscriptions", "error", err)
				}
			}
		}
	}()
}

func (s *Server) refreshRouting(ctx context.Context, force bool) error {
	s.serverLock.RLock()
	c, running := s.conf.Routing, s.isRunning
	s.serverLock.RUnlock()
	if !running || s.subscriptions == nil {
		return fmt.Errorf("DNS server is not running")
	}
	if !force && !s.subscriptions.Due(c) {
		return nil
	}
	plan, err := s.subscriptions.Compile(ctx, c, force, force)
	if err != nil {
		return err
	}
	s.serverLock.Lock()
	defer s.serverLock.Unlock()
	if ctx.Err() != nil || !s.isRunning || s.conf.Routing != c {
		return fmt.Errorf("DNS routing configuration changed during refresh")
	}
	s.routingMu.Lock()
	defer s.routingMu.Unlock()
	if s.routing != nil && plan != nil {
		s.routing.plan = plan
	}
	return nil
}

func (s *Server) subscriptionStatus() map[string]dnsrouting.ProviderStatus {
	s.serverLock.RLock()
	c := s.conf.Routing
	s.serverLock.RUnlock()
	if s.subscriptions == nil {
		return map[string]dnsrouting.ProviderStatus{}
	}
	return s.subscriptions.Status(c)
}
