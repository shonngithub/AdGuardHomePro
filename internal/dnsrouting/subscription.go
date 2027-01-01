package dnsrouting

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ProviderStatus describes the last successfully parsed remote file and last
// refresh attempt.  Errors do not discard the last known good rules.
type ProviderStatus struct {
	Count int `json:"count"`
	UpdatedAt time.Time `json:"updated_at"`
	Error string `json:"error,omitempty"`
	attempt time.Time
}

// SubscriptionStore owns the persistent files and serializes updates.  DNS
// queries never access the store; they use the immutable compiled plan.
type SubscriptionStore struct {
	dir string
	client *http.Client
	compileMu sync.Mutex
	mu sync.RWMutex
	status map[Provider]ProviderStatus
}

// NewSubscriptionStore creates a store under AGH's work directory.
func NewSubscriptionStore(dir string) *SubscriptionStore {
	return &SubscriptionStore{
		dir: dir,
		client: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 || !validSubscriptionURL(req.URL) ||
					(via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https") {
					return fmt.Errorf("unsafe subscription redirect")
				}
				return nil
			},
		},
		status: make(map[Provider]ProviderStatus),
	}
}

func validSubscriptionURL(u *url.URL) bool {
	return u != nil && (u.Scheme == "https" || u.Scheme == "http") &&
		u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func (p Provider) interval() time.Duration {
	if p.UpdateIntervalHours == 0 {
		return 24 * time.Hour
	}
	return time.Duration(p.UpdateIntervalHours) * time.Hour
}

func (s *SubscriptionStore) get(p Provider) ProviderStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status[p]
}

func (s *SubscriptionStore) put(p Provider, status ProviderStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status[p] = status
}

// Status reports remote subscription state for the currently saved providers.
func (s *SubscriptionStore) Status(c *Config) map[string]ProviderStatus {
	result := make(map[string]ProviderStatus)
	if c != nil {
		for name, p := range c.Providers {
			if p.URL != "" {
				result[name] = s.get(p)
			}
		}
	}
	return result
}

func (s *SubscriptionStore) due(p Provider, st ProviderStatus) bool {
	if st.Error != "" {
		return time.Since(st.attempt) >= 5*time.Minute
	}
	return time.Since(st.UpdatedAt) >= p.interval()
}

// Due reports whether an enabled subscription needs updating.
func (s *SubscriptionStore) Due(c *Config) bool {
	if c == nil || !c.Enabled {
		return false
	}
	for _, p := range c.Providers {
		if p.URL != "" && s.due(p, s.get(p)) {
			return true
		}
	}
	return false
}

// Compile loads subscriptions before compiling a candidate.  When requested,
// disabled configurations also download their remote providers for preview.
func (s *SubscriptionStore) Compile(ctx context.Context, c *Config, force, preview bool) (*Plan, error) {
	s.compileMu.Lock()
	defer s.compileMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if c == nil {
		return nil, nil
	}
	remoteCount := 0
	for _, p := range c.Providers {
		if p.URL != "" {
			remoteCount++
		}
	}
	if remoteCount > 64 {
		return nil, fmt.Errorf("at most 64 remote rule providers are supported")
	}
	load := func(p Provider) (matcher, error) {
		if p.URL == "" {
			return loadProvider(p)
		}
		return s.load(ctx, p, force)
	}
	if !c.Enabled && preview {
		for name, p := range c.Providers {
			if p.URL != "" {
				if _, err := load(p); err != nil {
					return nil, fmt.Errorf("provider %q: %w", name, err)
				}
			}
		}
	}
	return compile(c, load)
}

func (s *SubscriptionStore) load(ctx context.Context, p Provider, force bool) (matcher, error) {
	u, err := url.Parse(p.URL)
	if err != nil || !validSubscriptionURL(u) || p.Path != "" || p.UpdateIntervalHours > 720 {
		return nil, fmt.Errorf("provide one HTTP(S) URL without credentials or fragment, and an interval of 1–720 hours (0 = 24)")
	}
	// Include parsing options in the cache identity, but not the interval.
	key := sha256.Sum256([]byte(p.URL + "\x00" + p.Format + "\x00" + p.Behavior + "\x00" + p.Category))
	path := filepath.Join(s.dir, fmt.Sprintf("%x.rules", key))
	var cached *ruleSet
	var updated time.Time
	if info, e := os.Stat(path); e == nil && info.Mode().IsRegular() && info.Size() <= maxProviderBytes {
		if data, e := os.ReadFile(path); e == nil && len(data) <= maxProviderBytes {
			cached, _ = parseProvider(p, data)
			if cached != nil {
				updated = info.ModTime()
			}
		}
	}
	st := s.get(p)
	st.UpdatedAt = updated
	if cached != nil {
		st.Count = cached.count
		if !force && !s.due(p, st) {
			s.put(p, st)
			return cached.match, nil
		}
	}

	st.attempt = time.Now()
	data, err := s.download(ctx, u)
	var set *ruleSet
	if err == nil {
		set, err = parseProvider(p, data)
	}
	if err == nil {
		err = s.write(path, data)
	}
	if err == nil {
		st.Count, st.UpdatedAt, st.Error = set.count, time.Now(), ""
		s.put(p, st)
		return set.match, nil
	}
	st.Error = err.Error()
	s.put(p, st)
	if cached != nil {
		return cached.match, nil
	}
	return nil, fmt.Errorf("subscription download or parse failed: %w", err)
}

func (s *SubscriptionStore) download(ctx context.Context, u *url.URL) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBytes+1))
	if err == nil && len(data) > maxProviderBytes {
		return nil, fmt.Errorf("provider exceeds 64 MiB")
	}
	return data, err
}

func (s *SubscriptionStore) write(path string, data []byte) error {
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".subscription-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
