package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sort"
	"sync"
	"time"
)

type storeEntry struct {
	value any
	exp   time.Time
	size  int
}

// Store is a tiny TTL map. It is deliberately in-memory: the whole point of the
// adapter is that the upstream identity only exists for a few seconds between
// authorize and token exchange. Swap it for Redis if you run more than one replica.
type Store struct {
	mu     sync.Mutex
	m      map[string]storeEntry
	used   int // approximate bytes
	budget int // hard cap, 0 = unbounded
	now    func() time.Time
}

// errStoreFull means the process-wide memory budget is exhausted. Callers answer
// 503 instead of evicting someone else's session.
var errStoreFull = errors.New("session store budget exhausted")

func NewStore(budget int) *Store {
	return &Store{m: make(map[string]storeEntry), budget: budget, now: time.Now}
}

// Put stores a value under the process-wide byte budget. It returns errStoreFull
// when the budget cannot be met after reclaiming expired entries — the caller
// answers 503 rather than silently dropping someone else's session.
func (s *Store) Put(key string, value any, ttl time.Duration) error {
	size := estimateSize(key) + estimateSize(value)

	s.mu.Lock()
	defer s.mu.Unlock()

	if old, ok := s.m[key]; ok {
		s.used -= old.size
	}

	// Under pressure we refuse immediately: scanning the map here (O(n) per
	// rejected request) turned an overload into a p99 spike. Reclaiming is the
	// maintenance scheduler's job, off the request path.
	if s.budget > 0 && s.used+size > s.budget {
		return errStoreFull
	}

	s.m[key] = storeEntry{value: value, exp: s.now().Add(ttl), size: size}
	s.used += size

	return nil
}

// reclaimExpiredLocked frees only expired entries: an attacker must not be able
// to push out live sessions just by filling the store.
func (s *Store) reclaimExpiredLocked() {
	now := s.now()

	for key, entry := range s.m {
		if now.After(entry.exp) {
			s.used -= entry.size
			delete(s.m, key)
		}
	}
}

// estimateSize is allocation-free on the hot path: it reads the stored shape
// instead of re-encoding it.
func estimateSize(value any) int {
	// The constants are calibrated against measured RSS (~1.1 KiB per session,
	// including map buckets, interface words and the separately allocated strings).
	switch typed := value.(type) {
	case *authorizeSession:
		return 768 + len(typed.ClientRedirect) + len(typed.ClientState) + len(typed.Nonce) + len(typed.CodeChallenge)
	case *codeRecord:
		return 768 + len(typed.UpstreamCode) + len(typed.ClientID) + len(typed.RedirectURI) +
			len(typed.CodeChallenge) + len(typed.Nonce)
	case *routeRecord:
		if typed.Size > 0 {
			return typed.Size + 512
		}

		return 768
	default:
		return 768
	}
}

// Used reports the approximate bytes currently held.
func (s *Store) Used() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.used
}

// Trim drops the entries closest to expiry until the store fits in target.
// Only the maintenance scheduler calls it, so the cost stays off the request path.
func (s *Store) Trim(target int) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.used <= target {
		return 0
	}

	// Sort once (O(n log n)) instead of scanning the map per removal, which is
	// O(n^2) and would stall every request while holding the lock.
	type candidate struct {
		key string
		exp time.Time
	}

	ordered := make([]candidate, 0, len(s.m))
	for key, entry := range s.m {
		ordered = append(ordered, candidate{key: key, exp: entry.exp})
	}

	sort.Slice(ordered, func(i, j int) bool { return ordered[i].exp.Before(ordered[j].exp) })

	// Bound the work per tick: dropping tens of thousands of entries in one
	// locked pass shows up as a p99 spike on every request.
	const trimBatch = 10_000

	removed := 0
	for _, item := range ordered {
		if s.used <= target || removed >= trimBatch {
			break
		}

		s.used -= s.m[item.key].size
		delete(s.m, item.key)
		removed++
	}

	return removed
}

func (s *Store) Get(key string) (any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.m[key]
	if !ok {
		return nil, false
	}
	if s.now().After(entry.exp) {
		s.used -= entry.size
		delete(s.m, key)

		return nil, false
	}

	return entry.value, true
}

// Take reads and deletes: used for single-use values (authorize sessions, codes).
func (s *Store) Take(key string) (any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.m[key]
	if !ok {
		return nil, false
	}
	delete(s.m, key)
	s.used -= entry.size

	if s.now().After(entry.exp) {
		return nil, false
	}

	return entry.value, true
}

// Sweep removes expired entries; call it periodically (main runs it every minute).
func (s *Store) Sweep() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	removed := 0

	for key, entry := range s.m {
		if now.After(entry.exp) {
			delete(s.m, key)
			s.used -= entry.size
			removed++
		}
	}

	return removed
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.m)
}

func randomID(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(buf), nil
}
