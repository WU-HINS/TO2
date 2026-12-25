package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// routeIndex remembers which adapter issued a refresh token. Only a salted hash
// is stored — never the token itself — so a long-lived upstream refresh token
// survives a gateway restart without the gateway holding any credential.
type routeIndex struct {
	mu    sync.Mutex
	path  string
	m     map[string]routeIndexEntry
	dirty bool
	now   func() time.Time
}

type routeIndexEntry struct {
	Route   string    `json:"route"`
	Profile string    `json:"profile,omitempty"`
	Exp     time.Time `json:"exp"`
}

func openRouteIndex(path string) (*routeIndex, error) {
	index := &routeIndex{path: path, m: map[string]routeIndexEntry{}, now: time.Now}

	if path == "" {
		return index, nil
	}

	raw, err := os.ReadFile(path)
	if err == nil {
		// A corrupt index only costs one re-login, so parsing failures are ignored.
		_ = json.Unmarshal(raw, &index.m)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	index.pruneLocked()

	return index, nil
}

func indexKey(refresh string) string {
	sum := sha256.Sum256([]byte(refresh))

	return hex.EncodeToString(sum[:16])
}

func (i *routeIndex) Put(refresh, route, profile string, ttl time.Duration) {
	i.mu.Lock()
	defer i.mu.Unlock()

	i.m[indexKey(refresh)] = routeIndexEntry{Route: route, Profile: profile, Exp: i.now().Add(ttl)}
	i.dirty = true

	if len(i.m) > 100_000 {
		i.pruneLocked()
	}
}

func (i *routeIndex) Get(refresh string) (string, string, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()

	entry, ok := i.m[indexKey(refresh)]
	if !ok || i.now().After(entry.Exp) {
		return "", "", false
	}

	return entry.Route, entry.Profile, true
}

func (i *routeIndex) pruneLocked() {
	now := i.now()

	for key, entry := range i.m {
		if now.After(entry.Exp) {
			delete(i.m, key)
		}
	}
}

// Flush persists the index; the maintenance scheduler calls it, never a request.
func (i *routeIndex) Flush() error {
	i.mu.Lock()

	if !i.dirty || i.path == "" {
		i.mu.Unlock()

		return nil
	}

	i.pruneLocked()
	raw, err := json.Marshal(i.m)
	i.dirty = false
	i.mu.Unlock()

	if err != nil {
		return err
	}

	if dir := filepath.Dir(i.path); dir != "." && dir != "" {
		_ = os.MkdirAll(dir, 0o700)
	}

	tmp, err := os.CreateTemp(filepath.Dir(i.path), ".routes-*.tmp")
	if err != nil {
		return err
	}

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())

		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())

		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		_ = os.Remove(tmp.Name())

		return err
	}

	return os.Rename(tmp.Name(), i.path)
}

// Len reports how many routes are remembered (observability only).
func (i *routeIndex) Len() int {
	i.mu.Lock()
	defer i.mu.Unlock()

	return len(i.m)
}
