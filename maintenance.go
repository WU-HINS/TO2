package main

import (
	"log"
	"runtime"
	"runtime/debug"
	"time"
)

// maintenance keeps memory low without touching the request path: it reclaims
// expired state, enforces the budget and reports pressure.
type maintenance struct {
	store    *Store
	limiter  *rateLimiter
	index    *routeIndex
	interval time.Duration
	budget   int
}

func newMaintenance(store *Store, limiter *rateLimiter, index *routeIndex, interval time.Duration, budget int) *maintenance {
	return &maintenance{store: store, limiter: limiter, index: index, interval: interval, budget: budget}
}

// configureRuntimeMemory keeps the Go heap near the container budget.
func configureRuntimeMemory(budget int) {
	if budget <= 0 {
		return
	}

	debug.SetGCPercent(50)
	// Leave headroom for the runtime's own structures and stacks.
	debug.SetMemoryLimit(int64(budget) * 3 / 2)
}

func (m *maintenance) tick() {
	expired := m.store.Sweep()
	m.limiter.sweep()

	if err := m.index.Flush(); err != nil {
		log.Printf("route index flush failed: %v", err)
	}

	used := m.store.Used()
	trimmed := 0

	// Soft limit at 75%: reclaim before hitting the hard budget, so requests do
	// not start failing with 503.
	if m.budget > 0 && used > m.budget*3/4 {
		trimmed = m.store.Trim(m.budget / 2)
	}

	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)

	if expired > 0 || trimmed > 0 || stats.HeapAlloc > uint64(m.budget) {
		log.Printf("maintenance: entries=%d used=%dB expired=%d trimmed=%d heap=%dB goroutines=%d",
			m.store.Len(), m.store.Used(), expired, trimmed, stats.HeapAlloc, runtime.NumGoroutine())
	}
}

func (m *maintenance) run(stop <-chan struct{}) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			m.tick()
		}
	}
}
