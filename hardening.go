package main

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// --- per-IP token bucket -------------------------------------------------

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64
	burst   float64
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(rate, burst float64) *rateLimiter {
	if rate <= 0 {
		return nil
	}
	if burst < rate {
		burst = rate
	}

	return &rateLimiter{buckets: make(map[string]*bucket), rate: rate, burst: burst, now: time.Now}
}

func (rl *rateLimiter) allow(key string) bool {
	if rl == nil {
		return true
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	entry, ok := rl.buckets[key]
	if !ok || now.Sub(entry.last) > time.Minute {
		rl.buckets[key] = &bucket{tokens: rl.burst - 1, last: now}

		return true
	}

	entry.tokens += rl.rate * now.Sub(entry.last).Seconds()
	if entry.tokens > rl.burst {
		entry.tokens = rl.burst
	}
	entry.last = now

	if entry.tokens < 1 {
		return false
	}

	entry.tokens--

	return true
}

func (rl *rateLimiter) sweep() {
	if rl == nil {
		return
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	cutoff := rl.now().Add(-2 * time.Minute)
	for key, entry := range rl.buckets {
		if entry.last.Before(cutoff) {
			delete(rl.buckets, key)
		}
	}
}

// clientIP resolves the throttling key. Behind a reverse proxy every request
// arrives from the proxy, so the bucket must key on X-Forwarded-For — but only
// when the deployment says the proxy is trusted.
func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			// nginx's $proxy_add_x_forwarded_for *appends* the real peer, so the
			// attacker controls everything except the last hop. Use the last one.
			parts := strings.Split(forwarded, ",")
			last := strings.TrimSpace(parts[len(parts)-1])
			if normalized := normalizeIP(last); normalized != "" {
				return normalized
			}
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return normalizeIP(r.RemoteAddr)
	}

	return normalizeIP(host)
}

// normalizeIP collapses an IPv6 address to its /64 prefix: a single host usually
// owns a whole /64, so keying per address would let an attacker rotate freely.
func normalizeIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return strings.TrimSpace(raw)
	}

	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}

	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// --- middleware ----------------------------------------------------------

const maxParamLen = 2048

// maxCachedProfile bounds one cached provider profile (bytes).
const maxCachedProfile = 16 << 10

// truncateForLog keeps attacker-controlled text from amplifying a log line.
func truncateForLog(value string, limit int) string {
	if len(value) <= limit {
		return value
	}

	return value[:limit] + "..."
}

// tooLong rejects oversized query/form values before they reach any logic.
func tooLong(values ...string) bool {
	for _, value := range values {
		if len(value) > maxParamLen {
			return true
		}
	}

	return false
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
}

func withRecovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic while handling %s: %v", r.URL.Path, recovered)
				writeOAuthError(w, http.StatusInternalServerError, "server_error", "internal error")
			}
		}()

		next.ServeHTTP(w, r)
	})
}

// limitedByIP throttles the endpoints an unauthenticated caller can hammer.
func limitedByIP(next http.Handler, rl *rateLimiter, trustProxy bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protected := r.URL.Path == "/token" ||
			r.URL.Path == "/userinfo" ||
			r.URL.Path == "/userdata" ||
			strings.HasSuffix(r.URL.Path, "/authorize") ||
			strings.HasSuffix(r.URL.Path, "/callback")

		if protected && !rl.allow(clientIP(r, trustProxy)) {
			w.Header().Set("Retry-After", "1")
			writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many requests")

			return
		}

		next.ServeHTTP(w, r)
	})
}
