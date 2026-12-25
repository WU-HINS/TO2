package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"
)

// The middleware keeps ONE runtime setting: which callback URIs are allowed.
// Client id/secret are supplied by the caller and forwarded to the provider;
// adapter definitions ship inside the binary.

//go:embed adapters/*.json
var embeddedAdapters embed.FS

var routeIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

type Config struct {
	Addr             string
	Issuer           string
	Mappings         map[string]*Mapping
	AllowedRedirects []string
	RateLimit        float64
	RateBurst        float64
	TrustProxy       bool
	MemoryBudget     int
	MaintenanceEvery time.Duration
	RouteIndex       string
	IssuerDefaulted  bool
	IssuerDerived    bool
	Scheme           string
	IssuerPinned     bool
}

func LoadConfigFromEnv() (*Config, error) {
	cfg := &Config{
		Addr:             envOr("ADAPTER_ADDR", ":8080"),
		Issuer:           strings.TrimSuffix(os.Getenv("ADAPTER_ISSUER"), "/"),
		RateLimit:        envFloat("ADAPTER_RATE_LIMIT", 50),
		RateBurst:        envFloat("ADAPTER_RATE_BURST", 100),
		TrustProxy:       os.Getenv("ADAPTER_TRUST_PROXY") == "1",
		MemoryBudget:     envInt("ADAPTER_MEMORY_BUDGET_MB", 128) << 20,
		MaintenanceEvery: time.Duration(envInt("ADAPTER_MAINTENANCE_SECONDS", 30)) * time.Second,
		RouteIndex:       envOr("ADAPTER_ROUTE_INDEX", "oauth2-adapter-routes.json"),
	}

	// ADAPTER_SCHEME lets a deployment declare the scheme explicitly instead of
	// deriving it from the listen address (and never from a proxy header).
	scheme := strings.ToLower(strings.TrimSpace(os.Getenv("ADAPTER_SCHEME")))
	if scheme != "" && scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("ADAPTER_SCHEME must be http or https, got %q", scheme)
	}
	cfg.Scheme = scheme

	cfg.IssuerPinned = cfg.Issuer != ""

	if cfg.Issuer == "" {
		cfg.Issuer = defaultIssuer(cfg.Addr, cfg.Scheme)
		cfg.IssuerDefaulted = true

		if strings.HasPrefix(cfg.Addr, "0.0.0.0:") || strings.HasPrefix(cfg.Addr, ":") {
			// A wildcard listen address is not a public host: the derived URL is a
			// placeholder until ADAPTER_ISSUER is set.
			cfg.IssuerDerived = true
		}
	}

	redirects := splitList(os.Getenv("ADAPTER_REDIRECT_PREFIXES"))
	if len(redirects) == 0 {
		return nil, fmt.Errorf("refusing to start: ADAPTER_REDIRECT_PREFIXES must list the allowed callback URIs")
	}
	cfg.AllowedRedirects = redirects

	mappings, err := loadMappings()
	if err != nil {
		return nil, err
	}
	cfg.Mappings = mappings

	return cfg, nil
}

func loadMappings() (map[string]*Mapping, error) {
	mappings := map[string]*Mapping{}

	// ADAPTER_BUNDLED=0 disables the embedded adapters (useful when only ADAPTER_MAPPINGS should be served).
	if os.Getenv("ADAPTER_BUNDLED") != "0" {
		entries, err := embeddedAdapters.ReadDir("adapters")
		if err != nil {
			return nil, fmt.Errorf("embedded adapters: %w", err)
		}

		for _, entry := range entries {
			raw, err := embeddedAdapters.ReadFile("adapters/" + entry.Name())
			if err != nil {
				return nil, fmt.Errorf("embedded adapter %s: %w", entry.Name(), err)
			}

			var bundled map[string]*Mapping
			if err := json.Unmarshal([]byte(expandEnv(string(raw))), &bundled); err != nil {
				return nil, fmt.Errorf("embedded adapter %s: %w", entry.Name(), err)
			}

			for id, mapping := range bundled {
				mappings[id] = mapping
			}
		}

	}

	// Optional local override / extra adapter; same id replaces the bundled one.
	if raw := os.Getenv("ADAPTER_MAPPINGS"); raw != "" {
		var overrides map[string]*Mapping
		if err := json.Unmarshal([]byte(raw), &overrides); err != nil {
			return nil, fmt.Errorf("ADAPTER_MAPPINGS: %w", err)
		}

		for id, mapping := range overrides {
			mappings[id] = mapping
		}
	}

	if len(mappings) == 0 {
		return nil, fmt.Errorf("no adapters available")
	}

	return activate(mappings)
}

// expandEnv lets a bundled adapter reference deployment values.
func expandEnv(raw string) string {
	return os.Expand(raw, func(key string) string {
		return os.Getenv(key)
	})
}

func activate(mappings map[string]*Mapping) (map[string]*Mapping, error) {
	for id, mapping := range mappings {
		if !routeIDRE.MatchString(id) {
			return nil, fmt.Errorf("mapping id %q must match %s", id, routeIDRE)
		}

		mapping.ID = id

		if err := mapping.Validate(); err != nil {
			return nil, fmt.Errorf("adapter %q: %w", id, err)
		}
	}

	return mappings, nil
}

// defaultIssuer derives the public base URL without trusting any proxy header.
// https is the default; only a loopback listen address keeps http so local
// development stays usable. X-Forwarded-Proto is deliberately ignored: the
// gateway decides the scheme itself.
func defaultIssuer(addr, declaredScheme string) string {
	host := addr
	if strings.HasPrefix(addr, ":") {
		host = "localhost" + addr
	}

	// An explicit declaration wins; otherwise https unless the address is loopback.
	if declaredScheme != "" {
		return declaredScheme + "://" + host
	}

	if isLoopbackHost(host) {
		return "http://" + host
	}

	return "https://" + host
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if parsed, _, err := net.SplitHostPort(hostport); err == nil {
		host = parsed
	}

	host = strings.Trim(strings.ToLower(host), "[]")

	return host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.")
}

func envInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	var parsed int
	if _, err := fmt.Sscanf(value, "%d", &parsed); err != nil || parsed <= 0 {
		return fallback
	}

	return parsed
}

func envFloat(key string, fallback float64) float64 {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}

	var parsed float64
	if _, err := fmt.Sscanf(value, "%f", &parsed); err != nil || parsed < 0 {
		return fallback
	}

	return parsed
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}

	return fallback
}

func splitList(value string) []string {
	var out []string

	for _, part := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}

	return out
}

func (c *Config) HasOIDC() bool {
	for _, mapping := range c.Mappings {
		if mapping.Mode == "oidc" || mapping.HasProfile("oidc") {
			return true
		}
	}

	return false
}

func (c *Config) OIDCMappings() string {
	var ids []string

	for id, mapping := range c.Mappings {
		if mapping.Mode == "oidc" || mapping.HasProfile("oidc") {
			ids = append(ids, id)
		}
	}

	if len(ids) == 0 {
		return "(none)"
	}

	return strings.Join(ids, ", ")
}

func (c *Config) Summary() (registered []string, started []string, skipped []string) {
	for id, mapping := range c.Mappings {
		registered = append(registered, id)

		if ready, reason := mapping.Ready(); ready {
			started = append(started, id)
		} else {
			skipped = append(skipped, id+" ("+reason+")")
		}
	}

	return registered, started, skipped
}
