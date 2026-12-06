package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"
)

// version is stamped at build time (-X main.version=...).
var version = "dev"

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(version)
		os.Exit(0)
	}

	// Container probes have no shell available (distroless): the binary probes itself.
	if len(os.Args) > 1 && (os.Args[1] == "-health" || os.Args[1] == "--health") {
		os.Exit(healthCheck())
	}

	_ = flag.Bool("print-jwks", false, "removed: the gateway no longer signs tokens")
	flag.Parse()

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	if cfg.IssuerDefaulted {
		source := "https unless loopback"
		if cfg.Scheme != "" {
			source = "ADAPTER_SCHEME=" + cfg.Scheme
		}

		log.Printf("WARN: ADAPTER_ISSUER not set; derived %s (%s; proxy headers are ignored)", cfg.Issuer, source)
	}

	if cfg.IssuerDerived {
		log.Printf("WARN: the listen address is a wildcard, so the derived issuer is a placeholder; set ADAPTER_ISSUER to the public URL")
	}

	if strings.HasPrefix(cfg.Issuer, "http://") && !strings.Contains(cfg.Issuer, "localhost") && !strings.Contains(cfg.Issuer, "127.0.0.1") {
		log.Printf("WARN: issuer is plain http (%s); production must use TLS", cfg.Issuer)
	}

	registered, started, skipped := cfg.Summary()
	sort.Strings(registered)
	sort.Strings(started)
	sort.Strings(skipped)
	log.Printf("registered providers: %s", strings.Join(registered, ", "))
	log.Printf("started providers: %s", orNone(started))

	if len(skipped) > 0 {
		log.Printf("registered but not started: %s", strings.Join(skipped, ", "))
	}

	var sign *signer

	if cfg.HasOIDC() {
		sign, err = newEphemeralSigner()
		if err != nil {
			log.Fatalf("signer: %v", err)
		}

		log.Printf("signing key: ephemeral ES384 (kid=%s), regenerated on every start", sign.kid)
	}

	configureRuntimeMemory(cfg.MemoryBudget)

	server, err := NewServer(cfg, sign)
	if err != nil {
		log.Fatalf("server: %v", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}

	go func() {
		mode := "translate (OAuth2 -> OAuth2, tokens untouched)"

		if cfg.HasOIDC() {
			mode = "translate + oidc wrap (OAuth2 -> OIDC for " + cfg.OIDCMappings() + ")"
		}

		log.Printf("listening on %s, issuer %s, %d allowed redirect(s), mode: %s, memory budget %d MiB",
			cfg.Addr, cfg.Issuer, len(cfg.AllowedRedirects), mode, cfg.MemoryBudget>>20)

		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	maintainer := newMaintenance(server.store, server.limiter, server.index, cfg.MaintenanceEvery, cfg.MemoryBudget)
	maintenanceStop := make(chan struct{})

	go maintainer.run(maintenanceStop)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	close(maintenanceStop)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("shutdown: %v", err)
	}

	server.Close()
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "(none)"
	}

	return strings.Join(list, ", ")
}

// healthCheck is the container probe: GET /healthz on the local listener.
func healthCheck() int {
	addr := envOr("ADAPTER_ADDR", ":8080")
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}

	client := &http.Client{Timeout: 2 * time.Second}

	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthz: %v\n", err)

		return 1
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthz: status %d\n", resp.StatusCode)

		return 1
	}

	return 0
}
