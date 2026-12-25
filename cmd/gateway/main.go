// Command gateway runs the Baseveo gateway, the only public entry point of a Baseveo project.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/baseveo/baseveo-gateway/internal/accesstoken"
	"github.com/baseveo/baseveo-gateway/internal/apikey"
	"github.com/baseveo/baseveo-gateway/internal/application"
	"github.com/baseveo/baseveo-gateway/internal/config"
	"github.com/baseveo/baseveo-gateway/internal/cors"
	"github.com/baseveo/baseveo-gateway/internal/health"
	"github.com/baseveo/baseveo-gateway/internal/proxy"
	"github.com/baseveo/baseveo-gateway/internal/ratelimit"
	"github.com/baseveo/baseveo-gateway/internal/session"
	"github.com/baseveo/baseveo-go/readiness"
)

// version is set at build time (-ldflags "-X main.version=v1.2.3") by the release image, and
// reported by /healthz and /readyz.
var version = "dev"

const (
	readHeaderTimeout = 5 * time.Second
	// idleTimeout closes keep-alive connections that carry no request, so idle clients cannot
	// pile up open connections.
	idleTimeout     = 2 * time.Minute
	shutdownTimeout = 10 * time.Second
	sweepInterval   = time.Minute
)

func main() {
	// "gateway healthcheck" tells whether the service running in the same container is ready: the
	// image holds no other program to ask it.
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := readiness.Probe(context.Background(), config.Port(os.LookupEnv)); err != nil {
			slog.Error("healthcheck", "error", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	settings, err := config.Load(os.LookupEnv)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	signalContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	accessTokens, err := accesstoken.NewVerifier(settings.JWTPublicKeys, settings.JWTIssuer, time.Now)
	if err != nil {
		return fmt.Errorf("create access token verifier: %w", err)
	}

	limiter := ratelimit.New(settings.RateLimitPerMinute, time.Now)
	strictLimiter := ratelimit.New(settings.AuthRateLimitPerMinute, time.Now)
	applicationLimiter := ratelimit.New(settings.ApplicationRateLimitPerMinute, time.Now)
	applicationStrictLimiter := ratelimit.New(settings.ApplicationAuthRateLimitPerMinute, time.Now)
	functionsLimiter := ratelimit.New(settings.FunctionsRateLimitPerMinute, time.Now)
	functionsStrictLimiter := ratelimit.New(settings.FunctionsAuthRateLimitPerMinute, time.Now)
	keylessLimiter := ratelimit.New(settings.KeylessRateLimitPerMinute, time.Now)
	go sweepPeriodically(signalContext, limiter, strictLimiter, applicationLimiter, applicationStrictLimiter, functionsLimiter, functionsStrictLimiter, keylessLimiter)
	transport := proxy.NewTransport(settings.UpstreamTimeout)

	gateway := proxy.New(proxy.Dependencies{
		Routes:                   routes(settings),
		APIKeys:                  apikey.NewKeys(settings.AnonKey, settings.ServiceRoleKey),
		AccessTokens:             accessTokens,
		Limiter:                  limiter,
		StrictLimiter:            strictLimiter,
		Applications:             application.NewKeys(settings.ApplicationKeys),
		Sessions:                 session.NewChecker(settings.Upstreams.Auth, settings.ServiceSecrets.Auth, transport),
		ApplicationLimiter:       applicationLimiter,
		ApplicationStrictLimiter: applicationStrictLimiter,
		FunctionsKey:             proxy.FunctionsKey(settings.ServiceSecrets.Functions),
		FunctionsLimiter:         functionsLimiter,
		FunctionsStrictLimiter:   functionsStrictLimiter,
		KeylessLimiter:           keylessLimiter,
		DeployKeys:               application.NewKeys(settings.DeployKeys),
		CORS:                     cors.NewPolicy(settings.CORSAllowedOrigins, settings.CORSAllowedHeaders...),
		TrustedProxies:           settings.TrustedProxies,
		// One subscriber usually holds a whole IPv6 network, so the limits count networks.
		IPv6RateLimitPrefixBits: settings.IPv6RateLimitPrefixBits,
		Transport:               transport,
	})

	router := http.NewServeMux()
	router.Handle("GET /healthz", health.NewHandler("gateway", version))
	// No check: the gateway keeps serving the other routes when a service is down, and each
	// service answers for itself.
	router.Handle("GET "+readiness.Path, readiness.NewHandler("gateway", version, slog.Default()))
	router.Handle("/", gateway)

	address := ":" + settings.Port
	server := &http.Server{
		Addr:              address,
		Handler:           router,
		ReadHeaderTimeout: readHeaderTimeout,
		// No ReadTimeout for the whole request: each route sets its own body read limit, since
		// storage uploads need far longer than the other services.
		IdleTimeout: idleTimeout,
	}

	serverErrors := make(chan error, 1)
	go func() {
		slog.Info("listening", "address", address, "profile", settings.Profile, "functions", settings.ServiceSecrets.Functions != "")
		serverErrors <- server.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-signalContext.Done():
	}

	// A fresh context: the signal context is already cancelled at this point.
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return server.Shutdown(shutdownContext)
}

// routes gives the route of every service, those the profile leaves out included, so that the
// gateway can say that they are disabled.
func routes(settings config.Config) []proxy.Route {
	return []proxy.Route{
		{
			Prefix: "/auth/v1", Disabled: !settings.Profile.Runs(config.Auth), Upstream: settings.Upstreams.Auth, Secret: settings.ServiceSecrets.Auth, BodyReadTimeout: settings.BodyReadTimeout,
			// Endpoints that check passwords or codes, or that send emails.
			StrictPaths: []string{
				"/auth/v1/token", "/auth/v1/signup", "/auth/v1/verify",
				"/auth/v1/otp", "/auth/v1/recover", "/auth/v1/resend",
				"/auth/v1/factors/{id}/challenge", "/auth/v1/factors/{id}/verify",
				"/auth/v1/recovery-codes/verify",
			},
			// OAuth redirects come from the browser, which cannot add an apikey header. The
			// JWKS holds only public keys, fetched by JWT libraries that send no apikey either.
			KeylessReadPrefixes: []string{"/auth/v1/authorize", "/auth/v1/callback", "/auth/v1/.well-known/jwks.json"},
			// Apple sends the browser back to the callback with a form POST.
			KeylessFormPostPaths: []string{"/auth/v1/callback"},
			HiddenPrefixes:       []string{"/auth/v1/internal"},
			AcceptsSessions:      true,
		},
		{Prefix: "/rest/v1", Disabled: !settings.Profile.Runs(config.Rest), Upstream: settings.Upstreams.Rest, Secret: settings.ServiceSecrets.Rest, AcceptsSessions: true, BodyReadTimeout: settings.BodyReadTimeout},
		{Prefix: "/realtime/v1", Disabled: !settings.Profile.Runs(config.Realtime), Upstream: settings.Upstreams.Realtime, Secret: settings.ServiceSecrets.Realtime, AcceptsAPIKeyInQuery: true, BodyReadTimeout: settings.BodyReadTimeout},
		{
			Prefix: "/storage/v1", Disabled: !settings.Profile.Runs(config.Storage), Upstream: settings.Upstreams.Storage, Secret: settings.ServiceSecrets.Storage, AcceptsSessions: true,
			KeylessReadPrefixes: []string{"/storage/v1/public", "/storage/v1/sign"}, KeylessUploadPrefixes: []string{"/storage/v1/upload/sign"},
			// Longer, for large file uploads.
			BodyReadTimeout: settings.StorageBodyReadTimeout,
		},
		{Prefix: "/meta/v1", Disabled: !settings.Profile.Runs(config.Meta), Upstream: settings.Upstreams.Meta, Secret: settings.ServiceSecrets.Meta, RequiredRole: apikey.RoleServiceRole, BodyReadTimeout: settings.BodyReadTimeout},
		{
			Prefix: "/functions/v1", Disabled: settings.ServiceSecrets.Functions == "", Upstream: settings.Upstreams.Functions, Secret: settings.ServiceSecrets.Functions,
			RunsFunctions: true, AcceptsSessions: true, AcceptsAPIKeyInQuery: true, BodyReadTimeout: settings.BodyReadTimeout,
		},
	}
}

// sweepPeriodically frees the memory held for clients that went quiet.
func sweepPeriodically(ctx context.Context, limiters ...*ratelimit.Limiter) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, limiter := range limiters {
				limiter.Sweep()
			}
		}
	}
}
