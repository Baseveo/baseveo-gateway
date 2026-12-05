// Package config reads the gateway settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// minimumSecretBytes matches the HS256 output size; API keys get the same floor so they cannot be guessed.
const minimumSecretBytes = 32

// Upstreams are the internal addresses of the services behind the gateway.
type Upstreams struct {
	Auth     *url.URL
	Rest     *url.URL
	Realtime *url.URL
	Storage  *url.URL
	Meta     *url.URL
}

// Config holds the gateway settings.
type Config struct {
	Port                   string
	Upstreams              Upstreams
	JWTSecret              []byte
	JWTIssuer              string
	AnonKey                string
	ServiceRoleKey         string
	RateLimitPerMinute     int
	AuthRateLimitPerMinute int
	CORSAllowedOrigins     []string
}

// Load reads the settings through lookup (os.LookupEnv in production) and reports every problem at once.
func Load(lookup func(string) (string, bool)) (Config, error) {
	var problems []error
	collect := func(err error) {
		if err != nil {
			problems = append(problems, err)
		}
	}

	settings := Config{
		Port:               valueOr(lookup, "PORT", "8000"),
		JWTSecret:          []byte(valueOr(lookup, "JWT_SECRET", "")),
		JWTIssuer:          valueOr(lookup, "JWT_ISSUER", "baseveo-auth"),
		AnonKey:            valueOr(lookup, "ANON_KEY", ""),
		ServiceRoleKey:     valueOr(lookup, "SERVICE_ROLE_KEY", ""),
		CORSAllowedOrigins: splitList(valueOr(lookup, "CORS_ALLOWED_ORIGINS", "")),
	}

	var err error
	settings.Upstreams.Auth, err = upstreamOr(lookup, "AUTH_URL", "http://auth:8001")
	collect(err)
	settings.Upstreams.Rest, err = upstreamOr(lookup, "REST_URL", "http://rest:8002")
	collect(err)
	settings.Upstreams.Realtime, err = upstreamOr(lookup, "REALTIME_URL", "http://realtime:8003")
	collect(err)
	settings.Upstreams.Storage, err = upstreamOr(lookup, "STORAGE_URL", "http://storage:8004")
	collect(err)
	settings.Upstreams.Meta, err = upstreamOr(lookup, "META_URL", "http://meta:8005")
	collect(err)
	settings.RateLimitPerMinute, err = positiveIntegerOr(lookup, "RATE_LIMIT_PER_MINUTE", 600)
	collect(err)
	settings.AuthRateLimitPerMinute, err = positiveIntegerOr(lookup, "AUTH_RATE_LIMIT_PER_MINUTE", 30)
	collect(err)

	collect(requireSecret("JWT_SECRET", string(settings.JWTSecret)))
	collect(requireSecret("ANON_KEY", settings.AnonKey))
	collect(requireSecret("SERVICE_ROLE_KEY", settings.ServiceRoleKey))
	if settings.AnonKey != "" && settings.AnonKey == settings.ServiceRoleKey {
		collect(errors.New("ANON_KEY and SERVICE_ROLE_KEY must differ"))
	}

	if len(problems) > 0 {
		return Config{}, errors.Join(problems...)
	}
	return settings, nil
}

func requireSecret(name, value string) error {
	if len(value) < minimumSecretBytes {
		return fmt.Errorf("%s must be at least %d bytes", name, minimumSecretBytes)
	}
	return nil
}

func valueOr(lookup func(string) (string, bool), name, fallback string) string {
	if value, found := lookup(name); found && value != "" {
		return value
	}
	return fallback
}

func upstreamOr(lookup func(string) (string, bool), name, fallback string) (*url.URL, error) {
	parsed, err := url.Parse(valueOr(lookup, name, fallback))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("%s must be an http or https URL with a host", name)
	}
	return parsed, nil
}

func positiveIntegerOr(lookup func(string) (string, bool), name string, fallback int) (int, error) {
	value := valueOr(lookup, name, "")
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return parsed, nil
}

func splitList(value string) []string {
	var items []string
	for item := range strings.SplitSeq(value, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			items = append(items, trimmed)
		}
	}
	return items
}
