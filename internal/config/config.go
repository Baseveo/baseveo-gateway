// Package config reads the gateway settings from environment variables.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/baseveo/baseveo-gateway/internal/application"
	basetoken "github.com/baseveo/baseveo-go/accesstoken"
)

// minimumSecretBytes gives API keys and service secrets 256 bits, so they cannot be guessed.
const minimumSecretBytes = 32

// placeholderMarker is the word every example key and secret of Baseveo contains. A copied
// example file must stop the gateway instead of serving with values published in baseveo-infra.
const placeholderMarker = "change-me"

// Upstreams are the internal addresses of the services behind the gateway, nil for a service
// that the profile leaves out.
type Upstreams struct {
	Auth     *url.URL
	Rest     *url.URL
	Realtime *url.URL
	Storage  *url.URL
	Meta     *url.URL
	// Functions is nil unless FUNCTIONS_SERVICE_SECRET is set.
	Functions *url.URL
}

// ServiceSecrets are what the gateway sends each service to show the request comes from it.
// Each service knows only its own, so a compromised service cannot call another one. Empty for a
// service that the profile leaves out.
type ServiceSecrets struct {
	Auth     string
	Rest     string
	Realtime string
	Storage  string
	Meta     string
	// Functions is empty when edge functions are off, whatever the profile.
	Functions string
}

// Config holds the gateway settings.
type Config struct {
	Port string
	// Profile is the set of services that run behind the gateway.
	Profile   Profile
	Upstreams Upstreams
	// JWTPublicKeys verify user access tokens; several are listed during a key rotation.
	JWTPublicKeys          []*basetoken.PublicKey
	JWTIssuer              string
	AnonKey                string
	ServiceRoleKey         string
	RateLimitPerMinute     int
	AuthRateLimitPerMinute int
	CORSAllowedOrigins     []string
	// ApplicationKeys name the servers of server-rendered applications; without any, their
	// sessions are off.
	ApplicationKeys []application.Key
	// ApplicationRateLimitPerMinute and ApplicationAuthRateLimitPerMinute bound each application
	// as a whole.
	ApplicationRateLimitPerMinute     int
	ApplicationAuthRateLimitPerMinute int
	ServiceSecrets                    ServiceSecrets
	// FunctionsRateLimitPerMinute and FunctionsAuthRateLimitPerMinute bound the calls that edge
	// functions make, all together.
	FunctionsRateLimitPerMinute     int
	FunctionsAuthRateLimitPerMinute int
	// KeylessRateLimitPerMinute bounds the calls of functions without API key, per client address.
	KeylessRateLimitPerMinute int
	// DeployKeys let the CI of a project deploy its edge functions, and nothing else.
	DeployKeys []application.Key
	// CORSAllowedHeaders are the request headers of the applications, on top of Baseveo's own.
	CORSAllowedHeaders []string
	// TrustedProxies are the reverse proxies whose X-Forwarded-For header the rate limit reads.
	TrustedProxies []netip.Prefix
	// IPv6RateLimitPrefixBits is the length of the network an IPv6 client is counted by.
	IPv6RateLimitPrefixBits int
	// BodyReadTimeout is how long a client may take to send a request body, on every route
	// but storage.
	BodyReadTimeout time.Duration
	// StorageBodyReadTimeout is the same for storage, longer because it receives file uploads.
	StorageBodyReadTimeout time.Duration
	// UpstreamTimeout is how long a service may take to start its answer, once it has the
	// whole request.
	UpstreamTimeout time.Duration
}

// Port returns the port the service listens on. It needs no other setting, for the healthcheck
// command.
func Port(lookup func(string) (string, bool)) string {
	return valueOr(lookup, "PORT", "8000")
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
		Port:               Port(lookup),
		JWTIssuer:          valueOr(lookup, "JWT_ISSUER", "baseveo-auth"),
		AnonKey:            valueOr(lookup, "ANON_KEY", ""),
		ServiceRoleKey:     valueOr(lookup, "SERVICE_ROLE_KEY", ""),
		CORSAllowedOrigins: splitList(valueOr(lookup, "CORS_ALLOWED_ORIGINS", "")),
	}

	var err error
	settings.Profile, err = parseProfile(valueOr(lookup, "BASEVEO_PROFILE", string(ProfileFull)))
	if err != nil {
		collect(err)
		// The other problems are reported for the strictest profile.
		settings.Profile = ProfileFull
	}
	settings.JWTPublicKeys, err = basetoken.ParsePublicKeys(valueOr(lookup, "JWT_PUBLIC_KEYS", ""))
	if err != nil {
		collect(fmt.Errorf("JWT_PUBLIC_KEYS: %w (printed by: auth generate-signing-key)", err))
	}
	settings.RateLimitPerMinute, err = positiveIntegerOr(lookup, "RATE_LIMIT_PER_MINUTE", 600)
	collect(err)
	settings.AuthRateLimitPerMinute, err = positiveIntegerOr(lookup, "AUTH_RATE_LIMIT_PER_MINUTE", 30)
	collect(err)
	settings.ApplicationKeys, err = namedKeys(applicationKeysVariable, valueOr(lookup, applicationKeysVariable, ""))
	collect(err)
	settings.ApplicationRateLimitPerMinute, err = positiveIntegerOr(lookup, "SSR_APPLICATION_RATE_LIMIT_PER_MINUTE", 60000)
	collect(err)
	settings.ApplicationAuthRateLimitPerMinute, err = positiveIntegerOr(lookup, "SSR_APPLICATION_AUTH_RATE_LIMIT_PER_MINUTE", 600)
	collect(err)
	settings.FunctionsRateLimitPerMinute, err = positiveIntegerOr(lookup, "FUNCTIONS_RATE_LIMIT_PER_MINUTE", 60000)
	collect(err)
	settings.FunctionsAuthRateLimitPerMinute, err = positiveIntegerOr(lookup, "FUNCTIONS_AUTH_RATE_LIMIT_PER_MINUTE", 600)
	collect(err)
	settings.KeylessRateLimitPerMinute, err = positiveIntegerOr(lookup, "FUNCTIONS_KEYLESS_RATE_LIMIT_PER_MINUTE", 600)
	collect(err)
	settings.CORSAllowedHeaders, err = requestHeaders(splitList(valueOr(lookup, "CORS_ALLOWED_HEADERS", "")))
	collect(err)
	settings.TrustedProxies, err = prefixes(lookup, "TRUSTED_PROXIES")
	collect(err)
	settings.IPv6RateLimitPrefixBits, err = positiveIntegerOr(lookup, "RATE_LIMIT_IPV6_PREFIX", 64)
	collect(err)
	if settings.IPv6RateLimitPrefixBits > 128 {
		collect(errors.New("RATE_LIMIT_IPV6_PREFIX must be between 1 and 128"))
	}
	settings.BodyReadTimeout, err = positiveDurationOr(lookup, "BODY_READ_TIMEOUT", 30*time.Second)
	collect(err)
	settings.StorageBodyReadTimeout, err = positiveDurationOr(lookup, "STORAGE_BODY_READ_TIMEOUT", time.Hour)
	collect(err)

	// The default lets meta end its longest request, QUERY_TIMEOUT (2 minutes by default), and
	// answer its own error.
	settings.UpstreamTimeout, err = positiveDurationOr(lookup, "UPSTREAM_TIMEOUT", 3*time.Minute)
	collect(err)

	var secrets []namedSecret
	for _, service := range []struct {
		service  Service
		variable string
		fallback string
		upstream **url.URL
		secret   *string
	}{
		{Auth, "AUTH", "http://auth:8001", &settings.Upstreams.Auth, &settings.ServiceSecrets.Auth},
		{Rest, "REST", "http://rest:8002", &settings.Upstreams.Rest, &settings.ServiceSecrets.Rest},
		{Realtime, "REALTIME", "http://realtime:8003", &settings.Upstreams.Realtime, &settings.ServiceSecrets.Realtime},
		{Storage, "STORAGE", "http://storage:8004", &settings.Upstreams.Storage, &settings.ServiceSecrets.Storage},
		{Meta, "META", "http://meta:8005", &settings.Upstreams.Meta, &settings.ServiceSecrets.Meta},
	} {
		// The settings of a service left out are not read: they may stay from a larger profile.
		if !settings.Profile.Runs(service.service) {
			continue
		}
		*service.upstream, err = upstreamOr(lookup, service.variable+"_URL", service.fallback)
		collect(err)
		*service.secret = valueOr(lookup, service.variable+"_SERVICE_SECRET", "")
		secrets = append(secrets, namedSecret{service.variable + "_SERVICE_SECRET", *service.secret})
	}
	// Functions belong to no profile: their secret turns them on.
	if settings.ServiceSecrets.Functions = valueOr(lookup, "FUNCTIONS_SERVICE_SECRET", ""); settings.ServiceSecrets.Functions != "" {
		settings.Upstreams.Functions, err = upstreamOr(lookup, "FUNCTIONS_URL", "http://functions:8006")
		collect(err)
		secrets = append(secrets, namedSecret{"FUNCTIONS_SERVICE_SECRET", settings.ServiceSecrets.Functions})
		settings.DeployKeys, err = namedKeys(deployKeysVariable, valueOr(lookup, deployKeysVariable, ""))
		collect(err)
	}
	secrets = append(secrets, namedSecret{"ANON_KEY", settings.AnonKey}, namedSecret{"SERVICE_ROLE_KEY", settings.ServiceRoleKey})
	for _, key := range settings.ApplicationKeys {
		secrets = append(secrets, namedSecret{"the key of " + key.Name + " in " + applicationKeysVariable, key.Value})
	}
	for _, key := range settings.DeployKeys {
		secrets = append(secrets, namedSecret{"the key of " + key.Name + " in " + deployKeysVariable, key.Value})
	}
	for index, secret := range secrets {
		collect(requireSecret(secret.name, secret.value))
		// A shared value would let whoever holds one credential pass for another: the anon key
		// ships in apps, and each service must not know the others' secrets.
		for _, other := range secrets[index+1:] {
			if secret.value != "" && secret.value == other.value {
				collect(fmt.Errorf("%s and %s must differ", secret.name, other.name))
			}
		}
	}

	if len(problems) > 0 {
		return Config{}, errors.Join(problems...)
	}
	return settings, nil
}

type namedSecret struct {
	name  string
	value string
}

const (
	applicationKeysVariable = "SSR_APPLICATION_KEYS"
	deployKeysVariable      = "FUNCTIONS_DEPLOY_KEYS"
	// maximumKeysPerName is the current key and the one that replaces it.
	maximumKeysPerName = 2
)

// keyName is short enough for a header and a log line, and holds nothing to escape there.
var keyName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// namedKeys reads name:key pairs. Its errors never quote a key.
func namedKeys(variable, value string) ([]application.Key, error) {
	var keys []application.Key
	count := map[string]int{}
	for index, item := range splitList(value) {
		name, key, found := strings.Cut(item, ":")
		if !found || !keyName.MatchString(name) {
			return nil, fmt.Errorf("%s: item %d must be written name:key, the name with lowercase letters, digits, - and _", variable, index+1)
		}
		count[name]++
		if count[name] > maximumKeysPerName {
			return nil, fmt.Errorf("%s: %s has more than %d keys", variable, name, maximumKeysPerName)
		}
		keys = append(keys, application.Key{Name: name, Value: key})
	}
	return keys, nil
}

// headerName is what a browser can send, without the characters that would write another header.
var headerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// requestHeaders refuses the headers with which a server names itself to the gateway: a browser
// holds none of these keys.
func requestHeaders(names []string) ([]string, error) {
	for _, name := range names {
		lower := strings.ToLower(name)
		if !headerName.MatchString(name) || strings.HasPrefix(lower, "baseveo-") || strings.HasPrefix(lower, "x-baseveo-") {
			return nil, fmt.Errorf("CORS_ALLOWED_HEADERS: %q is not the name of a header that a browser may send", name)
		}
	}
	return names, nil
}

func requireSecret(name, value string) error {
	if len(value) < minimumSecretBytes {
		return fmt.Errorf("%s must be at least %d bytes", name, minimumSecretBytes)
	}
	if strings.Contains(strings.ToLower(value), placeholderMarker) {
		return fmt.Errorf("%s is an example value: generate one with openssl rand -base64 48", name)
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

func positiveDurationOr(lookup func(string) (string, bool), name string, fallback time.Duration) (time.Duration, error) {
	value := valueOr(lookup, name, "")
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w (write it like 30s, 10m or 1h)", name, err)
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("%s must be positive", name)
	}
	return parsed, nil
}

// prefixes reads a comma-separated list of CIDR ranges or single addresses.
func prefixes(lookup func(string) (string, bool), name string) ([]netip.Prefix, error) {
	var parsed []netip.Prefix
	for _, item := range splitList(valueOr(lookup, name, "")) {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			address, addressErr := netip.ParseAddr(item)
			if addressErr != nil || address.Zone() != "" {
				return nil, fmt.Errorf("%s: %q is neither an IP address nor a CIDR range", name, item)
			}
			prefix = netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen())
		}
		parsed = append(parsed, prefix.Masked())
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
