# baseveo-gateway

Baseveo's Go gateway, the only publicly exposed service. How it works and how to configure it in `README.md`.

## Commands

- `make test`: unit tests (`go test -race ./...`), without network
- `make lint`: golangci-lint v2, configured in `.golangci.yml`
- `make check`: lint, tests and build, to run before handing in a change
- End-to-end (`.github/workflows/e2e.yml`): pull requests and manual runs use the shared source stack workflow pinned in this repository.
- CI (`.github/workflows/check.yml`, on every push to `main` and every pull request): lint and `make test build`
- DCO (`.github/workflows/dco.yml`, on every pull request): fails if a commit is not signed off by its own author; rules in `CONTRIBUTING.md` of `Baseveo/.github`
- Security (`.github/workflows/security.yml`, on every push to `main`, every pull request and every Monday): govulncheck, gitleaks on the whole history and zizmor on the workflows, through the workflow shared in `Baseveo/.github` and pinned to one of its commits; false positives of gitleaks go in `.gitleaksignore`
- Release (`.github/workflows/release.yml`, on every `v*.*.*` tag): amd64 and arm64 image pushed to `ghcr.io/baseveo/baseveo-gateway`

## Structure

- `internal/proxy`: the pipeline (CORS, routing, limit, key, token, forwarding) and the identity headers; `application.go` holds the part of server-rendered applications, `functions.go` the part of edge functions
- `internal/apikey`: recognizing the `anon` and `service_role` keys
- `internal/accesstoken`: verifying baseveo-auth access tokens with the public keys, around baseveo-go's `accesstoken` package
- `internal/application`: recognizing the keys of server-rendered applications
- `internal/session`: asking auth who holds a session credential, on every request; its answer is never kept
- `internal/ratelimit`: token bucket per client
- `internal/cors`: CORS policy
- `internal/health`: `GET /healthz`, with the version the service was built as; `GET /readyz` comes from baseveo-go's `readiness`
- `internal/config`: environment variables; `profile.go` lists the services of each profile, which must stay the same as in `baseveo-infra` and `baseveo-cli`
- `cmd/gateway/main.go`: route declarations and wiring; its tests run the real routes and transport over the loopback

## Conventions

- Imports grouped as stdlib, external, then `github.com/baseveo`.
- Table-driven tests with testify, Arrange-Act-Assert; injected clock; services are simulated by an `http.RoundTripper` in `internal/proxy/handler_test.go`.
- Never forward an `X-Baseveo-*` header coming from the client: services rely on them to know the caller.
- A request whose session cannot be checked is answered 503, never forwarded as `anon`.
- Each route sends the secret of its own service only (`X-Baseveo-Gateway-Secret`), set in `Rewrite` on the outgoing request, so a `Connection` header cannot remove it.
- `github.com/baseveo/baseveo-go` (access tokens, error bodies, readiness, request identifiers) is vendored in `vendor/`: after a new tag, `go get github.com/baseveo/baseveo-go@<tag> && go mod tidy && go mod vendor`.
