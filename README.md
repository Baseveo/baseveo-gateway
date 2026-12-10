# baseveo-gateway

The single public entry point of a Baseveo project: routing to services, API key and user token verification, rate limiting, CORS.

Part of [Baseveo](https://github.com/Baseveo), an open source backend-as-a-service platform.

## Routes

| Public prefix | Service | Notes |
| --- | --- | --- |
| `/auth/v1` | auth | `/auth/v1/token`, `signup`, `verify`, `otp`, `recover` and `resend` have a strict rate limit; `GET /auth/v1/authorize`, `GET /auth/v1/callback` and `POST /auth/v1/callback` (OAuth redirects; Apple posts a form) as well as `GET /auth/v1/.well-known/jwks.json` (token public keys) need no API key and run as `anon` |
| `/rest/v1` | rest | |
| `/realtime/v1` | realtime | also accepts the key as a `?apikey=` parameter, since browsers cannot set a header on a WebSocket |
| `/storage/v1` | storage | `GET` and `HEAD` under `/storage/v1/public/` and `/storage/v1/sign/`, and `PUT` under `/storage/v1/upload/sign/`, go through without a key, as `anon`: links and `<img>` cannot send headers, and a signed URL carries its own permission |
| `/meta/v1` | meta | `service_role` key only, without a user token: 403 otherwise |

The prefix is removed before forwarding: `/auth/v1/token` reaches auth as `/token`. `GET /healthz` answers without a key, with the gateway's own status and version: `{"service":"gateway","status":"ok","version":"v1.2.3"}`. Each service's probe is reachable through its prefix with an API key, for example `GET /auth/v1/healthz` or `GET /storage/v1/healthz` (`/meta/v1/healthz` with the `service_role` key), and answers the same shape with the service's name and version. A published image reports its release tag; an image built locally reports `dev`.

## What each request goes through

0. **Request ID**: the gateway gives each request a random ID (26 base32 characters), returned to the client in `X-Request-Id` on every response, gateway errors included, and passed to the service in the same header. A value sent by the client is replaced, and a service's value is removed from its response. CORS exposes it to browsers. It is the ID to give to find an `internal_error` in the logs.
1. **CORS**: preflights are handled directly, without a key.
2. **Routing**: the path is normalized (`.` and `..`), then matched to a prefix; otherwise 404 `not_found`.
3. **Rate limiting** per IP address (token bucket); beyond it, 429 `rate_limited` with `Retry-After`.
4. **API key** in the `apikey` header (except on keyless routes, see Routes, where no token is verified or forwarded): `anon` key (public clients) or `service_role` (trusted servers); otherwise 401 `invalid_api_key`.
5. **User token**: an `Authorization: Bearer` that differs from the API key is verified as a baseveo-auth access token: hybrid ML-DSA-65 + Ed25519 signature, with one of the keys in `JWT_PUBLIC_KEYS`; if invalid, 401 `invalid_token`. The gateway only has public keys: it cannot forge a token.
6. **Required role**: a restricted route (`/meta/v1`) refuses any role other than `service_role`, 403 `forbidden`.
7. **Forwarding** to the service with `X-Baseveo-Role` (`anon`, `service_role` or `authenticated`) and, for a signed-in user, `X-Baseveo-User-Id`, plus `X-Baseveo-User-Metadata` and `X-Baseveo-App-Metadata` (the token's `user_metadata` and `app_metadata` objects, as compact JSON), and `X-Baseveo-Claims` (all of the token's claims, as compact JSON). `X-Baseveo-*` headers sent by the client are removed, as is `apikey`. Each request also carries the service's secret in `X-Baseveo-Gateway-Secret`: the service refuses any request without it (`baseveo-go/gatewayauth`). Service unreachable: 502 `upstream_unavailable`.

## Errors

Error format: `{"error", "message"}`, plus `reason`, `parameter` and `expected` when they have a value. Every error response carries `X-Content-Type-Options: nosniff`.

| Status | `error` | `reason` | Notes |
| --- | --- | --- | --- |
| 404 | `not_found` | `unknown_service` | `expected` lists the services' prefixes |
| 429 | `rate_limited` | `request_limit`, or `sign_in_limit` on strictly limited routes | `Retry-After`, and the delay in the message |
| 401 | `invalid_api_key` | `missing_api_key` (absent, or in the URL of a route that only reads it from the header), `unknown_api_key` | `parameter` is `apikey` |
| 401 | `invalid_token` | `token_expired` (genuine but expired token: refresh the session), `invalid_token` | `WWW-Authenticate: Bearer error="invalid_token"` |
| 403 | `forbidden` | `role_not_allowed` | `expected` gives the required role |
| 502 | `upstream_unavailable` | | the message names the service's prefix |

A token's signature is checked before its expiry: a forged token never gets `token_expired`.

## Configuration

| Variable | Default | Role |
| --- | --- | --- |
| `JWT_PUBLIC_KEYS` | required | Access token public keys, comma-separated; `auth generate-signing-key` prints them. During a rotation, the old one and the new one |
| `ANON_KEY` | required, at least 32 bytes | Public key, distributed to client applications |
| `SERVICE_ROLE_KEY` | required, at least 32 bytes, different from `ANON_KEY` | Secret key, for servers only |
| `AUTH_SERVICE_SECRET`, `REST_SERVICE_SECRET`, `REALTIME_SERVICE_SECRET`, `STORAGE_SERVICE_SECRET`, `META_SERVICE_SECRET` | required, at least 32 bytes, all different from each other and from the keys | Secret sent to each service; each one only knows its own (that service's `GATEWAY_SECRET`) |
| `JWT_ISSUER` | `baseveo-auth` | Expected `iss` claim |
| `AUTH_URL`, `REST_URL`, `REALTIME_URL`, `STORAGE_URL`, `META_URL` | `http://auth:8001`, `http://rest:8002`, `http://realtime:8003`, `http://storage:8004`, `http://meta:8005` | Internal addresses of the services |
| `RATE_LIMIT_PER_MINUTE` | `600` | Requests per minute and per IP |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `30` | Same, on sign-in and sign-up |
| `CORS_ALLOWED_ORIGINS` | none | Allowed origins, comma-separated; `*` for all |
| `PORT` | `8000` | Listening port |

Generating a key: `openssl rand -base64 48`.

## Running

```bash
make build && JWT_PUBLIC_KEYS=... ANON_KEY=... SERVICE_ROLE_KEY=... AUTH_SERVICE_SECRET=... REST_SERVICE_SECRET=... REALTIME_SERVICE_SECRET=... STORAGE_SERVICE_SECRET=... META_SERVICE_SECRET=... ./bin/gateway
```

## Checking

```bash
make check
```

Runs golangci-lint, the tests (with the race detector) then the build. The proxy tests replace the services with a fake HTTP transport: no network.

## Known limitations

- The rate limit is counted per client TCP address. Behind a load balancer, all clients share its address; `X-Forwarded-For` will have to be read from a list of trusted proxies.
- Counters live in memory: with several gateway instances, each applies its own limit.
- The gateway's tests check `/realtime/v1`'s route and key parameter, not the WebSocket upgrade: that is only checked end to end, against the local stack (`baseveo-js` integration tests).

## License

Apache-2.0, see `LICENSE`. Contributions are signed off with `git commit -s` (DCO), see [CONTRIBUTING.md](https://github.com/Baseveo/.github/blob/main/CONTRIBUTING.md).
