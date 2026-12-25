# baseveo-gateway

The single public entry point of a Baseveo project: routing to services, API key and user token verification, rate limiting, CORS.

Part of [Baseveo](https://github.com/Baseveo), an open source backend-as-a-service platform.

## Routes

| Public prefix | Service | Notes |
| --- | --- | --- |
| `/auth/v1` | auth | `/auth/v1/token`, `signup`, `verify`, `otp`, `recover`, `resend`, `factors/{id}/challenge`, `factors/{id}/verify` and `recovery-codes/verify` have a strict rate limit; `GET /auth/v1/authorize`, `GET /auth/v1/callback` and `POST /auth/v1/callback` (OAuth redirects; Apple posts a form) as well as `GET /auth/v1/.well-known/jwks.json` (token public keys) need no API key and run as `anon` |
| `/rest/v1` | rest | |
| `/realtime/v1` | realtime | also accepts the `anon` key as a `?apikey=` parameter, since browsers cannot set a header on a WebSocket; the `service_role` key goes in the header only (see API key below) |
| `/storage/v1` | storage | `GET` and `HEAD` under `/storage/v1/public/` and `/storage/v1/sign/`, and `PUT` under `/storage/v1/upload/sign/`, go through without a key, as `anon`: links and `<img>` cannot send headers, and a signed URL carries its own permission |
| `/meta/v1` | meta | `service_role` key only, without a user token: 403 otherwise |
| `/functions/v1` | functions | off unless `FUNCTIONS_SERVICE_SECRET` is set, see [Edge functions](#edge-functions) |

Nothing under `/auth/v1/internal/` exists for clients, whatever their key: 404 `not_found`. Auth keeps these routes for the gateway.

The prefix is removed before forwarding: `/auth/v1/token` reaches auth as `/token`. `GET /healthz` answers without a key, with the gateway's own status and version: `{"service":"gateway","status":"ok","version":"v1.2.3"}`. Each service's probe is reachable through its prefix with an API key, for example `GET /auth/v1/healthz` or `GET /storage/v1/healthz` (`/meta/v1/healthz` with the `service_role` key), and answers the same shape with the service's name and version. A published image reports its release tag; an image built locally reports `dev`.

`GET /readyz` answers without a key too: 200 as soon as the gateway can route requests. It does not depend on the services, since the other routes keep working when one is down. Each service says whether it can serve requests through its prefix, with the same keys as its probe: `GET /rest/v1/readyz` answers 200, or 503 with the state of what the service needs. A service that the profile leaves out answers 404 `service_disabled` there. In the image, `/gateway healthcheck` asks for the gateway's own and exits with 1 when it is not ready.

## Profiles

`BASEVEO_PROFILE` says which services run behind the gateway. Compose (`baseveo-infra`) and `baseveo start` use the same names:

| Profile | Services behind the gateway |
| --- | --- |
| `auth` | auth |
| `api` | auth, rest |
| `backend` | auth, rest, realtime, storage |
| `full` (default) | auth, rest, realtime, storage, meta |

- **A service left out** answers 404 `service_disabled` on its whole prefix. Nothing is sent to it, and its secret and its URL are not read: they can stay in the environment from a larger profile.
- **A service of the profile** needs its secret: the gateway refuses to start when it is missing, too short or shared, and never drops a service by itself.
- **Edge functions** belong to no profile: `FUNCTIONS_SERVICE_SECRET` turns them on in any of them. Without it, `/functions/v1` answers 404 `service_disabled`.
- **Any other name**, in capitals for example, stops the gateway at start-up.

## What each request goes through

0. **Request ID**: the gateway gives each request a random ID (26 base32 characters), returned to the client in `X-Request-Id` on every response, gateway errors included, and passed to the service in the same header. A value sent by the client is replaced, and a service's value is removed from its response. CORS exposes it to browsers. It is the ID to give to find an `internal_error` in the logs.
1. **CORS**: preflights are handled directly, without a key.
2. **Routing**: the path is normalized (`.` and `..`), then matched to a prefix; otherwise 404 `not_found`. A service that the profile leaves out gets 404 `service_disabled`.
3. **Rate limiting** per IP address (token bucket); beyond it, 429 `rate_limited` with `Retry-After`. The server of an application is recognized here, see [Server-rendered applications](#server-rendered-applications).
4. **API key** in the `apikey` header (except on keyless routes, see Routes, where no token is verified or forwarded): `anon` key (public clients) or `service_role` (trusted servers); otherwise 401 `invalid_api_key`. The `service_role` key is refused in a `?apikey=` parameter on every route, even next to a header, with 401 `invalid_api_key` and reason `key_not_allowed_in_query`, and the request is not forwarded: proxy and CDN access logs record URLs, and this key bypasses row-level security. Server code sets the header on the WebSocket handshake instead.
5. **User token**: an `Authorization: Bearer` that differs from the API key is verified as a baseveo-auth access token: hybrid ML-DSA-65 + Ed25519 signature, with one of the keys in `JWT_PUBLIC_KEYS`; if invalid, 401 `invalid_token`. The gateway only has public keys: it cannot forge a token. The value of a server-rendered application is a session credential instead, checked by auth.
6. **Required role**: a restricted route (`/meta/v1`) refuses any role other than `service_role`, 403 `forbidden`.
7. **Forwarding** to the service with `X-Baseveo-Role` (`anon`, `service_role` or `authenticated`) and, for a signed-in user, `X-Baseveo-User-Id`, plus `X-Baseveo-User-Metadata` and `X-Baseveo-App-Metadata` (the token's `user_metadata` and `app_metadata` objects, as compact JSON), and `X-Baseveo-Claims` (all of the token's claims, as compact JSON). `X-Baseveo-*` headers sent by the client are removed, as are `apikey`, `Cookie`, `Baseveo-*` headers and session credentials. A request of an application also carries its name in `X-Baseveo-Application`. Each request also carries the service's secret in `X-Baseveo-Gateway-Secret`: the service refuses any request without it (`baseveo-go/gatewayauth`). Service unreachable: 503 `service_unavailable`. Service that has the whole request and does not start its answer within `UPSTREAM_TIMEOUT`: 504 `gateway_timeout`, and its connection is closed.

Connections: the request headers must arrive within 5 seconds, the body within `BODY_READ_TIMEOUT` (`STORAGE_BODY_READ_TIMEOUT` for storage), and an idle keep-alive connection is closed after 2 minutes.

## Server-rendered applications

The server of an application, a Next.js one for example, can act for the user of each page with one opaque session, without any token in the browser. [`@baseveo/ssr`](https://github.com/Baseveo/baseveo-js/tree/main/packages/ssr) sends these headers; the guide is [Server rendering](https://baseveo.com/docs/guides/server-rendering/).

| Header | Value |
| --- | --- |
| `apikey` | the `anon` key |
| `Baseveo-Application-Key` | the application's key, one of `SSR_APPLICATION_KEYS` |
| `Authorization` | `Bearer` and the session credential (`bvs_...`); absent for a visitor who is not signed in |
| `Baseveo-Client-IP` | the visitor's IP address, without a port |

- **Setting it up**: give each application a name and a key, `SSR_APPLICATION_KEYS=web:<key>`, with `openssl rand -base64 48`. The key belongs on the application's server only: CORS never lets a browser send it.
- **Replacing a key**: add the new one next to the old one (`web:<old>,web:<new>`), restart the gateway, change the application, then remove the old one. The name must not change: sessions belong to it.
- **The check**: the gateway asks auth about the credential on every request and keeps no answer, so a session that ended is refused at once by every gateway instance. When auth does not answer within 2 seconds, the answer is 503 `session_check_unavailable`. The request is never forwarded as `anon` instead.
- **Where**: `/auth/v1`, `/rest/v1` and `/storage/v1`, with the `anon` key. Realtime takes a token of its own, from `POST /auth/v1/realtime-token`.
- **Rate limits**: a visitor has the same limits as any client, counted by `Baseveo-Client-IP`. Without that header, only the limits of the application apply. Every other client's `Baseveo-Client-IP` is ignored.

The application's server calls the gateway directly or through a reverse proxy, over TLS unless both are on the same private network.

## Edge functions

`/functions/v1/{name}` calls a function of the project. The contract is [`functions.md`](https://github.com/Baseveo/baseveo-functions/blob/main/functions.md) in `baseveo-functions`.

- **Who may call** is a setting of the function, which its service applies. The gateway checks every credential that comes with the call and refuses a bad one, then says in `X-Baseveo-Key-Role` which key it saw: `anon`, `service_role` or `none`.
- **Without an API key**, the call goes to the service as `anon`, for the webhooks of other services. Its `Authorization` header is not checked: it is the provider's own. A key or a session of this project there gets 401. The rest of the service (`admin`, `executions`, probes) always needs a key.
- **A signed-in user's** access token stays in `Authorization`: the function calls the API as that user. For the session of a server-rendered application, auth gives an access token of 5 minutes at most in its place.
- **The `service_role` key** never reaches a function, even in `Authorization`.
- **A deploy key** of `FUNCTIONS_DEPLOY_KEYS` lets a CI deploy without the `service_role` key. It works in the `apikey` header, under `/functions/v1/admin` only: everywhere else it is an unknown key. The service then allows it to list, deploy and go back, and nothing more. Whoever deploys a function can read its secrets with it: protect this key.
- **What functions call**: they reach the API through this gateway, all from the address of their service. The service marks these calls with `Baseveo-Functions-Key`, derived from `FUNCTIONS_SERVICE_SECRET`. They then have their own limit, and `X-Baseveo-Function-Depth` says how many functions called each other. Any other `Baseveo-Function-*` header is removed.
- **The path** is normalized like any other: `a//b/../c` reaches the function as `a/c`.

## Errors

Error format: `{"error", "message"}`, plus `reason`, `parameter` and `expected` when they have a value. Every error response carries `X-Content-Type-Options: nosniff`.

| Status | `error` | `reason` | Notes |
| --- | --- | --- | --- |
| 404 | `not_found` | `unknown_service` | `expected` lists the prefixes of the enabled services |
| 404 | `service_disabled` | | the profile leaves this service out, see [Profiles](#profiles); `expected` lists the prefixes of the enabled ones |
| 429 | `rate_limited` | `request_limit`, or `sign_in_limit` on strictly limited routes; `application_limit` for a whole server-rendered application; `functions_limit` for the calls that functions make | `Retry-After`, and the delay in the message |
| 404 | `not_found` | `unknown_route` | a route that auth keeps for the gateway |
| 400 | `invalid_request` | `missing_application_key`, `conflicting_credentials` (a session with the `service_role` key, or for a service that does not take one), `invalid_client_ip` | see [Server-rendered applications](#server-rendered-applications) |
| 401 | `invalid_application` | `unknown_application_key` | |
| 401 | `invalid_session` | `unknown_session`, `session_expired`, `session_revoked`, `session_replaced` | auth's answer |
| 503 | `session_check_unavailable` | | auth did not say whether the session is valid: keep it and try again. The log line is `session check failed` |
| 401 | `invalid_api_key` | `missing_api_key` (absent, or in the URL of a route that only reads it from the header), `unknown_api_key`, `key_not_allowed_in_query` (`service_role` key in the URL: send it in the `apikey` header) | `parameter` is `apikey` |
| 401 | `invalid_token` | `token_expired` (genuine but expired token: refresh the session), `invalid_token` | `WWW-Authenticate: Bearer error="invalid_token"` |
| 403 | `forbidden` | `role_not_allowed` | `expected` gives the required role |
| 408 | `request_timeout` | `body_too_slow` | the request body did not arrive within `BODY_READ_TIMEOUT` (`STORAGE_BODY_READ_TIMEOUT` on `/storage/v1`) |
| 503 | `service_unavailable` | | the service could not be reached, or closed the connection; the message names its prefix. A service can also answer 503 itself, with its own code |
| 504 | `gateway_timeout` | | the service did not start its answer within `UPSTREAM_TIMEOUT`; it may have done what was asked, so check before sending a write again |

The log line `upstream request failed` gives the code in `answer`, with the request ID and the cause.

A token's signature is checked before its expiry: a forged token never gets `token_expired`.

## Configuration

| Variable | Default | Role |
| --- | --- | --- |
| `JWT_PUBLIC_KEYS` | required | Access token public keys, comma-separated; `auth generate-signing-key` prints them. During a rotation, the old one and the new one |
| `ANON_KEY` | required, at least 32 bytes | Public key, distributed to client applications |
| `SERVICE_ROLE_KEY` | required, at least 32 bytes, different from `ANON_KEY` | Secret key, for servers only |
| `AUTH_SERVICE_SECRET`, `REST_SERVICE_SECRET`, `REALTIME_SERVICE_SECRET`, `STORAGE_SERVICE_SECRET`, `META_SERVICE_SECRET` | required for the services of the profile, at least 32 bytes, all different from each other and from the keys | Secret sent to each service; each one only knows its own (that service's `GATEWAY_SECRET`) |
| `FUNCTIONS_SERVICE_SECRET` | none | Turns edge functions on; same rules as the other secrets |
| `FUNCTIONS_DEPLOY_KEYS` | none | Keys that only deploy edge functions, `name:key` separated by commas; same rules as `SSR_APPLICATION_KEYS`, two keys per name during a replacement |
| `FUNCTIONS_URL` | `http://functions:8006` | Internal address of their service |
| `FUNCTIONS_RATE_LIMIT_PER_MINUTE` | `60000` | Requests per minute that all functions together send to the API |
| `FUNCTIONS_AUTH_RATE_LIMIT_PER_MINUTE` | `600` | Same, on the strictly limited routes |
| `FUNCTIONS_KEYLESS_RATE_LIMIT_PER_MINUTE` | `600` | Calls of functions without an API key, per minute and per client IP, apart from `RATE_LIMIT_PER_MINUTE` |
| `BASEVEO_PROFILE` | `full` | Services that run behind the gateway: `auth`, `api`, `backend` or `full`, see [Profiles](#profiles) |
| `JWT_ISSUER` | `baseveo-auth` | Expected `iss` claim |
| `AUTH_URL`, `REST_URL`, `REALTIME_URL`, `STORAGE_URL`, `META_URL` | `http://auth:8001`, `http://rest:8002`, `http://realtime:8003`, `http://storage:8004`, `http://meta:8005` | Internal addresses of the services |
| `RATE_LIMIT_PER_MINUTE` | `600` | Requests per minute and per client IP |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `30` | Same, on the strictly limited routes: sign-in, sign-up, email codes and second factor codes |
| `SSR_APPLICATION_KEYS` | none | Keys of server-rendered applications, as `name:key` pairs separated by commas; at most 2 keys for a name. A name has lowercase letters, digits, `-` and `_`, 63 at most. A key has at least 32 bytes and differs from every other key and secret. Without any, their sessions are off |
| `SSR_APPLICATION_RATE_LIMIT_PER_MINUTE` | `60000` | Requests per minute of a whole application |
| `SSR_APPLICATION_AUTH_RATE_LIMIT_PER_MINUTE` | `600` | Same, on the strictly limited routes |
| `RATE_LIMIT_IPV6_PREFIX` | `64` | IPv6 clients are counted by network: addresses that share their first this many bits (1 to 128) share one limit, since one subscriber usually holds a whole /64. IPv4 clients, also when they arrive as IPv4-mapped IPv6, are counted by address |
| `BODY_READ_TIMEOUT` | `30s` | How long a client may take to send a request body, counted from the start of the request, on every route but storage; beyond it, 408 `request_timeout`. See `UPSTREAM_TIMEOUT` for the answer |
| `STORAGE_BODY_READ_TIMEOUT` | `1h` | Same on `/storage/v1`, longer for file uploads: raise it if your users upload large files over slow links |
| `UPSTREAM_TIMEOUT` | `3m` | How long a service may take to start its answer, once it has the whole request; beyond it, 504 `gateway_timeout`. An answer that has started, a download or a WebSocket for example, has no time limit. Keep it above meta's `QUERY_TIMEOUT` (2 minutes by default), or long queries of the SQL editor get this error instead of their own |
| `TRUSTED_PROXIES` | none | Reverse proxies in front of the gateway, as IP addresses or CIDR ranges, comma-separated (`172.16.0.0/12,fd00::/8`); see [Behind a reverse proxy](#behind-a-reverse-proxy) |
| `CORS_ALLOWED_ORIGINS` | none | Allowed origins, comma-separated; `*` for all |
| `CORS_ALLOWED_HEADERS` | none | Request headers of your applications that browsers may send, on top of Baseveo's own, comma-separated: `X-Idempotency-Key` for example |
| `PORT` | `8000` | Listening port |

The gateway refuses to start when a key or a service secret contains `change-me`, in any case: those are the example values of `compose/.env.example`. Generate each one with `openssl rand -base64 48`.

Generating a key: `openssl rand -base64 48`.

## Behind a reverse proxy

The rate limit counts requests per client address. By default that is the TCP peer address and `X-Forwarded-For` is ignored, since any client can send it. Behind a reverse proxy that terminates TLS, the peer is always the proxy, so every client would share one counter: list the proxy in `TRUSTED_PROXIES`.

For a request whose peer is in `TRUSTED_PROXIES`, the gateway reads `X-Forwarded-For` from right to left, skips every trusted address, and counts the request against the first one that is not trusted. Entries to the left of it were written by the client and are never read. Only `X-Forwarded-For` is read, not `Forwarded`: the proxy must append the client address to it, which Caddy, Traefik, nginx (`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`) and HAProxy (`option forwardfor`) do.

- List only addresses that only your proxies can use, such as the Compose network's range when the gateway's port is not published elsewhere. A peer in that list can make the gateway count its requests against any address.
- Leave it empty when clients reach the gateway directly.

## Running

```bash
make build && JWT_PUBLIC_KEYS=... ANON_KEY=... SERVICE_ROLE_KEY=... AUTH_SERVICE_SECRET=... REST_SERVICE_SECRET=... REALTIME_SERVICE_SECRET=... STORAGE_SERVICE_SECRET=... META_SERVICE_SECRET=... ./bin/gateway
```

## Checking

The `e2e` workflow tests the proposed merge on internal pull requests (except Dependabot) and can also run manually. It builds this checkout with the other stack components and runs the [SDK end-to-end suite](https://github.com/Baseveo/baseveo-js#end-to-end-tests-from-source). The job summary lists the exact revisions.

```bash
make check
```

Runs golangci-lint, the tests (with the race detector) then the build. The proxy tests replace the services with a fake HTTP transport: no network.

## Known limitations

- Counters live in memory: with several gateway instances, each applies its own limit.
- The gateway's tests check `/realtime/v1`'s route and key parameter, not the WebSocket upgrade: that is only checked end to end, against the local stack (`baseveo-js` integration tests).

## License

Apache-2.0, see `LICENSE`. The image holds the licenses of its dependencies in `/licenses`. Contributions are signed off with `git commit -s` (DCO), see [CONTRIBUTING.md](https://github.com/Baseveo/.github/blob/main/CONTRIBUTING.md).
