# baseveo-gateway

Seul point d'entrée public d'un projet Baseveo : routage vers les services, vérification des clés API et des jetons utilisateur, limitation de débit, CORS.

Fait partie de Baseveo, une plateforme backend-as-a-service open source. Vue d'ensemble des services : `baseveo-docs/architecture.md`. Choix de conception : `baseveo-docs/decisions/0003-gateway.md`.

## Routes

| Préfixe public | Service | Particularité |
| --- | --- | --- |
| `/auth/v1` | auth | `/auth/v1/token`, `signup`, `verify`, `otp`, `recover` et `resend` ont une limite de débit stricte ; `GET /auth/v1/authorize` et `GET /auth/v1/callback` (redirections OAuth) ainsi que `GET /auth/v1/.well-known/jwks.json` (clés publiques des jetons) se passent de clé API et s'exécutent en `anon` |
| `/rest/v1` | rest | |
| `/realtime/v1` | realtime | accepte aussi la clé en paramètre `?apikey=`, les navigateurs ne pouvant pas poser d'en-tête sur une WebSocket |
| `/storage/v1` | storage | `GET` et `HEAD` sous `/storage/v1/public/` et `/storage/v1/sign/`, et `PUT` sous `/storage/v1/upload/sign/`, passent sans clé, en `anon` : les liens et `<img>` ne peuvent pas envoyer d'en-tête, et une URL signée porte sa propre permission |
| `/meta/v1` | meta | clé `service_role` seulement, sans jeton utilisateur : 403 sinon |

Le préfixe est retiré avant transmission : `/auth/v1/token` arrive sur auth en `/token`. `GET /healthz` répond sans clé.

## Ce que fait chaque requête

0. **Identifiant de requête** : le gateway donne à chaque requête un identifiant aléatoire (26 caractères base32), renvoyé au client dans `X-Request-Id` sur toute réponse, erreurs du gateway comprises, et transmis au service dans le même en-tête. Une valeur envoyée par le client est remplacée, et celle d'un service est retirée de sa réponse. CORS l'expose aux navigateurs. C'est l'identifiant à donner pour retrouver une `internal_error` dans les logs.
1. **CORS** : les preflights sont traités directement, sans clé.
2. **Routage** : le chemin est normalisé (`.` et `..`), puis associé à un préfixe ; sinon 404 `not_found`.
3. **Limitation de débit** par adresse IP (token bucket) ; au-delà, 429 `rate_limited` avec `Retry-After`.
4. **Clé API** dans l'en-tête `apikey` (sauf routes sans clé, voir Routes, où aucun jeton n'est vérifié ni transmis) : clé `anon` (clients publics) ou `service_role` (serveurs de confiance) ; sinon 401 `invalid_api_key`.
5. **Jeton utilisateur** : un `Authorization: Bearer` différent de la clé API est vérifié comme access token de baseveo-auth : signature hybride ML-DSA-65 + Ed25519 (décision 0015), avec l'une des clés de `JWT_PUBLIC_KEYS` ; invalide, 401 `invalid_token`. Le gateway n'a que des clés publiques : il ne peut pas forger de jeton.
6. **Rôle exigé** : une route réservée (`/meta/v1`) refuse tout autre rôle que `service_role`, 403 `forbidden`.
7. **Transmission** au service avec `X-Baseveo-Role` (`anon`, `service_role` ou `authenticated`) et, pour un utilisateur connecté, `X-Baseveo-User-Id`, plus `X-Baseveo-User-Metadata` et `X-Baseveo-App-Metadata` (les objets `user_metadata` et `app_metadata` du jeton, en JSON compact, décision 0018), et `X-Baseveo-Claims` (tous les claims du jeton, en JSON compact, décision 0023). Les en-têtes `X-Baseveo-*` envoyés par le client sont supprimés, ainsi que `apikey`. Chaque requête porte aussi le secret du service dans `X-Baseveo-Gateway-Secret` : le service refuse toute requête qui ne l'a pas (`baseveo-go/gatewayauth`). Service injoignable : 502 `upstream_unavailable`.

## Erreurs

Format de la décision 0016 : `{"error", "message"}`, plus `reason`, `parameter` et `expected` quand ils ont une valeur. Toutes les réponses d'erreur portent `X-Content-Type-Options: nosniff`.

| Statut | `error` | `reason` | Particularité |
| --- | --- | --- | --- |
| 404 | `not_found` | `unknown_service` | `expected` liste les préfixes des services |
| 429 | `rate_limited` | `request_limit`, ou `sign_in_limit` sur les routes à limite stricte | `Retry-After`, et le délai dans le message |
| 401 | `invalid_api_key` | `missing_api_key` (absente, ou dans l'URL d'une route qui ne la lit que dans l'en-tête), `unknown_api_key` | `parameter` vaut `apikey` |
| 401 | `invalid_token` | `token_expired` (jeton authentique mais expiré : renouveler la session), `invalid_token` | `WWW-Authenticate: Bearer error="invalid_token"` |
| 403 | `forbidden` | `role_not_allowed` | `expected` donne le rôle exigé |
| 502 | `upstream_unavailable` | | le message nomme le préfixe du service |

La signature d'un jeton est vérifiée avant son expiration : un jeton forgé n'obtient jamais `token_expired`.

## Configuration

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `JWT_PUBLIC_KEYS` | obligatoire | Clés publiques des access tokens, séparées par des virgules ; `auth generate-signing-key` les affiche. Pendant une rotation, l'ancienne et la nouvelle |
| `ANON_KEY` | obligatoire, 32 octets minimum | Clé publique, distribuée aux applications clientes |
| `SERVICE_ROLE_KEY` | obligatoire, 32 octets minimum, différente de `ANON_KEY` | Clé secrète, réservée aux serveurs |
| `AUTH_SERVICE_SECRET`, `REST_SERVICE_SECRET`, `REALTIME_SERVICE_SECRET`, `STORAGE_SERVICE_SECRET`, `META_SERVICE_SECRET` | obligatoires, 32 octets minimum, tous différents entre eux et des clés | Secret envoyé à chaque service ; chacun ne connaît que le sien (`GATEWAY_SECRET` de ce service) |
| `JWT_ISSUER` | `baseveo-auth` | Claim `iss` attendu |
| `AUTH_URL`, `REST_URL`, `REALTIME_URL`, `STORAGE_URL`, `META_URL` | `http://auth:8001`, `http://rest:8002`, `http://realtime:8003`, `http://storage:8004`, `http://meta:8005` | Adresses internes des services |
| `RATE_LIMIT_PER_MINUTE` | `600` | Requêtes par minute et par IP |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `30` | Idem, sur la connexion et l'inscription |
| `CORS_ALLOWED_ORIGINS` | aucune | Origines autorisées, séparées par des virgules ; `*` pour toutes |
| `PORT` | `8000` | Port d'écoute |

Générer une clé : `openssl rand -base64 48`.

## Lancer

```bash
make build && JWT_PUBLIC_KEYS=... ANON_KEY=... SERVICE_ROLE_KEY=... AUTH_SERVICE_SECRET=... REST_SERVICE_SECRET=... REALTIME_SERVICE_SECRET=... STORAGE_SERVICE_SECRET=... META_SERVICE_SECRET=... ./bin/gateway
```

## Vérifier

```bash
make check
```

Lance golangci-lint, les tests (avec le détecteur de race) puis la compilation. Les tests du proxy remplacent les services par un faux transport HTTP : aucun réseau.

## Limites connues

- La limite de débit est comptée par adresse TCP du client. Derrière un load balancer, tous les clients partagent son adresse ; il faudra lire `X-Forwarded-For` depuis une liste de proxys de confiance.
- Les compteurs vivent en mémoire : avec plusieurs instances du gateway, chacune applique sa propre limite.
- Les tests du gateway vérifient la route et la clé en paramètre de `/realtime/v1`, pas la mise à niveau en WebSocket : celle-ci n'est vérifiée que de bout en bout, contre la pile locale (tests d'intégration de `baseveo-js`).

## Licence

Apache-2.0, voir `LICENSE`. Contributions signées avec `git commit -s` (DCO), voir `baseveo-docs/CONTRIBUTING.md`.
