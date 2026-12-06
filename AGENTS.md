# baseveo-gateway

Gateway Go de Baseveo, seul service exposé publiquement. Fonctionnement et configuration dans `README.md`.

## Commandes

- `make test` : tests unitaires (`go test -race ./...`), sans réseau
- `make lint` : golangci-lint v2, configuration dans `.golangci.yml`
- `make check` : lint, tests et compilation, à lancer avant de rendre une modification
- CI (`.github/workflows/check.yml`, à chaque push sur `main` et pull request) : lint et `make test build`
- Release (`.github/workflows/release.yml`, à chaque tag `v*.*.*`) : image amd64 et arm64 poussée sur `ghcr.io/baseveo/baseveo-gateway`, voir `baseveo-docs/releasing.md`

## Structure

- `internal/proxy` : le pipeline (CORS, routage, limite, clé, jeton, transmission) et les en-têtes d'identité
- `internal/apikey` : reconnaissance des clés `anon` et `service_role`
- `internal/accesstoken` : vérification des access tokens de baseveo-auth par les clés publiques, autour du paquet `accesstoken` de baseveo-go
- `internal/ratelimit` : token bucket par client
- `internal/cors` : politique CORS
- `internal/config` : variables d'environnement
- `cmd/gateway/main.go` : déclaration des routes et câblage

## Conventions

- Imports groupés stdlib, externes, puis `github.com/baseveo`.
- Tests table-driven avec testify, Arrange-Act-Assert ; horloge injectée ; les services sont simulés par un `http.RoundTripper` dans `internal/proxy/handler_test.go`.
- Ne jamais transmettre un en-tête `X-Baseveo-*` venant du client : les services s'y fient pour connaître l'appelant.
- Chaque route envoie le secret de son seul service (`X-Baseveo-Gateway-Secret`), posé dans `Rewrite` sur la requête sortante, pour qu'un en-tête `Connection` ne puisse pas le retirer.
- La signature des access tokens vit dans baseveo-go (`accesstoken`), vendorisé dans `vendor/` : après un nouveau tag, `go get github.com/baseveo/baseveo-go@<tag> && go mod tidy && go mod vendor`.
