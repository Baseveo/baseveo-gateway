# baseforge-gateway

Service Go de Baseforge. Rôle : Point d'entrée HTTP unique : routage vers les services, vérification des clés API et des JWT, limitation de débit.

## Commandes

- `make test` : tests unitaires (`go test -race ./...`)
- `make lint` : golangci-lint v2, configuration dans `.golangci.yml`
- `make check` : lint, tests et compilation, à lancer avant de rendre une modification

## Conventions

- Point d'entrée dans `cmd/gateway/`, code métier dans `internal/<domaine>/` (un paquet par domaine, pas par type de fichier).
- Imports groupés stdlib, externes, puis `github.com/marcforlacroix`.
- Tests table-driven avec testify, Arrange-Act-Assert, sans base de données ni réseau.
- Port par défaut 8000 ; le gateway (`baseforge-gateway`) est le seul point d'entrée public.
- Aucun code n'est partagé entre services pour l'instant : on extrait une bibliothèque commune à la troisième duplication.
