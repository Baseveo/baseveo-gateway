# baseforge-gateway

Point d'entrée HTTP unique : routage vers les services, vérification des clés API et des JWT, limitation de débit.

Fait partie de Baseforge, une plateforme backend-as-a-service open source. Vue d'ensemble des services : `baseforge-docs/architecture.md`.

## Lancer

```bash
make build && ./bin/gateway
```

Écoute sur le port 8000 par défaut (variable `PORT` pour le changer). Sonde de vie : `GET /healthz`.

## Vérifier

```bash
make check
```

Lance golangci-lint, les tests (avec le détecteur de race) puis la compilation.
