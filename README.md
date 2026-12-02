# Flow Identity

Flow Identity is Flow Research's standalone, product-neutral identity service (`https://identity.flowresearch.tech`) shared across Workstream, Garden, Harnessy, Jarvis, and local agent runtimes.

## Repository Layout

- [`keycloak/`](keycloak/): Pinned Keycloak 26.8.2 image (`Dockerfile`), custom `flow-human-registration` SPI (`provider/`), Flow login/email/account themes (`themes/`), secret-file entrypoint (`entrypoint.sh`), and desired realm/client configuration (`realm_config.py`).
- [`deploy/`](deploy/): Standalone PostgreSQL 16 + Keycloak 26 Docker Compose stack (`compose.yml`), public Caddy ingress (`Caddyfile`), environment template (`flow-identity.env.example`), fresh-database initializer (`initialize-data.py`), and offline temporary admin bootstrapper (`bootstrap-admin.py`).
- [`tests/`](tests/): Standalone configuration, deployment-helper, and protocol/SMTP test fixtures.
- *(Next)* `issuer/`: Rust Portable Identity Issuer (`axum` + `sqlx`) providing portable subjects (`sub_<uuidv7>`), multi-provider bindings, scoped agent delegations (RFC 8693 `act`), local Ed25519 passport assertions (RFC 7523), and rotating `EdDSA` JWKS.

## Quick Verification

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
docker build --file keycloak/Dockerfile --tag flow-identity-keycloak:local .
```

## Standalone Operator Flow

1. Initialize fresh PostgreSQL data and credentials (refuses existing state):
   ```sh
   sudo python3 deploy/initialize-data.py --root /var/lib/flow-identity
   ```
2. Copy `deploy/flow-identity.env.example` to a private `0400` env file and fill in your pinned images, hostname, TLS certificate/key paths, and initialized data paths.
3. Start PostgreSQL, run offline temporary admin bootstrap, and start Keycloak:
   ```sh
   docker compose --env-file /etc/flow-identity/env --file deploy/compose.yml up -d postgres
   python3 deploy/bootstrap-admin.py --env-file /etc/flow-identity/env --password-file /etc/flow-identity/bootstrap-password
   docker compose --env-file /etc/flow-identity/env --file deploy/compose.yml up -d keycloak
   ```
4. Render the initial Flow realm and user profile without secrets:
   ```sh
   python3 keycloak/realm_config.py --output /private/operator/flow-realm.json
   ```
5. See [`keycloak/README.md`](keycloak/README.md) for MFA, recovery codes, SMTP verification, self-service signup activation, account-console setup, and Garden persistent connections.
