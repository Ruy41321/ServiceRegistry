# Service Registry

A small Docker backend with a single job: tell a client where a service lives
right now.

A launcher shipped to users hardcodes the address of its backend. The day that
address changes, every installed copy breaks until a new build is distributed.
This service removes that coupling: the launcher asks the registry for the
current endpoint of `game-launcher-api`, and an operator can change that answer
from a browser panel in a few seconds.

The registry itself must live somewhere stable — a fixed domain, ideally on a
host separate from the service it points at. That is the one address clients
carry forever.

## What it does

- **Public read API**, unauthenticated, rate limited, over HTTP.
  Every positive answer is **signed with ECDSA P-256 / SHA-256**, so a client
  that embeds the public key can tell a real answer from a spoofed registry
  redirecting it to a hostile backend. The endpoint address is not a secret; its
  integrity matters. P-256 rather than Ed25519 because the client verifying it
  is a .NET launcher, whose base class library has `ECDsa` and not Ed25519 —
  the same reason its release signing already uses this curve.
- **Admin panel**, on a separate port bound to loopback, reached through an SSH
  tunnel. One operator, password from the environment, session token in memory.

It does *not* do heartbeats, self-registration, health checking of the targets,
maintenance flags or audit logs. Keeping it boring is the point: this is the
component everything else depends on to be reachable.

## Quick start

```bash
cp .env.example .env
```

Fill in the three secrets:

```bash
docker compose run --rm registry keygen    # REGISTRY_SIGNING_KEY + public key
docker compose run --rm registry hashpw    # ADMIN_PASSWORD_HASH
openssl rand -base64 48                    # JWT_SECRET
```

`keygen` prints the private key as base64 PKCS#8 DER and the public key as
base64 `SubjectPublicKeyInfo` DER — the exact string the launcher compiles into
`ServiceRegistryKey`.

Then start it:

```bash
docker compose up -d --build
```

On Windows, `scripts/dev.ps1` does all of the above in one step, generating a
random admin password and printing it once:

```powershell
./scripts/dev.ps1
```

The public API is then on `http://localhost:8080` and the panel on
`http://localhost:9090`.

## Reaching the admin panel

The admin port is published on the host loopback only
(`127.0.0.1:9090:9090` in `docker-compose.yml`). From your machine:

```bash
ssh -L 9090:127.0.0.1:9090 user@your-host
```

then open `http://localhost:9090`. Do not remove the `127.0.0.1` prefix from the
port mapping: it is what keeps the panel off the public internet.

## Using it

```bash
curl http://localhost:8080/v1/services/game-launcher-api
```

```json
{
  "payload": "eyJrZXkiOiJnYW1lLWxhdW5jaGVyLWFwaSIsIC4uLn0=",
  "signature": "MEUCIQ...",
  "keyId": "a8a32f1f1cac383b",
  "algorithm": "ecdsa-p256-sha256"
}
```

`payload` is base64-encoded JSON and the signature covers exactly those bytes.
Decode it with:

```bash
curl -s http://localhost:8080/v1/services/game-launcher-api | jq -r .payload | base64 -d
```

```json
{
  "key": "game-launcher-api",
  "environment": "production",
  "displayName": "Game Launcher API",
  "baseUrl": "https://api.example.com/api/v1/",
  "updatedAt": "2026-08-19T13:44:53Z",
  "issuedAt": "2026-08-19T13:45:00Z"
}
```

`Documentation/api-contract.md` has the full contract and a C# verification
snippet.

## Configuration

Everything comes from the environment; see `.env.example` for the annotated
list. The service refuses to start without `REGISTRY_SIGNING_KEY`,
`ADMIN_PASSWORD_HASH` and `JWT_SECRET`, and reports every problem at once.

| Variable | Default | Meaning |
| --- | --- | --- |
| `REGISTRY_SIGNING_KEY` | — | P-256 private key, base64 PKCS#8 DER. `REGISTRY_SIGNING_KEY_FILE` reads it from a mounted file instead. |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH` | — | Operator credentials; the hash is Argon2id, from `servicereg hashpw`. |
| `JWT_SECRET` | — | Signs admin session tokens; at least 32 characters. |
| `PUBLIC_PORT` / `ADMIN_PORT` | `8080` / `9090` | Ports inside the container. |
| `ADMIN_BIND` | `127.0.0.1` | Must be `0.0.0.0` inside Docker, with `ADMIN_ALLOW_PUBLIC_BIND=true`; see `.env.example`. |
| `DB_PATH` | `/data/registry.db` | SQLite file, on a named volume. |
| `TOKEN_TTL` | `30m` | Admin session lifetime. |
| `RATE_LIMIT_RPM` | `60` | Public requests per client address per minute. |
| `LOGIN_ATTEMPTS` / `LOGIN_WINDOW` | `5` / `15m` | Failed logins tolerated before a lockout. |
| `TRUSTED_PROXIES` | — | CIDRs whose `X-Forwarded-For` is believed. Leave empty unless you run a reverse proxy. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |

## TLS

The service speaks plain HTTP. Put a reverse proxy (Caddy, nginx + certbot) in
front of the public port and terminate TLS there. Signed responses mean a client
can detect tampering even without TLS, but TLS still belongs in any real
deployment.

## Development

Go is not required on the host — everything runs in a container:

```powershell
./scripts/test.ps1            # gofmt, go vet, go test -race
./scripts/test.ps1 -Format    # rewrite files with gofmt
./scripts/dev.ps1 -Rebuild -Logs
./scripts/dev.ps1 -Down -Volumes   # stop and destroy the data
```

Layout:

```
cmd/servicereg      entrypoint and CLI subcommands
internal/config     environment loading and validation
internal/signing    ECDSA P-256 envelopes
internal/store      SQLite persistence and the rules for a valid record
internal/publicapi  the read-only surface
internal/adminapi   the operator surface, panel included (go:embed)
internal/auth       Argon2id passwords, HS256 session tokens
internal/ratelimit  token bucket and login lockout
internal/httpx      shared HTTP helpers
```
