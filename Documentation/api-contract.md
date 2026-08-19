# API contract

Two surfaces, on two ports:

- **public**, port `8080`, unauthenticated, exposed to the internet;
- **admin**, port `9090`, bound to loopback, reached through an SSH tunnel.

Nothing from the admin surface exists on the public port: a request for
`/admin/api/...` there is an ordinary 404.

## Public API

### `GET /v1/services/{key}`

Query parameter `environment` — `production` (default), `staging` or
`development`.

`200`:

```json
{
  "payload": "<base64url JSON>",
  "signature": "<base64url Ed25519 signature over the decoded payload>",
  "keyId": "a8a32f1f1cac383b"
}
```

The decoded payload:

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

`baseUrl` is always absolute, `http` or `https`, and always ends in `/`, so a
client can join a relative path onto it without guessing.

`issuedAt` is truncated to the 30-second cache window, which makes repeated
answers byte-identical and the `ETag` meaningful. Treat it as the freshness of
the claim, not as a precise timestamp.

Other statuses: `400` (malformed key or unknown environment), `404` (no such
service — a **disabled** record is indistinguishable from a missing one, by
design), `429` (rate limited, with `Retry-After`).

### `GET /v1/services`

The same envelope, wrapping `{"services": [...], "issuedAt": "..."}` with every
enabled record.

### `GET /v1/pubkey`

```json
{ "publicKey": "7Z4CZYDxUaEI3oZhVVm0zGFCuG++335EI60rgixQ/tY=",
  "keyId": "a8a32f1f1cac383b",
  "algorithm": "ed25519" }
```

Useful for checking which key a deployment is actually running. **Do not fetch
the verification key from the registry at runtime**: an attacker who can
impersonate the registry would hand you their own. Embed the key in the client.

### `GET /healthz`, `GET /readyz`

`{"status":"ok"}` and `{"status":"ready"}`. Never rate limited, so probes cannot
be starved by traffic. `readyz` pings the database.

### Errors

```json
{ "error": "not_found", "message": "no service \"x\" registered for environment \"production\"" }
```

Error responses are **not signed**: the signature covers positive claims only.
A client must therefore treat any unsigned or unverifiable response as "no
answer" and fall back to its cached value.

## Verifying a response (C#)

```csharp
using System.Security.Cryptography;
using System.Text.Json;
using NSec.Cryptography; // or BouncyCastle / libsodium bindings

// Embedded at build time — never fetched from the registry.
static readonly byte[] RegistryPublicKey = Convert.FromBase64String("7Z4C...");

record Envelope(string Payload, string Signature, string KeyId);

static JsonDocument? Verify(string json)
{
    var envelope = JsonSerializer.Deserialize<Envelope>(json,
        new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
    if (envelope is null) return null;

    byte[] payload   = Base64Url.Decode(envelope.Payload);
    byte[] signature = Base64Url.Decode(envelope.Signature);

    var algorithm = SignatureAlgorithm.Ed25519;
    var key = PublicKey.Import(algorithm, RegistryPublicKey, KeyBlobFormat.RawPublicKey);
    if (!algorithm.Verify(key, payload, signature)) return null;

    // Verify the exact bytes received; never re-serialise before checking.
    return JsonDocument.Parse(payload);
}
```

Base64url here is the unpadded variant (RFC 4648 §5): strip nothing, add `=`
padding to a multiple of four before decoding.

## Admin API

Every route below `/admin/api` except `login` requires
`Authorization: Bearer <token>`.

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/admin/api/auth/login` | `{username, password}` → `{accessToken, expiresIn, username}` |
| `POST` | `/admin/api/auth/logout` | Revokes the presented token; `204` |
| `GET` | `/admin/api/session` | `{username, expiresAt, environments}` |
| `GET` | `/admin/api/pubkey` | The signing key, to copy into the launcher |
| `GET` | `/admin/api/services` | Every record, enabled or not |
| `POST` | `/admin/api/services` | Create; `201` with the record |
| `GET` | `/admin/api/services/{key}/{environment}` | One record |
| `PUT` | `/admin/api/services/{key}/{environment}` | Replace `displayName`, `baseUrl`, `enabled` |
| `DELETE` | `/admin/api/services/{key}/{environment}` | `204` |

`GET /` serves the panel itself.

### Record rules

- `key`: `^[a-z0-9][a-z0-9-]{0,63}$`, lowercased on write.
- `environment`: `production`, `staging` or `development`; defaults to
  `production`.
- `displayName`: 1–128 characters.
- `baseUrl`: absolute `http`/`https`, with a host, no credentials, no query
  string, no fragment. Normalised to lowercase scheme and host with a trailing
  slash.
- The identity of a record is `(key, environment)` and is **immutable**. A `PUT`
  whose body disagrees with the path is a `400`: renaming would silently move
  every client following that key.

### Error statuses

`400` validation (`error` is `invalid_<field>`), `401` missing or invalid token,
`404` unknown record, `409` duplicate `(key, environment)`, `429` login lockout.

## Security notes

- The panel is served with `Content-Security-Policy: default-src 'none'` and
  loads only its own stylesheet and script. No inline code, no external origin.
- The admin token is held in a JavaScript variable, never in `localStorage`,
  `sessionStorage` or a cookie. Closing the tab ends the session.
- Only HS256 is accepted when verifying session tokens, so `alg: none` and
  algorithm confusion are closed off.
- Wrong username and wrong password follow the same code path, cost the same and
  produce the same message.
- `X-Forwarded-For` is honoured only for requests arriving from a configured
  `TRUSTED_PROXIES` block; otherwise clients could forge their identity and walk
  around the rate limiter.
