# Console sign-in with OIDC (Dex for development)

pacp can sign console users in through any OpenID Connect provider. Dex v2.46.1 is
the one used for development and tests. With no `-oidc-issuer` flag nothing changes:
the API keeps working with per-user bearer tokens.

## How it works

1. **Sign in with SSO** → `GET /auth/login`. The controller stores a single-use state,
   a PKCE verifier (S256) and a nonce, ties the state to the browser with a 10-minute
   `__Host-pacp_login` cookie, and redirects to the provider.
2. The provider sends the browser back to `GET /auth/callback`. The controller checks
   the state against the cookie and burns it, exchanges the code with the PKCE
   verifier and client secret, and verifies the ID token (signature, issuer,
   audience, expiry, nonce). An email that is missing or not verified is refused.
3. The user is identified by `(issuer, sub)`, never by email. The first time an
   identity signs in, it is linked once to an existing user with the same verified
   email; if there is none, a new user is created.
4. The role is taken from the `groups` claim at every sign-in. A group in
   `-oidc-admin-groups` gives admin, a group in `-oidc-engineer-groups` gives
   engineer, and a user in neither is refused. When a user goes from admin to
   engineer, all their live sessions are revoked.
5. The browser receives an `HttpOnly; Secure; SameSite=Lax` cookie named
   `__Host-pacp_session`. The database keeps only its SHA-256. A session lasts at
   most 8 h, or 1 h without use. The browser never sees any token from the provider.
6. Calls other than GET need the `X-PACP-CSRF` header from `/api/me` and, when the
   browser sends `Origin`, the same origin. A bad or expired cookie gets 401: the
   controller does not fall back to token headers.

Every sign-in, refusal (with its reason), identity link, role change and logout is
written to the control-plane audit trail.

## Run it locally

```bash
dex serve dev/dex/config.yaml                     # http://127.0.0.1:5556/dex, test users in the file
pacp seed  -db var/pacp.db -tls-dir var/tls -url https://localhost:8443
pacp serve -db var/pacp.db -addr localhost:8443 -tls-dir var/tls \
  -oidc-issuer http://127.0.0.1:5556/dex -oidc-client-secret-file dev/dex/client-secret.txt
# open https://localhost:8443 → Sign in with SSO → dana.admin@example.com / password
```

Flags: `-oidc-client-id` (default `pacp`), `-oidc-redirect-url` (default
`https://<addr>/auth/callback`), `-oidc-admin-groups` (default `pacp-admins`),
`-oidc-engineer-groups` (default `pacp-engineers`), and `-disable-admin-token`,
which turns off the shared break-glass admin token (personal tokens keep working).
OIDC requires `-tls-dir`, because the cookies are `Secure`.

`dev/dex/config.yaml` and `dev/dex/client-secret.txt` contain public test passwords
and a public test secret. They are for local use only.

### Getting Dex

- `make live-oidc` builds Dex from tag v2.46.1 (with the commit pinned) into `var/dex/`
  the first time. That build needs Go; Dex asks for Go 1.27, which `GOTOOLCHAIN=auto` fetches.
- Windows with no Go and no Docker: `dex.exe` built from the same tag is about 28 MB zipped
  (57.6 MB unpacked). It passed a 17/17 login check on a Windows 11 laptop.
- Docker: `ghcr.io/dexidp/dex:v2.46.1`, about 51 MB compressed for amd64.

## Tests

- `internal/oidcauth`: an in-process provider (`oidctest`) that enforces PKCE S256 and
  client authentication and can tamper with tokens: wrong nonce, audience or issuer,
  an expired token, an unverified email, state mismatch or replay, and group mapping.
- `internal/httpapi/oidc_test.go`: the full browser flow over TLS, cookie attributes,
  CSRF and origin checks, logout and idle expiry, and the no-fallback rule.
- `make live-oidc`: real Dex and a real HTTPS controller. It checks admin, engineer and
  no-group sign-ins, CSRF, logout, PKCE enforced by Dex, and the audit trail
  (16 checks). CI runs it in the `live-oidc` job.
