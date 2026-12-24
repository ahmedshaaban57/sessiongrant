# Hard tests: OIDC (area 5) results

Run: `tests/hard/oidc/run.sh` (real Dex v2.46.1 at 127.0.0.1:5556, real `bin/pacp-oidc` controllers over HTTPS, state in `var/hard-oidc`).
Controllers: main :28543 (defaults), ttl :28544 (`-session-ttl 3s`), idle :28545 (`-session-idle 3s`), fresh :28546 (`-oidc-admin-freshness 3s`), each with its own DB.
`tests/hard/oidc/dex.yaml` is a copy of `dev/dex/config.yaml` plus the extra redirect URIs (dev/ untouched).

**Totals: 32 PASS, 0 FAIL, 1 SKIP.** No genuine pacp failures found, so there are no root causes to report.

| Check | Result | What / oracle |
|---|---|---|
| control_admin_login | PASS | dana signs in via Dex, role admin, one session row (HTTP, sqlite3) |
| wrong_group_refused | PASS | contractor -> 403 "Sign-in refused", no `__Host-pacp_session` Set-Cookie, no sessions row, no users row (HTTP, sqlite3) |
| wrong_group_no_api | PASS | /api/me 401 afterwards |
| engineer_can_request | PASS | control: engineer may POST /api/requests |
| engineer_admin_actions_403 | PASS | sam: issue grant, revoke, service mode, retire device, approve, deny all 403; grants/revocations/access_requests/services tables unchanged |
| csrf_required | PASS | session POST without X-PACP-CSRF -> 403 |
| expired_session_ttl | PASS | after absolute TTL: GET /api/me 401, POST with valid CSRF 401, expired cookie + valid admin token headers -> 401 (no fallback), grants count unchanged (HTTP, sqlite3) |
| expired_session_ttl_control | PASS | token alone is accepted, so the 401s are due to the cookie |
| expired_session_idle | PASS | same for idle timeout |
| expired_session_idle_control | PASS | same control |
| admin_freshness_reauth | PASS | freshness 3s, wait 4s: revoke -> 401 `reauth_required`, revocations table empty, new grant also 401 |
| admin_freshness_reauth_reads_ok | PASS | reads still work |
| admin_freshness_reauth_after_resign | PASS | after a fresh sign-in the revoke succeeds (revocations = 1) |
| pkce_in_login_redirect | PASS | /auth/login Location has code_challenge (43 chars), method S256, state, nonce |
| dex_auth_without_pkce_refused | PASS | Dex refuses an authorization request without code_challenge (Dex response) |
| dex_exchange_control | PASS | Dex exchange with the right verifier works (200 + id_token) |
| pkce_missing_verifier | PASS | real code from pacp's login, exchanged at Dex without code_verifier -> 400 |
| pkce_wrong_verifier | PASS | wrong verifier -> 400 |
| pkce_wrong_verifier_own_challenge | PASS | code bound to our challenge, different verifier -> 400 |
| pacp_sends_verifier | PASS | pacp's own sign-in succeeds against PKCE-enforcing Dex |
| state_changed / state_missing / state_unknown_matching_cookie | PASS | each -> 403, no session row |
| state_other_browser (+ _victim_ok) | PASS | victim's callback URL from another browser or with no cookie -> 403; the victim can still finish |
| state_replayed | PASS | callback URL replayed after success (also with the cookie re-sent) -> 403, no second session row |
| code_tampered / code_missing | PASS | -> 403, no session row |
| code_reused | PASS | used code + fresh state -> 403, no session row; Dex also refuses it |
| code_swapped_between_logins | PASS | another login's code with this state -> 403 |
| idp_error / idp_error_burns_state | PASS | `?error=access_denied` (with/without state/cookie) -> clean 403, no session row; the state is burned |
| nonce_mismatch | SKIP | not reachable without a modified Dex or the stored nonce: pacp keeps the nonce per state server-side and Dex echoes the nonce of the request |

## Observations (not failures)
- `internal/httpapi/session.go:227`: `LastSeen` is only refreshed when more than 1 minute old, so an idle timeout below 1 minute (only possible with the new test flag) expires a session that is in active use. With the default 1 h idle this is harmless; it is why the idle check uses a 3 s idle with no activity.

## Change outside tests/hard/oidc
`cmd/pacp/live.go`: new serve flags `-session-ttl` and `-session-idle` (duration, default 0 = existing defaults 8h / 1h), passed into `httpapi.SessionConfig`. Defaults unchanged.
