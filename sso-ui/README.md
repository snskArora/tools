# sso-ui

The part of the homelab single sign-on that decides whether a signed-in person gets tokens for an app. It sits between [Ory Hydra](https://github.com/ory/hydra) (OAuth2 / OpenID Connect) and [Ory Kratos](https://github.com/ory/kratos) (accounts and sessions). Go, standard library only.

The login, settings and recovery pages are not here yet; a stock Ory image serves them until this service takes them over.

## What it does

| Endpoint | Listener | Purpose |
|---|---|---|
| `GET /consent` | public | Hydra sends the browser here after login. No page is shown when all is well. |
| `GET /logout`, `POST /logout` | public | Sign-out for this browser: ends the Kratos session, then lets Hydra end its own and notify apps. |
| `GET /sso-ui/style.css`, `GET /sso-ui/theme.js` | public | Stylesheet and the light/dark toggle (same colors and `localStorage` key `theme` as the other sites; the choice is per hostname). |
| `GET /healthz` | public | Liveness. |
| `POST /hooks/token` | internal | Called by Hydra every time it issues tokens. |

### Consent rules

Tokens are granted only if all of these hold. Otherwise nothing is granted, and the refusal page offers a link back to the app, which then receives `access_denied`.

1. The browser has a live Kratos session, and it belongs to the same account Hydra is asking about.
2. The account is active.
3. The session used a second factor. Someone who has one but did not use it is sent to enter it. Someone who has none gets a page with a link to set it up, then continues to the app.
4. The account is in at least one group the app allows. An app lists them in its Hydra client metadata as `{"allowed_groups": ["grafana", "admins"]}`. An app with no list admits nobody.

Claims put in the tokens: `groups` always; `email` with the `email` scope; `preferred_username` and `name` with the `profile` scope. Values come from the Kratos identity (`metadata_public.groups`, `traits`).

### Token hook

On each code exchange and each refresh, the account, the app and the sign-in session are read again. A disabled or deleted account, one that lost its group, or one whose sign-in session has ended (signed out, expired, or ended by the admin) gets no new token, and the claims are rebuilt from the current account. Other grant types pass through unchanged. Hydra must send `Authorization: Bearer <key>`.

### Sign-out

A sign-out started by an app with the person's ID token goes straight through. A visit to `/logout` with no session says so. A plain visit with a session, or a sign-out link from anywhere else, shows a confirmation button first, so another site cannot sign people out with a link. The form is protected by Go's cross-origin check (`Sec-Fetch-Site` / `Origin`).

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `SSO_PUBLIC_URL` | yes | Public base URL shared with Kratos and Hydra, `https://...` |
| `KRATOS_PUBLIC_URL` | yes | Kratos public API, in-cluster |
| `KRATOS_ADMIN_URL` | yes | Kratos admin API, in-cluster |
| `HYDRA_ADMIN_URL` | yes | Hydra admin API, in-cluster |
| `TOKEN_HOOK_KEY_FILE` or `TOKEN_HOOK_KEY` | yes | Shared key for the token hook, 32 characters or more |
| `SSO_LINKS` | no | Header and footer links: `Home=https://example.org,Notes=https://notes.example.org` |
| `SSO_LISTEN` | no | Public listener, default `:3000` |
| `SSO_HOOK_LISTEN` | no | Internal listener, default `:3001`. Never route it publicly. |

The service keeps no state and stores nothing.

## Build and test

```
make test
make build
```

## Image

Every push to `main` that touches this folder runs [the workflow](../.github/workflows/sso-ui.yml): tests, a static binary, an image `FROM scratch` pushed to `ghcr.io/snskarora/tools/sso-ui:<UTC yyyymmddHHMMSS>-<short sha>`, and a keyless cosign signature tied to that workflow. Verify one:

```
cosign verify ghcr.io/snskarora/tools/sso-ui:<tag> \
  --certificate-identity https://github.com/snskArora/tools/.github/workflows/sso-ui.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
