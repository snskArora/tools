# sso-ui

The pages of the homelab single sign-on, and the part that decides whether a signed-in person gets tokens for an app. It sits between [Ory Hydra](https://github.com/ory/hydra) (OAuth2 / OpenID Connect) and [Ory Kratos](https://github.com/ory/kratos) (accounts and sessions). Go, standard library only.

Accounts are created by invite only.

## What it does

| Endpoint | Listener | Purpose |
|---|---|---|
| `GET /`, `GET /welcome` | public | The signed-in person's start page: their groups, what is still missing, links to the rest. |
| `GET /login`, `GET /settings` | public | Sign-in (username and password or GitHub, then the code) and account settings (authenticator app, GitHub, password). The forms post straight to Kratos; this service never sees a password. |
| `GET /sessions`, `POST /sessions` | public | Where the person is signed in, and signing out everywhere else. |
| `GET /signup`, `POST /signup` | public | Creating an account from an invite link. |
| `GET /invites`, `POST /invites`, `POST /invites/cancel` | public | Making and cancelling invite links. Permission `iam.new_user.invite`; until permissions have a mapping, the group `admins` holds it. |
| `/account`, `/account/...` | public | Changing the username or email, and choosing a verified email from GitHub. |
| `GET /recovery`, `GET /error` | public | How to get a reset link (no email is sent), and Kratos' error page. |
| `GET /consent` | public | Hydra sends the browser here after login. No page is shown when all is well. |
| `GET /logout`, `POST /logout` | public | Sign-out for this browser: ends the Kratos session, then lets Hydra end its own. |
| `GET /sso-ui/style.css`, `GET /sso-ui/theme.js` | public | Stylesheet and the light/dark toggle (same colors and `localStorage` key `theme` as the other sites; the choice is per hostname). |
| `GET /healthz` | public | Liveness. |
| `POST /hooks/token` | internal | Called by Hydra every time it issues tokens. |
| `GET /lookup` | lookup | Asked by one app about one person. |

### Accounts and invites

- **Invite:** an inactive placeholder account in Kratos (`invite-<random>`), with the hash of the link's secret, valid for 24 hours. The link creates one account. It keeps working until that account has two-step verification, so that a closed browser does not lock the person out; from then on it is spent. Expired invites are deleted when the next one is made.
- **Sign-up:** username and email here, then a one-time Kratos link to the settings page for password and authenticator app. This service never sees the password.
- **Refused usernames:** `admin`, `root`, anything starting with `sunny` or `invite-`, and taken ones.
- **Verified email:** `metadata_public.email_verified` holds the address that was verified, through GitHub (scope `user:email`). Without the marker the account was made by the administrator, who vouches for the address. An app that asks for the `email` scope opens only with a verified one, and no token carries an unverified one.
- **GitHub and the account must have the same email.** After linking, the person picks one of GitHub's verified addresses. Leaving without picking unlinks GitHub at the next visit to the start page or an app. An address that another account already has verified is refused.
- **Changing the email** unlinks GitHub and makes it unverified. **Changing the username** removes all groups.
- `/account` and `/invites` need a code and a sign-in from the last 15 minutes.
- Checks and changes on accounts are one step only inside one process: run a single replica.

### Consent rules

Tokens are granted only if all of these hold. Otherwise nothing is granted, and the refusal page offers a link back to the app, which then receives `access_denied`.

1. The browser has a live Kratos session, and it belongs to the same account Hydra is asking about.
2. The account is active.
3. The session used a second factor, and the account still has one (Kratos keeps calling a session two-factor after TOTP is removed). Someone who has one but did not use it is sent to enter it. Someone who has none gets a page with a link to set it up, then continues to the app.
4. The account is in at least one group the app allows. An app lists them in its Hydra client metadata as `{"allowed_groups": ["grafana", "admins"]}`. An app with no list admits nobody.

Claims put in the tokens: `groups` always; `email` with the `email` scope; `preferred_username` and `name` with the `profile` scope. Values come from the Kratos identity (`metadata_public.groups`, `traits`).

### Token hook

On each code exchange and each refresh, the account, the app and the sign-in session are read again. A disabled or deleted account, one that lost its group or removed its TOTP, or one whose sign-in session has ended (signed out, expired, or ended by the admin) gets no new token, and the claims are rebuilt from the current account. Other grant types pass through unchanged. Hydra must send `Authorization: Bearer <key>`.

### Lookup

`GET /lookup?username=<name>` or `GET /lookup?sub=<id>` on its own listener tells one app about one person, also someone who never signed in to it. It needs `Authorization: Bearer <lookup key>` and exists only when `LOOKUP_CLIENT` is set.

| Answer | Meaning |
|---|---|
| `200` `{"sub","username","active","allowed"}` | `allowed`: active, and in a group that the app's client allows |
| `404` | Kratos answered that there is no such person |
| `400`, `401` | Not exactly one valid username or id; wrong key |
| `502` | Kratos or Hydra did not give a clear answer, or the app is not registered. Never read it as "not found" or "active" |

It never returns the email and cannot list people.

### Sign-out

`/logout` ends the Kratos session of this browser, then has Hydra end its own session. Hydra notifies only apps that registered a logout address; the others follow at their next token refresh. A sign-out goes straight through in two cases only: the person just confirmed it on this page, or an app started it with the ID token of the account this browser is signed in as (or the browser is not signed in at all). Every other request shows a confirmation button first: a bare link, a link from another site, or an ID token that belongs to someone else. The form is protected by Go's cross-origin check (`Sec-Fetch-Site` / `Origin`).

A visit with no session says "You are not signed in". If the browser still holds Hydra's remembered login (for example after a sign-out on the stock pages, which ends only the Kratos session), the button is shown so that it can be cleared. Set Hydra's `urls.post_logout_redirect` to `/logout`, so that every sign-out ends on this page: if Hydra had nothing to end, the page drops the leftover cookie itself.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `SSO_PUBLIC_URL` | yes | Public base URL shared with Kratos and Hydra, `https://...` |
| `KRATOS_PUBLIC_URL` | yes | Kratos public API, in-cluster |
| `KRATOS_ADMIN_URL` | yes | Kratos admin API, in-cluster |
| `HYDRA_ADMIN_URL` | yes | Hydra admin API, in-cluster |
| `TOKEN_HOOK_KEY_FILE` or `TOKEN_HOOK_KEY` | yes | Shared key for the token hook, 32 characters or more |
| `LOOKUP_CLIENT` | no | Client id of the app that may use the lookup; its `allowed_groups` decide `allowed` |
| `LOOKUP_KEY_FILE` or `LOOKUP_KEY` | with `LOOKUP_CLIENT` | That app's key, 32 characters or more, different from the token hook key |
| `SSO_LINKS` | no | Header and footer links: `Home=https://example.org,Notes=https://notes.example.org` |
| `SSO_APP_ORIGINS` | no | Space-separated origins of the apps (`https://*.example.org`), added to the pages' `form-action` policy so that a sign-in or confirmed sign-out can redirect to an app. Add `https://github.com` for the GitHub button |
| `GITHUB_API_URL` | no | Default `https://api.github.com` |
| `SSO_LISTEN` | no | Public listener, default `:3000` |
| `SSO_LOOKUP_LISTEN` | no | Lookup listener, default `:3002`. Never route it publicly. |
| `SSO_HOOK_LISTEN` | no | Internal listener, default `:3001`. Never route it publicly. |

The service keeps no state of its own; accounts and invites live in Kratos.

## Build and test

```
make test
make build
```

## Image

Every push to `main` that changes this folder (Markdown files aside) or the workflow itself runs [the workflow](../.github/workflows/sso-ui.yml): tests, a static binary, an image `FROM scratch` pushed to `ghcr.io/snskarora/tools/sso-ui:<commit time, UTC yyyymmddHHMMSS>-<short sha>` (the commit's time, not the build's, so re-running an old build cannot produce a newer tag), and a keyless cosign signature tied to that workflow. The registry keeps the newest 5 images. Verify one:

```
cosign verify ghcr.io/snskarora/tools/sso-ui:<tag> \
  --certificate-identity https://github.com/snskArora/tools/.github/workflows/sso-ui.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
