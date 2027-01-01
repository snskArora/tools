# sso-ui

The pages of the homelab single sign-on, and the part that decides whether a signed-in person gets tokens for an app. It sits between [Ory Hydra](https://github.com/ory/hydra) (OAuth2 / OpenID Connect) and [Ory Kratos](https://github.com/ory/kratos) (accounts and sessions), and asks [Ory Keto](https://github.com/ory/keto) who holds which role. Go, with two outside libraries: [hujson](https://github.com/tailscale/hujson) reads the role files, [pq](https://github.com/lib/pq) talks to Postgres.

Accounts are created by invite only.

## What it does

| Endpoint | Listener | Purpose |
|---|---|---|
| `GET /`, `GET /welcome` | public | The signed-in person's start page: their roles, what is still missing, links to the rest. |
| `GET /login`, `GET /settings` | public | Sign-in (username and password or GitHub, then the code) and account settings (authenticator app, GitHub, password). The forms post straight to Kratos; this service never sees a password. |
| `GET /sessions`, `POST /sessions` | public | Where the person is signed in, and signing out everywhere else. |
| `GET /signup`, `POST /signup` | public | Creating an account from an invite link. |
| `GET /invites`, `POST /invites`, `POST /invites/cancel` | public | Making and cancelling invite links. Needs the role `iam.new_user.invite`. |
| `/people`, `/roles`, `/bundles`, `/log` | public | Who has which role, custom roles, bundles, and the change log. Looking needs the role `iam.viewer`, changing the bundle `admins`. |
| `/account`, `/account/...` | public | Changing the username or email, and choosing a verified email from GitHub. |
| `GET /recovery`, `GET /error` | public | How to get a reset link (no email is sent), and Kratos' error page. |
| `GET /consent` | public | Hydra sends the browser here after login. No page is shown when all is well. |
| `GET /logout`, `POST /logout` | public | Sign-out for this browser: ends the Kratos session, then lets Hydra end its own. |
| `GET /sso-ui/style.css`, `GET /sso-ui/theme.js` | public | Stylesheet and the light/dark toggle (same colors and `localStorage` key `theme` as the other sites; the choice is per hostname). |
| `GET /healthz` | public | Liveness. |
| `POST /hooks/token` | internal | Called by Hydra every time it issues tokens. |
| `GET /roles` | internal | The live roles, for the user script; `pending` holds the reason if a role gives nothing. |
| `GET /lookup` | lookup | Asked by one app about one person. |

### Accounts and invites

- **Invite:** an inactive placeholder account in Kratos (`invite-<random>`), with the hash of the link's secret, valid for 24 hours. The link creates one account. It keeps working until that account has two-step verification, so that a closed browser does not lock the person out; from then on it is spent. Expired invites are deleted when the next one is made.
- **Sign-up:** username and email here, then a one-time Kratos link to the settings page for password and authenticator app. This service never sees the password.
- **Refused usernames:** `admin`, `root`, anything starting with `sunny` or `invite-`, and taken ones.
- **Verified email:** `metadata_public.email_verified` holds the address that was verified, through GitHub (scope `user:email`). Without the marker the account was made by the administrator, who vouches for the address. An app that asks for the `email` scope opens only with a verified one, and no token carries an unverified one.
- **GitHub and the account must have the same email.** After linking, the person picks one of GitHub's verified addresses. Leaving without picking unlinks GitHub at the next visit to the start page or an app. An address that another account already has verified is refused.
- **Changing the email** unlinks GitHub and makes it unverified. **Changing the username** removes all roles and groups; the last administrator cannot do it.
- `/account`, `/invites` and the management pages need a code and a sign-in from the last 15 minutes.
- Checks and changes on accounts are one step only inside one process: run a single replica.

### Roles

Each app has a role file (`*.jsonc` in `SSO_ROLES_DIR`): its OAuth client, and its roles from lowest to highest, each with the name the app itself uses (`app_role`). The service does not start with a faulty file.

- Keto holds who has which role, directly (`Role:grafana.edit#members@User:<id>`) or through a bundle (`Role:grafana.edit#members@Bundle:admins#members`).
- An app with `{"access": "roles"}` in its Hydra client metadata opens only for people with one of its roles. The token then carries `role`, the highest one they hold, and no `groups`. With `"adds_up": true` in the role file it carries `roles` instead, a list of all of them. A role that is neither in the files nor a custom role gives nothing.
- At start the service makes two bundles match the files, and tries again every 10 seconds until it has: `admins` holds every role, custom ones too, `viewer` those marked `"viewer": true`. It leaves other bundles alone.
- If Keto does not answer, nothing is granted and no token is refreshed.

### Checks and custom roles

`"check"` in a role file says how its roles are checked. A role that has not passed is `pending`: it gives nothing at sign-in and cannot be given on its own.

- `grafana`: the role is Viewer, Editor or Admin.
- `airflow`: the role exists in the running Airflow, asked through [iam-reconciler](../iam-reconciler/README.md). This one also allows custom roles, made on the pages by administrators and named `<app>.<name>`. A custom role passes if its permissions in the app are exactly the saved ones.
- Roles are checked at start, and when a role is made, changed, opened or given. If the app does not answer, earlier results stay valid, also over a restart; a role that never passed stays pending.
- A custom role is made in the app first and saved here only if the app then has it exactly. If that is unclear, the old state is restored and everything is checked again.
- Without `RECONCILER_URL` there are no custom roles, and `"check": "airflow"` is refused at start.

### Managing people and roles

- Every change reads the roles and the account again first, inside one lock, so an administrator who lost the bundle a moment ago is refused.
- The last active administrator with two-step verification cannot lose `admins` or be disabled.
- The bundles `admins` and `viewer` cannot be edited. A bundle that somebody has cannot be deleted, and a name that somebody still holds cannot be used for a new one.
- **Change log:** one table in Postgres, written before the change is made. If that fails, nothing is given; taking away goes on, and the entry goes to the service's own log at level `ERROR`. A change that was logged and then failed gets a second entry, `failed`. Entries hold usernames and account ids, never email addresses. Changes of the bundles at start, invites, sign-ups, and username and email changes are logged too.
- The database role needs only `SELECT`, and `INSERT` on the columns the service writes. It should not own the table. Columns of `change_log`: `id`, `at`, `written_by` (default `current_user`), `actor`, `actor_id`, `action`, `person`, `person_id`, `detail`. Custom roles need two more tables, with full `SELECT`, `INSERT`, `UPDATE`, `DELETE`: `custom_role` (`name`, `app`, `title`, `base`, `permissions` jsonb, `changed_at`) and `role_check` (`name`, `print`, `ok`, `reason`, `checked_at`).

### Consent rules

Tokens are granted only if all of these hold. Otherwise nothing is granted, and the refusal page offers a link back to the app, which then receives `access_denied`.

1. The browser has a live Kratos session, and it belongs to the same account Hydra is asking about.
2. The account is active.
3. The session used a second factor, and the account still has one (Kratos keeps calling a session two-factor after TOTP is removed). Someone who has one but did not use it is sent to enter it. Someone who has none gets a page with a link to set it up, then continues to the app.
4. The account holds a role in the app (see above). An app without `"access": "roles"` still goes by groups: the account is in one of those in its client metadata, `{"allowed_groups": ["koshpal", "admins"]}`. An app with neither admits nobody.

Claims put in the tokens: `role`, `roles` or `groups`; `email` with the `email` scope; `preferred_username` and `name` with the `profile` scope. Values come from the Kratos identity (`metadata_public.groups`, `traits`).

### Token hook

On each code exchange and each refresh, the account, the app and the sign-in session are read again. A disabled or deleted account, one that lost its role or removed its TOTP, or one whose sign-in session has ended (signed out, expired, or ended by the admin) gets no new token, and the claims are rebuilt from the current account. Other grant types pass through unchanged. Hydra must send `Authorization: Bearer <key>`.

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
| `KETO_READ_URL`, `KETO_WRITE_URL` | yes | Keto's two APIs, in-cluster. They have no login: let only this service reach them |
| `SSO_ROLES_DIR` | yes | Folder with the role files |
| `SSO_DB_URL_FILE` or `SSO_DB_URL` | yes | Postgres URL of the change log and custom roles, role `sso_ui` |
| `TOKEN_HOOK_KEY_FILE` or `TOKEN_HOOK_KEY` | yes | Shared key for the token hook, 32 characters or more |
| `RECONCILER_URL` | no | `iam-reconciler`, in-cluster. Turns on custom roles and the Airflow check |
| `RECONCILER_KEY_FILE` or `RECONCILER_KEY` | with `RECONCILER_URL` | Its key, 32 characters or more |
| `LOOKUP_CLIENT` | no | Client id of the app that may use the lookup; its `allowed_groups` decide `allowed` |
| `LOOKUP_KEY_FILE` or `LOOKUP_KEY` | with `LOOKUP_CLIENT` | That app's key, 32 characters or more, different from the token hook key |
| `SSO_LINKS` | no | Header and footer links: `Home=https://example.org,Notes=https://notes.example.org` |
| `SSO_APP_ORIGINS` | no | Space-separated origins of the apps (`https://*.example.org`), added to the pages' `form-action` policy so that a sign-in or confirmed sign-out can redirect to an app. Add `https://github.com` for the GitHub button |
| `GITHUB_API_URL` | no | Default `https://api.github.com` |
| `SSO_LISTEN` | no | Public listener, default `:3000` |
| `SSO_LOOKUP_LISTEN` | no | Lookup listener, default `:3002`. Never route it publicly. |
| `SSO_HOOK_LISTEN` | no | Internal listener, default `:3001`. Never route it publicly. |

The service keeps no state of its own; accounts and invites live in Kratos, roles in Keto, the change log and custom roles in Postgres.

## Build and test

```
make test
make build
```

`TEST_KETO_READ` and `TEST_KETO_WRITE` point one more test at a real, disposable Keto; `TEST_DB_URL` does the same for a disposable Postgres with the tables in it; `TEST_ROLES_DIR` checks a folder of role files.

## Image

Every push to `main` that changes this folder (Markdown files aside) or the workflow itself runs [the workflow](../.github/workflows/sso-ui.yml): tests, a static binary, an image `FROM scratch` pushed to `ghcr.io/snskarora/tools/sso-ui:<commit time, UTC yyyymmddHHMMSS>-<short sha>` (the commit's time, not the build's, so re-running an old build cannot produce a newer tag), and a keyless cosign signature tied to that workflow. The registry keeps the newest 5 images. Verify one:

```
cosign verify ghcr.io/snskarora/tools/sso-ui:<tag> \
  --certificate-identity https://github.com/snskArora/tools/.github/workflows/sso-ui.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
