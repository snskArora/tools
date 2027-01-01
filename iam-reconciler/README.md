# iam-reconciler

Reads, makes and deletes roles inside apps, for [sso-ui](../sso-ui/README.md). It is a separate service because it holds an administrator password of each app, which the public pages should not. Go, standard library only. Today it knows one app: Airflow 3 with the FAB auth manager.

It decides nothing and stores nothing: what a role should be is kept by `sso-ui`. Let only `sso-ui` reach it, and never route it publicly.

## API

Every call except `/healthz` needs `Authorization: Bearer <RECONCILER_KEY>`.

| Call | Answer |
|---|---|
| `GET /healthz` | Liveness. It does not ask the apps |
| `GET /apps/{app}/roles` | `{"roles": [{"name", "permissions", "forbidden"}]}`; `forbidden` lists permissions a custom role may not have |
| `GET /apps/{app}/permissions` | `{"permissions": [{"action", "resource"}]}`: what a custom role can have, single DAGs included |
| `PUT /apps/{app}/roles/{name}` with `{"permissions": [...]}` | Makes the role have exactly these, reads it back, and answers with the role |
| `DELETE /apps/{app}/roles/{name}` | Deletes it. Already gone is fine |

Errors: `401` wrong key, `404` unknown app, `422` `{"error"}` a refusal that a person can act on, `502` the app did not answer clearly.

## Airflow

- Only roles named `airflow.<name>` can be changed or deleted. The built-in ones are read only.
- Never allowed: anything on roles, users, passwords of others, permissions and resources, since each of these leads to full control.
- Airflow's own API only adds permissions to a role and never removes any, but answers as if it had. It also refuses a single DAG (`DAG:<id>`) that no role has used before. Both are changed in the `webserver_config.py` of the installation (`bulk_sync_roles` and `get_resource`); without that, a `PUT` which removes something ends in `502`, because the role is read back.
- The account needs the role Admin and a local password. It works next to SSO sign-in.

## Configuration

| Variable | Meaning |
|---|---|
| `RECONCILER_KEY_FILE` or `RECONCILER_KEY` | Key of `sso-ui`, 32 characters or more |
| `AIRFLOW_URL`, `AIRFLOW_USER` | Airflow's API server, and the local account |
| `AIRFLOW_PASSWORD_FILE` or `AIRFLOW_PASSWORD` | Its password |
| `RECONCILER_LISTEN` | Default `:3000` |

## Build and test

```
make test
make build
```

`TEST_AIRFLOW_URL`, `TEST_AIRFLOW_USER` and `TEST_AIRFLOW_PASSWORD` run one more test against a real, disposable Airflow. Images are built, tagged and signed like those of [sso-ui](../sso-ui/README.md#image), by [this workflow](../.github/workflows/iam-reconciler.yml).
