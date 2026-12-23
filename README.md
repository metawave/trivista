# Trivista

Trivista shows for each product (an app, service or library) which risks sit in its source, its images and the environments it runs in, and whether they rise or fall over time: vulnerabilities, misconfigurations, secrets and licenses. CI uploads [Trivy](https://trivy.dev) SBOMs and scans, systems report which image versions run where, and Trivista evaluates the SBOMs itself after every upload and every night.

**Status:** being rebuilt from scratch ([ADR 0012](docs/adr/0012-rebuild-risk-per-product.md)), slice by slice along [`docs/rebuild-plan.md`](docs/rebuild-plan.md). The previous version lives in the history up to commit `ab41534`.

The vocabulary is in [`CONTEXT.md`](CONTEXT.md), the decisions in [`docs/adr/`](docs/adr).

## Configuration

Trivista ships as one Docker image (`Dockerfile`, pushed by CI as `ghcr.io/metawave/trivista`) and needs a PostgreSQL database; migrations run on container start. It expects TLS to be terminated in front of it (`assume_ssl`).

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | | PostgreSQL connection; one database holds app, cache and jobs ([ADR 0018](docs/adr/0018-rails-and-postgres-one-database.md)) |
| `SECRET_KEY_BASE` | | Signs cookies; generate with `bin/rails secret` |
| `OIDC_ISSUER` | | Issuer URL of the identity provider, discovery is used |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | | OIDC client: code flow with PKCE, scopes `openid profile groups`, ID tokens signed with RS256 |
| `OIDC_REDIRECT_URI` | | `https://<host>/auth/openid_connect/callback` |
| `OIDC_GROUP_PREFIX` | required | Only groups starting with it count; the app does not boot without it ([ADR 0017](docs/adr/0017-oidc-sign-in-and-group-prefix.md)) |
| `OIDC_LOGIN_GROUP` | required | Only members may sign in; must start with the prefix |
| `OIDC_ADMIN_GROUP` | none | Members are admins; must start with the prefix |
| `UPLOAD_TOKEN_MAX_LIFETIME_DAYS` | `365` | Latest expiry of an upload token, in days after its creation ([ADR 0020](docs/adr/0020-service-accounts-and-upload-tokens.md)) |
| `RAILS_MAX_THREADS` | `3` | Puma threads; the database pool holds ten more for Solid Queue |
| `SOLID_QUEUE_IN_PUMA` | `1` in the image | Runs the background jobs inside Puma; unset, no job runs |
| `RAILS_LOG_LEVEL` | `info` | |
