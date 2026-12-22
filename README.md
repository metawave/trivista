# <img src="public/icon.svg" width="32" height="32" alt=""> Trivista

Collects [Trivy](https://trivy.dev) reports and SBOMs from CI pipelines and shows the history of findings per project: vulnerabilities from its own evaluation of the SBOMs, misconfigurations, secrets and licenses from the reports, as trends per branch and as a diff to the previous scan. It mails an alarm for new CRITICAL and known exploited vulnerabilities. Read-only, login via OIDC, uploads via service account tokens.

Design decisions are documented in [`docs/adr/`](docs/adr), the vocabulary in [`CONTEXT.md`](CONTEXT.md).

## Screenshots

**Projects** with the current counts of each project's Default Branches:

![Projects](docs/screenshots/projects.png)

**Project overview** summed over all repos, with the trend per day:

![Project overview](docs/screenshots/project.png)

**Repo** with branch switch and the current findings of the selected branch:

![Repo](docs/screenshots/repo.png)

**Scans** of a branch: trend per artifact and the diff of every scan to its predecessor:

![Scans of a branch](docs/screenshots/repo-scans.png)

**SBOMs** of a repo with branch, artifact, last upload and the Trivy DB of their last evaluation:

![SBOMs of a repo](docs/screenshots/repo-sboms.png)

**Scan** with metadata, diff summary and findings filtered by type and severity:

![Scan](docs/screenshots/scan.png)

## Running

Trivista is a Rails 8 app shipped as one Docker image and needs a PostgreSQL database and a `trivy server` of the same Trivy version (see *Operations*). Migrations run on container start.

```sh
docker build -t trivista .
docker run -p 3000:80 \
  -e SECRET_KEY_BASE=... \
  -e DATABASE_URL=postgres://trivista:...@db:5432/trivista \
  -e OIDC_ISSUER=https://auth.example.com \
  -e OIDC_CLIENT_ID=... -e OIDC_CLIENT_SECRET=... \
  -e OIDC_REDIRECT_URI=https://trivista.example.com/auth/openid_connect/callback \
  -e OIDC_LOGIN_GROUP=trivista_users \
  -e TRIVY_SERVER_URL=http://trivy-server:4954 -e TRIVY_SERVER_TOKEN=... \
  trivista
```

The app expects TLS to be terminated in front of it (`assume_ssl`).

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | | PostgreSQL connection |
| `SECRET_KEY_BASE` | | Signs and encrypts cookies; generate with `bin/rails secret`, rotating it ends all sessions |
| `OIDC_ISSUER` | | Issuer URL, discovery is used |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | | OIDC client (authorization code flow with PKCE) |
| `OIDC_REDIRECT_URI` | | `https://<host>/auth/openid_connect/callback` |
| `OIDC_LOGIN_GROUP` | required | Only members may sign in; the app does not start without it |
| `OIDC_ADMIN_GROUP` | none | Members get the admin role |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim carrying the group list |
| `OIDC_BREAK_GLASS_SUBJECTS` | none | Comma-separated `sub` values of the issuer that are always admin, bypass the login group and cannot be deactivated |
| `SESSION_MAX_AGE_HOURS` | `8` | Sessions end after this; group and role changes apply at the latest then; also sent as OIDC `max_age` |
| `SESSION_IDLE_MINUTES` | `60` | Sessions end after this long without a request |
| `UPLOAD_MAX_BYTES` | `52428800` | Maximum request body, enforced by Puma before the app (413) |
| `UPLOAD_RATE_LIMIT_PER_HOUR` | `120` | Uploads per token and hour, `/api/scans` and `/api/sboms` together (429) |
| `OCCURRENCE_QUOTA` | `5000000` | Stored occurrences per owner, counted at each upload (507) |
| `SBOM_LIMIT_PER_OWNER` | `200` | Stored SBOMs per owner; above it, an upload for a new branch and artifact is rejected (507) |
| `TOKEN_MAX_LIFETIME_DAYS` | `365` | Upper bound for token expiry |
| `MAX_FINDINGS_PER_REPORT` | `50000` | Larger reports are rejected (422) before they are processed |
| `ARTIFACT_ACTIVITY_DAYS` | `30` | Artifacts without a scan in this window drop out of the project list counts; without nightly CI scans, use `365`, since evaluations keep only SBOM artifacts active |
| `RETENTION_DAYS` | `90` | The nightly retention removes the details (occurrences) of older scans and keeps their counts for the trends; the newest scan per branch and artifact stays complete; `0` turns it off |
| `TRIVY_SERVER_URL` | required in production | `trivy server` that evaluates the SBOMs, for example `http://trivy-server:4954`; the app does not start in production without it |
| `TRIVY_SERVER_TOKEN` | required in production | Token of that `trivy server`; the app does not start in production without it |
| `SMTP_ADDRESS`, `SMTP_PORT` | none, `587` | Mail server for alarm mails; Trivista requires STARTTLS and authenticates with SMTP AUTH |
| `SMTP_USER_NAME`, `SMTP_PASSWORD` | | SMTP AUTH login |
| `MAIL_FROM` | `trivista@localhost` | Sender of alarm mails; most mail servers accept only the SMTP login |
| `http_proxy`, `https_proxy`, `no_proxy` | none | Outbound proxy for the KEV catalog; Ruby's `Net::HTTP` reads only `http_proxy`, also for https. With a proxy, list the OIDC issuer in `no_proxy`; the trivy client ignores proxy variables |
| `RAILS_MAX_THREADS` | `3` | Puma threads; the database pool holds ten more for Solid Queue |
| `SOLID_QUEUE_IN_PUMA` | `1` in the image | Runs the background jobs inside Puma; unset, no job runs |
| `RAILS_LOG_LEVEL` | `info` | |

### Identity provider

Request the scopes `openid profile groups` and sign ID tokens with RS256; Trivista asks for re-authentication via `max_age`. The groups claim must contain stable values: IDs or names that are never reused, otherwise a new group inherits the projects and service accounts of an old one. Users are identified by issuer and subject, not by email.

Trivista does not learn about offboarding in the identity provider. When someone leaves, an admin deactivates the user under *Users*; this revokes all tokens of the user's service accounts and all tokens the user created.

### Operations

- **Ingress**: allow request bodies up to `UPLOAD_MAX_BYTES` and the upload duration, enforce the limit there as well, and rate and connection limit uploads per IP. Puma buffers bodies before the token is checked.
- **Temporary files**: uploads are buffered unsanitized before the allowlist is applied. Mount an ephemeral volume (`emptyDir`, ideally `medium: Memory`) at `/tmp` and set an `ephemeral-storage` limit.
- **Memory**: one upload, report or SBOM, or one evaluation is parsed and imported per process at a time. A 50 MB report peaks at roughly 450 MB, an evaluation at the findings limit at about 1.1 GB. Afterwards Puma holds about 800 MB (860 MB after SBOM uploads at the limit), and the `trivy sbom` of the next evaluation runs beside it with up to 1 GB. Plan 3 GiB per pod, including `/tmp` in memory, and 2 GiB for `trivy server`.
- **Jobs**: SBOM evaluations, alarm mails and the nightly tasks run in Solid Queue inside the Puma process, with one worker thread and their tables in the same database. Run one Puma process per pod (no `WEB_CONCURRENCY`). The nightly tasks (`config/recurring.yml`, UTC): KEV catalog at 01:00, evaluation of the SBOMs of default branches at 02:00, retention and removing expired sessions at 03:00. They run in production only; in development run `bin/rails runner 'KevDownloadJob.perform_now'` by hand, uploads still trigger evaluations.
- **trivy server**: run `trivy server` with its own vulnerability DB updates and the token, reachable only from Trivista; the image contains the trivy client of the same version (`Dockerfile`, stage `trivy`). Update both in step: Renovate groups the image tag in the `Dockerfile` and the trivy version in `mise.toml` into one pull request; merge it together with the one for `trivy server` in the deployment.
- **Failed jobs**: a job that has used up its retries stays in `solid_queue_failed_executions` with its error until someone removes it; the error of an alarm can hold the SMTP server's reply with the alarm address. List them with `bin/rails runner 'SolidQueue::FailedExecution.includes(:job).find_each { puts [it.id, it.job.class_name, it.created_at, it.exception_class, it.message].join(" | ") }'`, retry one with `SolidQueue::FailedExecution.find(id).retry`, remove all with `SolidQueue::FailedExecution.discard_all_in_batches`.
- **After a deploy** that changes the trivy server, the proxy or SMTP: run `bin/rails runner 'KevDownloadJob.perform_now'` in the pod (KEV catalog over the proxy), upload an SBOM and check that its evaluation shows the date of the vulnerability DB (trivy server), and give a test project an alarm address and upload an SBOM with a critical vulnerability on its default branch (SMTP).
- **Health**: use `GET /up` for liveness and readiness probes. The image has no Docker `HEALTHCHECK`, Kubernetes ignores it anyway.
- **Retention**: runs nightly inside the app; `bin/rails trivista:retention` runs it by hand. Repeated scans of the same commit, such as the nightly evaluations of an SBOM, store their findings again; retention keeps the occurrence quota from filling up.
- **Database**: one database for app, cache and jobs. The database user needs `CREATEDB` only if the database does not exist yet.

## Uploading scans

1. Create a service account under *Service accounts*, owned by you or by one of your groups, and create a token. The token is shown once.
2. Run Trivy in CI without its vulnerability scanner and upload the JSON report. Vulnerabilities come from the SBOM, which CI uploads as well (*Uploading SBOMs*):

```sh
trivy fs --format json --scanners misconfig,secret,license --ignorefile .trivyignore.yaml --list-all-pkgs=false --output trivy.json .

curl --fail-with-body -X POST "$TRIVISTA_URL/api/scans" \
  -H "Authorization: Bearer $TRIVISTA_TOKEN" \
  -F report=@trivy.json \
  --form-string project=my-project --form-string repo=my-repo \
  --form-string branch="$BRANCH" --form-string commit="$COMMIT" \
  --form-string trigger="$TRIGGER" --form-string tag="$TAG"
```

Without `--ignorefile`, Trivy reads only `.trivyignore`; leave the option out if the repo has no `.trivyignore.yaml`.

| Field | Required | Meaning |
|---|---|---|
| `report` | yes | Trivy JSON report (`SchemaVersion` 2) as file part |
| `project`, `repo`, `branch` | yes | Created on first upload within the namespace of the service account owner |
| `commit` | yes | Commit SHA |
| `trigger` | no | `push`, `tag`, `schedule`, `manual`, `pr` or `unknown` (default) |
| `tag` | no | Release tag |

The response is `201` with the scan URL in `Location`. Errors with a JSON body `{"error": "…"}`: `400` invalid input (names up to 255, `commit` up to 64, `tag` up to 255 characters, no control characters; report text must be valid UTF-8), `422` unsupported report (`trivy k8s`, `SchemaVersion` other than 2, `ArtifactType` `cyclonedx`, any vulnerability including ignored ones (upload the SBOM instead), too many findings, more than 5 million arrays, objects and commas, an identifying value such as `Target` or `PkgPath` longer than 1000 characters), `507` quota exceeded. Errors without a body: `401` token (with `WWW-Authenticate`), `413` too large (from Puma), `415` not multipart, `429` rate limit.

When upgrading from a version that still accepted vulnerabilities in scans, switch CI to scans without vulnerabilities plus the SBOM upload first and roll out the new version afterwards; otherwise every CI scan upload fails with `422`.

Recommendations:

- Send text fields with `--form-string`: with `-F`, curl reads a local file when a value such as a branch name starts with `@` or `<`.
- Trivy scans only vulnerabilities and secrets by default; pass `--scanners misconfig,secret,license` for the other finding types and leave out `vuln`.
- Keep the scan configuration of an artifact stable. Trivista cannot tell a fixed finding from one that is no longer scanned for, so the diff says *no longer reported*.
- Scan with `trivy fs .` from the checkout root. Paths containing build IDs create a new artifact per build.
- With `--show-suppressed`, misconfigurations, secrets and licenses suppressed by an ignore rule are uploaded too; vulnerabilities are rejected even when ignored, the SBOM evaluation lists them. Trivista lists them as ignored with the rule's `statement`, keeps them in the diff and leaves them out of counts, trends and top vulnerabilities; they count toward the findings limit.
- `--list-all-pkgs=false` makes reports smaller; the package list of a report is not stored, packages come with the SBOM.
- Tag scans belong to the default branch: send the default branch as `branch` and the tag as `tag`. Pull request scans belong to their source branch.

### CI variables

| CI | Branch on tag pipelines | Branch otherwise | Commit | Tag | Event |
|---|---|---|---|---|---|
| GitLab | `$CI_DEFAULT_BRANCH` | `${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME:-$CI_COMMIT_BRANCH}` | `$CI_COMMIT_SHA` | `$CI_COMMIT_TAG` | `$CI_PIPELINE_SOURCE` |
| GitHub Actions | `${{ github.event.repository.default_branch }}` | `${{ github.head_ref \|\| github.ref_name }}` | `${{ github.sha }}` | `${{ github.ref_name }}` | `${{ github.event_name }}` |
| Woodpecker | `$CI_REPO_DEFAULT_BRANCH` | `${CI_COMMIT_SOURCE_BRANCH:-$CI_COMMIT_BRANCH}` | `$CI_COMMIT_SHA` | `$CI_COMMIT_TAG` | `$CI_PIPELINE_EVENT` |
| Bamboo | | `${bamboo.planRepository.branchName}` | `${bamboo.planRepository.revision}` | | |

For example in GitLab:

```sh
if [ -n "$CI_COMMIT_TAG" ]; then
  BRANCH="$CI_DEFAULT_BRANCH" TAG="$CI_COMMIT_TAG" TRIGGER=tag
else
  BRANCH="${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME:-$CI_COMMIT_BRANCH}" TAG="" TRIGGER=push
fi
```

Map the CI event to a `trigger` value (`push`, `tag`, `schedule`, `manual`, `pr`) or leave it out.

## Uploading SBOMs

With the same token and fields, CI uploads the CycloneDX SBOM that Trivy writes for the checkout or the image, together with the repo's `.trivyignore.yaml` if there is one:

```sh
trivy fs --format cyclonedx --output sbom.cdx.json .

curl --fail-with-body -X POST "$TRIVISTA_URL/api/sboms" \
  -H "Authorization: Bearer $TRIVISTA_TOKEN" \
  -F sbom=@sbom.cdx.json -F ignore=@.trivyignore.yaml \
  --form-string project=my-project --form-string repo=my-repo \
  --form-string branch="$BRANCH" --form-string commit="$COMMIT" \
  --form-string trigger="$TRIGGER" --form-string tag="$TAG"
```

Leave out `-F ignore=@.trivyignore.yaml` if the repo has no `.trivyignore.yaml`.

| Field | Required | Meaning |
|---|---|---|
| `sbom` | yes | CycloneDX JSON written by Trivy (`--format cyclonedx`) as file part; SBOMs of other tools are rejected |
| `ignore` | no | The repo's `.trivyignore.yaml` as file part, at most 64 KB; without it the stored ignore rules are removed |
| `project`, `repo`, `branch`, `commit`, `trigger`, `tag` | | As for scans |

The artifact is the SBOM's `metadata.component.name`, for images without tag and digest. Trivista keeps one SBOM per branch and artifact; a new upload replaces it. Only the allowlisted fields of the SBOM and the `vulnerabilities` entries of the ignore file are stored (ADR 0003). The nightly run deletes SBOMs of branches other than the Default Branch a day after their upload. Managers delete an SBOM on the SBOMs tab of its repo; its scans stay. Project and repo pages warn when an SBOM has no evaluation with a Trivy DB from the last 48 hours or the KEV catalog was last downloaded more than 48 hours ago, and point out a Default Branch without SBOM: it gets no nightly evaluation and no alarms.

The response is `202` with `{"id": …}`. Errors as for scans: `400` invalid input (also invalid JSON or YAML, an SBOM without `metadata.component.name`, duplicate or unknown `bom-ref`), `422` not CycloneDX JSON generated by Trivy, more than 5 million arrays, objects and commas, a value longer than 1000 characters, or an ignore file over 64 KB, with more than 10,000 brackets `[` and `{` or with YAML aliases, `507` occurrence quota exceeded or `SBOM_LIMIT_PER_OWNER` reached for a new branch and artifact (the message names the limit); `401`, `413`, `415` and `429` without a body. The rate limit counts uploads to both endpoints together.

After the upload, Trivista evaluates the SBOM with `trivy sbom` against `trivy server`, applying the stored ignore rules, and imports the result as a scan of the branch on the SBOM's artifact (category `cyclonedx`), with the SBOM's service account, commit, tag and trigger. SBOMs of the Default Branch are evaluated again every night with trigger `schedule`, so a CVE published after the last push shows up without a new CI run. Each evaluation is a full scan; its import removes the details of earlier evaluations of the branch and artifact except its predecessor, so the newest keeps its diff and all keep their counts for the trends. Evaluations do not check the occurrence quota: an evaluation never fails for it, and the stored occurrences can exceed it by up to `SBOM_LIMIT_PER_OWNER` × 2 × `MAX_FINDINGS_PER_REPORT`. A failed `trivy sbom` is logged as `trivista.sbom_evaluation_failed` with trivy's `FATAL` lines; it and an owner locked beyond the lock timeout are retried for a few minutes, after that the next upload or night evaluates again. Until its evaluation, a new upload counts as not evaluated. An evaluation whose report Trivista cannot import, for example one with more findings than `MAX_FINDINGS_PER_REPORT` or a trivy output over 4 KB per allowed finding (about 200 MB at the default; measured 3.7 KB per finding), is dropped and logged as `trivista.sbom_evaluation_discarded`; the SBOM then counts as not evaluated in the 48-hour warning.

### Alarms

Managers set a project's alarm address on its *Settings* page; one address, typically a mailing list. After every evaluation of an SBOM on a Default Branch, Trivista mails that address the findings that are `CRITICAL` and not ignored or listed in CISA's catalog of Known Exploited Vulnerabilities (KEV, also when ignored; the mail marks them `ignored`), unless the finding already alarmed for that artifact and reason. The mail names only identifiers, severities, project, repo, branch and artifact; the details stay in Trivista. Without an address there is no alarm; the first evaluation after setting one reports every open `CRITICAL` and KEV finding. A finding that disappears from the whole project and comes back alarms again.

A failed delivery is retried for about four hours; if it fails for good, the next evaluation, at the latest the next night, alarms again. A mail can arrive twice: when the process stops between sending and recording it, or when after a mail server outage the retried job of an older evaluation and the job of a newer one both send. The KEV catalog is downloaded every night before the evaluations; a failed download is retried for a few minutes, and the pages warn once the last successful one is more than 48 hours old.

## Development

```sh
mise install
mise exec -- pre-commit install
docker run -d --name trivista-postgres -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55432:5432 postgres:18
mise exec -- trivy image --download-db-only
mise exec -- bin/ci
```

`mise.toml` provides Ruby, Trivy, pre-commit and the development environment variables; put personal overrides into `mise.local.toml`; `mise.local.toml.example` lists the identity provider settings for signing in locally. After clone, `pre-commit install` enables the git hooks. `bin/ci` runs setup, RuboCop, the audits, Brakeman and the tests. Notes for AI coding agents are in `AGENTS.md`. The model tests run `trivy sbom` against Trivy's local vulnerability DB and never update it; `trivy image --download-db-only` loads it once. The job tests start their own `trivy server` on a free port with `--skip-db-update` and the memory cache backend. To evaluate SBOMs in development, start `mise run trivy:server` beside `bin/dev`; jobs run inside Puma as in production. CI installs Trivy from `mise.toml` with `jdx/mise-action` and caches the DB until `mise.toml` changes.

`bin/screenshots` regenerates the screenshots above from demo data built on the Trivy report fixtures; it needs Google Chrome.

`script/generate_trivy_fixtures` regenerates the Trivy report and SBOM fixtures from throwaway sources with fake secrets; it needs Docker and Trivy. `trivy.yaml` excludes these fake secrets when Trivy scans this repository.

GitHub Actions (`.github/workflows/`) runs `pre-commit run --all-files` and `bin/ci` on every pull request and push to `main`. On `main` it then builds the arm64 image natively and pushes the public `ghcr.io/metawave/trivista` tagged `main-<timestamp>-<sha>` and `latest`, and `security.yml` scans the checkout and the new image with Trivy and uploads both reports, without vulnerabilities, and both SBOMs with `.trivyignore.yaml` to Trivista itself (project and repo `trivista`), which evaluates the SBOMs after the upload and every night. The repository needs the secret `TRIVISTA_TOKEN`; the image is pushed with the workflow's own token.
