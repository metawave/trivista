# <img src="public/icon.svg" width="32" height="32" alt=""> Trivista

Trivista shows for each product (an app, service or library) which risks sit in its source, its images and the environments it runs in, and whether they rise or fall over time: vulnerabilities, misconfigurations, secrets and licenses. CI uploads [Trivy](https://trivy.dev) SBOMs and scans, systems report which image versions run where, and Trivista evaluates the SBOMs itself after every upload and every night, marks the vulnerabilities in CISA's catalog of known exploited ones (KEV) and mails an alarm when a CRITICAL or known exploited finding enters the risk of a product or system. Sign-in is via OIDC, uploads need an upload token.

## Screenshots

From demo data under invented names, uploaded through the upload API: the commits with the Trivy fixtures of the tests (`test/fixtures/files/trivy`), the images with scans of old public images (`node:16`, `python:3.8`, `nginx:1.21`, `httpd:2.4.49`, `redis:6.0`, `postgres:13.4`); `bin/screenshots` renders them again.

**Overview**: the risk of every product you see, what entered a risk since yesterday, the trend over 90 days, what the next deploy would bring and fix, and gaps in the data.

![Overview](docs/screenshots/overview.png)

**Product**: its risk is what runs in its environments, the running state; the next state, what the next deploy brings, shows beside it and as the dashed line of the trend.

![Product](docs/screenshots/product.png)

**CRITICAL and HIGH findings** of a product, one row per CVE, license or path with its locations: known exploited first, then CRITICAL, then fixable.

![CRITICAL and HIGH findings of a product](docs/screenshots/findings.png)

**Images and repos** of a product: of each image the image version in the next state with its base OS and its upgrade, third-party images as they run, and each branch at its tip commit with its findings and inventory diff.

![Images and repos of a product](docs/screenshots/product-source.png)

**Commit** compared with its predecessor: the findings its upload fixed or brought, and the packages that changed.

![Commit](docs/screenshots/commit.png)

**System**, in dark mode: its environments, of products and of shared services without one, and its gaps, here an image version whose SBOM and scan the reporter has not uploaded yet.

![System in dark mode](docs/screenshots/system-dark.png)

## Running

Trivista runs from the image `ghcr.io/metawave/trivista` behind a proxy that terminates TLS, with a PostgreSQL database, a volume for Trivy's cache and an OIDC client; *Configuration* lists all variables:

```sh
docker run -p 8080:80 -v trivy-cache:/var/cache/trivy \
  -e DATABASE_URL=postgres://trivista:…@db:5432/trivista -e SECRET_KEY_BASE=… \
  -e OIDC_ISSUER=https://auth.example.com -e OIDC_CLIENT_ID=… -e OIDC_CLIENT_SECRET=… \
  -e OIDC_REDIRECT_URI=https://trivista.example.com/auth/openid_connect/callback \
  -e OIDC_GROUP_PREFIX=trivista- -e OIDC_LOGIN_GROUP=trivista-users \
  ghcr.io/metawave/trivista:latest
```

Then create an upload token in the account menu, add the uploads to CI and a reporter to each system (*Upload API*).

## Development

[`AGENTS.md`](AGENTS.md) has the setup, the commands and the conventions. The vocabulary is in [`CONTEXT.md`](CONTEXT.md), the decisions in [`docs/adr/`](docs/adr), the design system in [`docs/design-system.md`](docs/design-system.md), the security target and what meets it in [`docs/security.md`](docs/security.md). The version before the rebuild of [ADR 0012](docs/adr/0012-rebuild-risk-per-product.md) lives in the history up to commit `ab41534`.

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
| `UPLOAD_TOKEN_MAX_LIFETIME_DAYS` | `365` | Latest expiry of an upload token, in days after its creation ([ADR 0020](docs/adr/0020-upload-tokens.md)) |
| `RAILS_MAX_THREADS` | `3` | Puma threads; the database pool holds ten more for Solid Queue |
| `SOLID_QUEUE_IN_PUMA` | `1` in the image | Runs the background jobs inside Puma; unset, no job runs |
| `RAILS_LOG_LEVEL` | `info` | |
| `TRIVY_CACHE_DIR` | `/var/cache/trivy` in the image | Trivy's cache with the vulnerability database; mount a writable volume (uid 1000) here |
| `SMTP_ADDRESS` | | Mail server for Alarms; without one, an Alarm fails and Solid Queue keeps its delivery as failed ([ADR 0014](docs/adr/0014-running-state-and-daily-counts.md)) |
| `SMTP_PORT` | `587` | Submission port; STARTTLS is required |
| `SMTP_USER_NAME`, `SMTP_PASSWORD` | | SMTP AUTH login (`plain`) |
| `MAIL_FROM` | `trivista@localhost` | Sender of Alarms; one the SMTP login may send as |
| `TRIVY_DB_REPOSITORY` | Trivy's: `mirror.gcr.io/aquasec/trivy-db:2`, then `ghcr.io/aquasecurity/trivy-db:2` | Where Trivy downloads the vulnerability database, for example a mirror |

Every night at 2:00 UTC the nightly run deletes what nothing needs anymore, such as branches without a commit upload for the product's period ([ADR 0015](docs/adr/0015-data-lifetime.md)), downloads CISA's KEV catalog of known exploited CVEs from NIST's NVD API (`services.nvd.nist.gov`), then evaluates every remaining inventory again, so that a new CVE shows up without a new commit; the evaluations of uploads go first. A KEV download that fails keeps the last catalog; the log names the cause and the header its date. A deletion that fails is logged, the other deletions and the evaluations still run, and Solid Queue keeps the nightly job as failed. The evaluation runs `trivy sbom` from the image, one evaluation at a time. Trivy keeps its vulnerability database up to date itself: an evaluation downloads a new one when the cached one is due for an update, so the first evaluation after a start without a cached database and the first one after each update take longer ([ADR 0013](docs/adr/0013-inventory-and-evaluation.md)). A deployment therefore needs a writable volume at `TRIVY_CACHE_DIR`, without which every restart downloads the database again, and egress over HTTPS to the database registry and to `services.nvd.nist.gov`, through the proxy in `https_proxy` if there is one. An evaluation whose due download fails fails as a whole: the inventory keeps its previous result but shows as not evaluated until an evaluation succeeds again, and one that fails in two nightly runs in a row shows as a gap; the log names the cause.

Products and Systems alarm by mail: whoever manages one sets its Alarm Address in its settings. After every evaluation, a Product or System whose Risk gains a CRITICAL Finding that is not ignored, or one in the KEV catalog, sends one mail to it, naming identifiers, severities, packages and where they occur, with a link to its page on the host of `OIDC_REDIRECT_URI`; each Finding alarms once. Environments without a Product alarm through their System. A deployment that sets Alarm Addresses needs the `SMTP_*` variables and egress to the mail server.

## Upload API

CI uploads the SBOM and the scan of every commit it builds, together with the repo's `.trivyignore.yaml`, and those of every image it builds, with the image's digest, the commit it was built from and its branch or Git tag. Reporters send an environment report for every environment at least daily and upload the SBOMs and scans that the answer asks for, mostly of third-party images. Uploads and reports need an upload token ([ADR 0020](docs/adr/0020-upload-tokens.md)): create one under *Upload Tokens* in the account menu, for yourself or one of your groups as its owner; the token is shown once. What it uploads goes into the owner's namespace, and the pages name the token's description as who uploaded it.

### Commits

```sh
trivy fs --format cyclonedx --output sbom.cdx.json .
trivy fs --format json --scanners misconfig,secret --show-suppressed --list-all-pkgs=false \
  --ignorefile .trivyignore.yaml --output scan.json .

curl --fail-with-body "$TRIVISTA_URL/api/commits" \
  -H "Authorization: Bearer $TRIVISTA_TOKEN" \
  --form-string product=shop --form-string repo=shop-web \
  --form-string branch="$BRANCH" --form-string commit="$COMMIT" \
  -F sbom=@sbom.cdx.json -F scan=@scan.json -F ignore=@.trivyignore.yaml
```

`POST /api/commits` takes a multipart form:

| Field | Required | Meaning |
|---|---|---|
| `product`, `repo`, `branch` | yes | Names; one not known yet creates the product, repo or branch in the namespace of the token's owner ([ADR 0012](docs/adr/0012-rebuild-risk-per-product.md)) |
| `commit` | yes | The full commit hash: 40 or 64 hex digits |
| `sbom` | `sbom`, `scan` or both | CycloneDX JSON written by Trivy (`--format cyclonedx`); SBOMs of other tools are refused |
| `scan` | `sbom`, `scan` or both | Trivy JSON report (`SchemaVersion` 2) with misconfigurations and secrets only (`--scanners misconfig,secret`) |
| `ignore` | no, only with `sbom` | The repo's `.trivyignore.yaml`; the evaluation of the SBOM applies its `vulnerabilities` and `licenses` rules |

The answer is `201` for a new commit and `200` for one uploaded before, both with `{"url": "<commit page>"}`. Errors answer with `{"error": "…"}`: `400` for a missing field or file, an `ignore` without `sbom`, or a file that is not valid JSON or YAML or has an unexpected structure; `422` for an SBOM not generated by Trivy, a report with another `SchemaVersion`, a scan with vulnerabilities or licenses ([ADR 0013](docs/adr/0013-inventory-and-evaluation.md)) and an invalid commit hash. Without a valid token the answer is `401` with `WWW-Authenticate: Token`; the token goes as `Bearer` or `Token`. A request over 20 MB, all files together, gets `413` before Trivista reads it, without a JSON body. A token that sends more than 600 uploads and environment reports in an hour, all endpoints together, gets `429` for the rest of that hour. Traefik in front of Trivista answers `429` as well to a client IP with 3 requests to `/api` still running, or past 10 requests a second after a burst of 100; a CI runner with more than 3 parallel jobs needs that cap raised in the deployment.

What a commit upload does:

- The commit lands on the named branch. Its predecessor, which its diffs compare with, is the previous upload on that branch, and for the first upload on a branch the tip of the default branch. Uploading the same commit on another branch moves it there, after that branch's tip; uploading it again on its branch changes neither.
- The default branch is `main`, else `master`, else the first branch a commit was uploaded on; managers set another one in the product's settings. An image version built from `main` or `master` names it before a commit lands there, another default branch waits for its first commit upload.
- SBOM and scan come in one upload or in separate ones; each replaces the commit's earlier one. An SBOM uploaded without `ignore` is evaluated without ignore rules.
- Trivista keeps a projection of each file, never the file ([ADR 0021](docs/adr/0021-projections-not-raw-files.md)). Commits of the same owner with the same packages share one inventory, those with the same scan findings one scan.
- After an SBOM, Trivista evaluates the inventory with `trivy sbom --scanners vuln,license`, keeping the licenses of language packages only, one evaluation at a time, and evaluates the predecessor's again, so that both diffs compare against the same vulnerability database. Only the latest result is kept.

### Image versions

```sh
trivy image --format cyclonedx --output sbom.cdx.json "$IMAGE@$DIGEST"
trivy image --format json --scanners misconfig,secret --image-config-scanners misconfig,secret --show-suppressed \
  --list-all-pkgs=false --ignorefile .trivyignore.yaml --output scan.json "$IMAGE@$DIGEST"

curl --fail-with-body "$TRIVISTA_URL/api/image_versions" \
  -H "Authorization: Bearer $TRIVISTA_TOKEN" \
  --form-string product=shop --form-string image=ghcr.io/acme/shop-web --form-string digest="$DIGEST" \
  --form-string repo=shop-web --form-string commit="$COMMIT" --form-string branch="$BRANCH" \
  -F sbom=@sbom.cdx.json -F scan=@scan.json -F ignore=@.trivyignore.yaml
```

A build of a Git tag sends `--form-string tag="$TAG"` instead of `branch`.

`POST /api/image_versions` takes a multipart form with the token, files and answers of `POST /api/commits`:

| Field | Required | Meaning |
|---|---|---|
| `product` | with `repo` and `commit` | Name; one not known yet is created as for commits. A third-party image without it belongs to the owner of the token: so reporters upload them ([ADR 0014](docs/adr/0014-running-state-and-daily-counts.md)) |
| `image` | yes | The image name with its registry, such as `ghcr.io/acme/shop-web`; a tag or digest in it is dropped. `redis` and `docker.io/library/redis` are two images ([ADR 0012](docs/adr/0012-rebuild-risk-per-product.md)). One not known yet is created in the product, or without one for the owner of the token |
| `digest` | yes | `sha256:` and 64 hex digits: the digest the registry knows the pushed image by, as `docker buildx build --metadata-file` writes it (`containerimage.digest`). For a multi-platform image that is the digest of its index, which Kubernetes also reports as the `imageID` of a container |
| `repo`, `commit` | both or neither | The repo and the full commit hash the image was built from. Without them the image is a third-party image, such as Postgres or Redis |
| `branch` or `tag` | one of them with `repo` and `commit`, else neither | The branch or the Git tag CI built the image from, as the name of the Git ref (`main`, `v1.4.0`) |
| `sbom`, `scan`, `ignore` | as for commits | Written by `trivy image`; the `ignore` file is the one of the repo the image is built from |

The answer is `201` for a new image version and `200` for one uploaded before, both with `{"url": "<image version page>"}`, and the errors are those of commits; `branch` and `tag` both or neither with a commit, or either without one, answer `400`, as does a `product`, `branch` or `tag` that is a list or an object rather than a name; an invalid image name or digest answers `422`.

What an image upload does:

- The image version is the image at that digest. Its predecessor is the previous image version of the same image; uploading it again keeps its place, and adds the files the upload brings; the first upload that names a commit sets the commit and its branch or tag for good.
- A digest is one image version among the images of a product, and one among the third-party images its owner uploaded without a product, so that an environment report finds one: an upload of a digest stored there under another image name, such as a mirror, adds to that image version.
- A commit that CI has not uploaded yet is created without a branch; its own upload lands it on its branch.
- SBOM, scan and evaluation work as for commits: image versions and commits of the same owner with the same contents share one inventory and one scan. In a scan, the scanned reference at the start of a target becomes the image name, so that its tag or digest does not tell apart scans with the same findings.
- Of each image, the image version uploaded last of those built from a default branch or a Git tag belongs to the product's next state, also when the default branch has moved on without a new image. One built from another branch shows on its commit's page only. Third-party images count once an environment runs them.

### Environment reports

```sh
kubectl get pods --namespace shop-prod --field-selector status.phase=Running --output json \
  | jq '{system: "k3s", environment: "shop-prod", product: "shop",
         images: [.items[].status | (.initContainerStatuses // []) + (.containerStatuses // []) | .[].imageID
                  | select(contains("@sha256:")) | split("@") | {image: .[0], digest: .[1]}]}' > report.json

curl --fail-with-body "$TRIVISTA_URL/api/environment_reports" \
  -H "Authorization: Bearer $TRIVISTA_TOKEN" -H "Content-Type: application/json" \
  --data @report.json --output answer.json

jq -r '.images[] | select(.missing != []) | "\(.image)@\(.digest)"' answer.json | while read -r ref; do
  trivy image --format cyclonedx --output sbom.cdx.json "$ref"
  trivy image --format json --scanners misconfig,secret --image-config-scanners misconfig,secret --show-suppressed \
    --list-all-pkgs=false --output scan.json "$ref"
  curl --fail-with-body "$TRIVISTA_URL/api/image_versions" -H "Authorization: Bearer $TRIVISTA_TOKEN" \
    --form-string image="${ref%@*}" --form-string digest="${ref#*@}" -F sbom=@sbom.cdx.json -F scan=@scan.json
done
```

`POST /api/environment_reports` takes a JSON object with the token of uploads:

| Field | Required | Meaning |
|---|---|---|
| `system` | yes | Name of the system, such as a cluster or a Docker host; one not known yet is created in the namespace of the token's owner, at first visible to the owner user or group as a new product is ([ADR 0019](docs/adr/0019-owner-and-visibility.md)) |
| `environment` | yes | Name of the environment within the system, such as a namespace or a Compose project; one not known yet is created in the system |
| `product` | no | The product the environment belongs to; only an existing product of the token's owner counts, and an assignment in Trivista, to a product or to the system alone, overrides it, also in all later reports ([ADR 0014](docs/adr/0014-running-state-and-daily-counts.md)) |
| `images` | yes, can be empty | The image versions running in the environment, init and sidecar containers included, each as `{"image": …, "digest": …}`: the image name with its registry, a tag or digest in it dropped, and the `sha256:` digest Kubernetes reports as the `imageID` of a container, for a multi-platform image the digest of its index. The same digest twice counts once |

The answer is `201` for a new environment and `200` for one reported before:

```json
{
  "url": "https://trivista.example.com/environments/7",
  "product": "shop",
  "images": [
    { "image": "ghcr.io/acme/shop-web", "digest": "sha256:4f2a…", "missing": [] },
    { "image": "docker.io/library/redis", "digest": "sha256:9f3e…", "missing": ["sbom", "scan"] }
  ]
}
```

`product` is the product the environment belongs to after the report, `null` for none, also when the named one does not exist. `missing` lists per digest what the reporter uploads through `POST /api/image_versions` without `product`: SBOM and scan of a digest no upload has brought yet, and what a third-party image version uploaded without a product lacks. The image versions of the product are CI's to upload, so they ask for nothing; what they or the commits they were built from lack shows as a gap. Errors answer as for uploads: `400` for a missing field, including an entry of `images` without `image` or `digest`, for `images` that is not a list of objects and for a `product` that is a list or an object rather than a name, `422` for an invalid image name or digest, and `401` without a valid token.

What a report does:

- It replaces the environment's previous report as a whole: Trivista keeps only the latest one, with its time and the description of its token ([ADR 0015](docs/adr/0015-data-lifetime.md)). Report every environment at least daily, also when nothing changed: a report older than two days is a gap, and the running state stays as the latest report left it.
- Each digest finds its image version among the images of the environment's product first, then among the third-party images the token's owner uploaded without a product, never among those of another owner. A digest without one leaves its findings unknown, a gap, until the reporter's upload brings them.
- A product named that the owner does not have leaves the environment with its system, and is a gap until a later report finds it or a manager assigns the environment in Trivista.

### Recommendations

- Send text fields with `--form-string`: with `-F`, curl reads a local file when a value such as a branch name starts with `@` or `<`.
- `--show-suppressed` reports the misconfigurations and secrets that the ignore file ignores; Trivista shows them as ignored with the rule's statement instead of hiding them.
- `--list-all-pkgs=false` keeps the scan small; the packages come with the SBOM.
- Scan from the checkout root, so that paths stay the same from commit to commit, and images by digest.
- A tag pipeline uploads its commit with the default branch as `branch`, since a commit lands on a branch, and its images with `tag` instead of `branch`, so that the tag's build joins the next state.

| CI | `branch` of a commit | `branch` or `tag` of an image version | `commit` |
|---|---|---|---|
| GitLab | `${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME:-${CI_COMMIT_BRANCH:-$CI_DEFAULT_BRANCH}}` | `tag=$CI_COMMIT_TAG` in tag pipelines, else `branch=${CI_MERGE_REQUEST_SOURCE_BRANCH_NAME:-$CI_COMMIT_BRANCH}` | `$CI_COMMIT_SHA` |
| GitHub Actions | `${{ github.head_ref \|\| (github.ref_type == 'tag' && github.event.repository.default_branch) \|\| github.ref_name }}` | `${{ github.ref_type }}=${{ github.head_ref \|\| github.ref_name }}` | `${{ github.sha }}` |
| Forgejo Actions | as GitHub Actions | as GitHub Actions | `${{ github.sha }}` |
| Woodpecker | `${CI_COMMIT_SOURCE_BRANCH:-${CI_COMMIT_BRANCH:-$CI_REPO_DEFAULT_BRANCH}}` | `tag=$CI_COMMIT_TAG` in tag pipelines, else `branch=${CI_COMMIT_SOURCE_BRANCH:-$CI_COMMIT_BRANCH}` | `$CI_COMMIT_SHA` |
