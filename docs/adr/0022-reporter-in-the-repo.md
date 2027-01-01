# The reporter ships with Trivista: Ruby with the standard library, in its own image

Trivista asks every system for an environment report at least daily and for the SBOMs and scans of the third-party images it runs (ADR 0014), but shipped no reporter: the README told users to add one, and the only one was a Python script in the cluster's own repo. The reporter is the client of the upload API, whose spec is the README, so it lives in this repo, in `reporter/`, and changes in the same commit as the API; its tests run in `bin/ci`. It is written in Ruby, the app's stack, with the same Ruby version, RuboCop configuration and Minitest, but it is not part of the Rails app: it runs where it can see what runs, with access to the Kubernetes API or the Docker socket, not beside the app. It is one script that uses only Ruby's standard library (`net/http`, `json`, `yaml`, `socket`), without Rails and gems, in its own image `ghcr.io/metawave/trivista-reporter` with Ruby and a pinned Trivy, which CI builds from `reporter/` as its context and pushes on main beside the app image, with the same tags, for arm64 and amd64. The app image leaves `reporter/` out, and the reporter image holds nothing of the app.

It has two sources of what runs, chosen by a variable:

- `kubernetes`: every namespace that runs a pod or names a product by a label is an environment, as in the Python reporter. The reporter lists namespaces and running pods with its service account and pulls the digests Trivista asks for from their registries, with the pull secrets it is given.
- `docker`: every Compose project that runs a container or names a product by the same label on one of its containers is an environment; Compose has no labels of its own, and a project whose containers name different products fails instead of being reported without one. The reporter reads the Docker Engine API on the host's socket and scans the images there with `trivy image --image-src docker`, without pulls or registry credentials. A pulled image goes by its registry digest, under its full name (`redis` is `docker.io/library/redis`, as Kubernetes reports it) and the name its container was created with if the image has several.

An image built on a Docker host has no registry digest. The reporter reports it by its local name and image ID, and uploads its SBOM and scan as a third-party image when Trivista asks: on such a host locally built images are common, and its own scan costs no pull, so leaving them out would hide their findings from the risk. Each build is a new image version of that image. The Kubernetes source keeps skipping an image without registry digest, because only a pull from a registry could scan it.

Everything else is the Python reporter's behaviour: every report first, then each digest asked for uploaded once, without product; a cache of SBOM and scan per running digest and a record of the ignore rules each upload went with, so that an edit or a passing `expired_at` uploads again what the reporter uploaded; a run that stops at the first request without an answer from Trivista; a failed run that exits with 1. Two things differ: a digest that one namespace runs under two names keeps both, so that either registry can supply it, where the Python reporter kept the first; and the log names the product Trivista answers with beside the label, where the Python reporter logged every difference as a product the owner does not have, although an assignment in Trivista overrides the label too. Scheduling stays outside for Kubernetes, a CronJob; on a Docker host the reporter keeps running and reports every day at a set time, which a Compose service with `restart: unless-stopped` needs nothing else for.

## Considered Options

- The reporter in its own repo: rejected. API and client would change in two commits, and the client's tests would not run against the spec they implement.
- Keeping the Python script: rejected. A second language and toolchain in the repo for one script, without the repo's RuboCop and test setup.
- Gems such as a Kubernetes or Docker client: rejected. Two list calls each do not need them, and every gem is a dependency to audit and update in a second image.
- The reporter as another command of the app image: rejected. It would carry the app and its gems into a job that reads the whole cluster or holds the Docker socket, and would only run on the app's single platform.
- A shell script with `curl` and `jq`, as the README's example: rejected. The cache, the record of rules, retries and the error handling are beyond what stays readable in shell.
- Skipping locally built images on a Docker host, as Kubernetes does: rejected, see above.
- A separate scheduler for Compose, such as cron in the container or ofelia: rejected. A sleep until the next run in the reporter needs no second process.

## Consequences

- The Docker socket gives root on the host, mounted read-only or not; the reporter only reads from it. Accepted as for Traefik on the same host (`docs/security.md`).
- The reporter's image follows the app's tags, so a cluster that follows the newest tag updates the reporter with every push to main, changed or not.
- A locally built image is named without a registry; a rebuild that moves its tag while a run scans it can upload the new build's SBOM for the old image ID.
- The reporter cannot use ActiveSupport or any gem; its tests run in `bin/ci` without Rails.
