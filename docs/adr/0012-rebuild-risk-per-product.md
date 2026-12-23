# Rebuild: risk per product across source, images and environments

Trivista started as a collector of Trivy reports with a finding history per branch (ADR 0008, 0009) and later gained the evaluation of SBOMs (ADR 0011). The view actually needed is a different one: what risk a product carries across its repos, the images built from them and the environments it runs in, including third-party images such as Postgres, and whether this risk rises or falls over a quarter. The old model Project → Repo → Branch → Scan cannot express that. Trivista is therefore rebuilt, in the same repo and with a fresh database, without migrating existing data.

The model has three levels. A product, that is an app, service or library built from its own code, has repos with branches and commits. It has images; an image is identified by its name including the registry without tag, an image version by its digest, and an image version built from a repo knows its commit. And it has environments in a system. An environment is a place, not a stage: test and production are two environments. Third-party images in a product's environment, such as its own Redis, are part of that product. An environment without a product belongs only to the system: a shared service such as PocketID, Postgres or mail, or a third-party app run as is. Products, systems, image versions and inventories each belong to one owner (ADR 0019); the same digest under two owners is two image versions.

Data arrives only by push. CI uploads an SBOM and a scan for every commit and every image version it builds. Reporters send environment reports: which image versions currently run in an environment. Trivista knows no platform; whether an environment is a Kubernetes namespace, a Compose project or a host is up to the reporter. Trivista never fetches images or repos itself and runs Trivy only on uploaded SBOMs (ADR 0013). CI names product and repo with every upload, and a name not known yet creates the product or repo at the owner of the token's service account, so nobody has to set up a product before its first upload. Only CI creates products. A reporter can name an existing product for an environment it reports; its SBOMs and scans of third-party image versions name none and belong to the owner of its service account (ADR 0014).

The existing instance, its data and its code are removed before the rebuild starts, and the rebuild replaces it directly on `main`. Until it goes live, Trivista is down and CI uploads fail. The CI side of ADR 0011, an SBOM on every push and a scan without vulnerabilities, carries over to the rebuild.

## Out of scope

- Pull scanning and scanners other than Trivy.
- Triage and comments in the UI; ignore rules come with the upload.
- Any integration with Git or with a system's platform.
- A history of findings beyond the daily counts (ADR 0014, 0015).

## Considered Options

- Extending the existing model: rejected. Storing the SBOM evaluation as a separate scan on a `cyclonedx` artifact turned every image into two artifacts and counted CVEs twice. Artifacts without a version cannot tell which image version runs. The cluster became a project (`metawave-k3s`) with the artificial branch `live` and one repo per image; in the rebuild it is a system.
- Migrating the history: rejected, it is not needed.
- Running the old instance until the rebuild is complete, or a preview instance beside it: rejected. Nobody depends on the old data, and keeping it alive would mean maintaining two systems.
- A namespace as the fixed kind of environment: rejected, Trivista should also cover Compose hosts and other setups.
- Products without repos for third-party software such as PocketID or Postgres: rejected. Most of them serve several products, and every third-party service would become a product. Their lifecycle shows in the trend of their environment (ADR 0014).
- "Project" as the central term, as before: rejected. A project is an undertaking with a start and an end; a product has its own lifecycle, and that lifecycle is what Trivista shows. "Software" fits as well but is uncountable in English.

## Consequences

- Supersedes ADR 0008 and 0009. ADR 0002, 0004 and 0008–0011 are deleted with the old code; ADR 0001, 0003 and 0005–0007 stayed until the slices that rebuilt their domain core replaced them with new ADRs (slice 0: ADR 0017 and 0018, slice 1: ADR 0019 and 0020, slice 2: ADR 0021 for ADR 0003).
- `app` and `registry.example.com/app` are different images.
- Only CI uploads create products; under ADR 0005 any upload created the project.
