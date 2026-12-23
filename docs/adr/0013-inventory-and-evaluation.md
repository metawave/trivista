# Inventory per commit and image version; vulnerabilities and licenses only from the evaluation

A code fix rarely changes the packages, a dependency update does; misconfigurations and secrets, on the other hand, can come with any commit. Trivista therefore keeps two sources apart. The inventory of a commit or image version comes from its SBOM and yields vulnerabilities and licenses through the evaluation. The scan of a commit or image version yields misconfigurations and secrets. A scan containing vulnerabilities or licenses is rejected; otherwise they would count twice.

Commits and image versions with the same contents share one inventory. An inventory is stored only when packages or dependencies change, and evaluated once. Packages are identified by their PURL and carry their license. Trivista stores a projection of the SBOM, never the raw file, because SBOMs and reports can contain credentials (for example in repo URLs); the same applies to scans and ignore files.

The evaluation runs `trivy sbom --scanners vuln,license` on an inventory inside Trivista, one evaluation at a time, against a vulnerability database that Trivy keeps up to date itself: in production an evaluation downloads a new one once the cached one is due, which running one evaluation at a time keeps from racing; development and tests use the cached database as is, so they run offline and their results stay stable. It checks vulnerabilities against the vulnerability database and the KEV catalog, licenses by Trivy's classification. It runs after every upload and every night for all stored inventories; ADR 0015 keeps only those still needed. A new CVE thus shows up without a new commit. After an upload it also re-evaluates the predecessor, that is the previous uploaded commit of the same branch (for the first upload of another branch, the tip of the default branch) or the previous image version of the same image, so that the comparison shows only changes in the contents and none in the vulnerability database. The inventory itself stays stored; only the latest evaluation result is kept. The daily counts hold the history (ADR 0014).

Ignore rules arrive as `.trivyignore.yaml` with the SBOM and the scan: from the repo for commits and the images built from it, from the reporter for third-party images. An ignored finding stays visible with its justification but does not count towards the risk. Trivy applies the rules for vulnerabilities and licenses during the evaluation, so an inventory is evaluated once per set of ignore rules its commits came with; those for misconfigurations and secrets act in CI, whose scan reports what they ignore.

A commit shows its inventory and findings, along with the inventory diff and the findings diff against its predecessor: dependency added, CRITICAL seen, dependency updated, CRITICAL fixed. The first upload after a rebase compares with a commit on the old base, so both diffs also show what the default branch changed in between; without git integration (ADR 0012) Trivista cannot tell. This applies to the commits that ADR 0015 keeps; there is no commit history.

## Considered Options

- Evaluation as a separate scan, one inventory per branch and artifact (ADR 0011): rejected. An upload overwrote the inventory, older states were lost, and every night produced a full scan with all occurrences that the import then had to cap.
- Vulnerabilities and licenses from the CI scan, as before: rejected. They go stale from the moment of upload and count twice next to the evaluation.
- A download step of Trivista's own before the nightly run, with `--skip-db-update` everywhere: dropped. Trivy already downloads the database when it is due, and an own step would need its own schedule and would leave uploads during the day on the database of the last night.
- A dedicated, always running `trivy server` (ADR 0011): rejected. It idles most of the day, yet needs its own deployment, volume and token, and a client of the same version. A CLI run takes well under a second and a few hundred MB, and running one at a time keeps that spike bounded and the database cache unlocked.
- Storing the history of findings per evaluation (ADR 0002): rejected. It grew every night and needed retention and a quota; daily counts and diffs answer the questions behind it.

## Consequences

- Supersedes ADR 0011 and the storage of scans and occurrences from ADR 0002. Trivista stores only what it shows or needs for the evaluation (ADR 0021).
- The source and image SBOM of the same commit complement each other: the image brings the OS packages including the base image, the source for example a bundled npm frontend. A package in both counts once (ADR 0014).
- Without an SBOM, a commit or image version has no vulnerabilities and licenses; the UI shows the gap.
