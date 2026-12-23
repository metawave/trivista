# Projections of SBOMs, scans and ignore files, never the files

SBOMs, Trivy reports and ignore files can carry secrets in plain text: in the code lines around a secret, where Trivy masks only the match, in code previews and traces of misconfigurations, in image configuration and build commands, and in URLs with credentials, such as a `repository_url` qualifier in a PURL, which Trivy also writes into every `bom-ref`. Future Trivy versions can add more such fields. Trivista therefore reads each upload onto an allowlist of what it shows or evaluates and drops the rest while reading; the file itself is never stored, so neither the database nor its backups and dumps hold a copy of such secrets (ADR 0013, ADR 0016).

- An SBOM becomes an inventory: the components with type, group, name, version, licenses, the PURL with only the qualifiers Trivy writes itself (`arch`, `distro`, `epoch`, `modularitylabel`) and the Trivy properties that identify a package for matching, plus the dependencies between them. `bom-ref`s become running numbers, and the root loses its name, the scanned path or image. The projection is itself a CycloneDX document that `trivy sbom` evaluates like the original; a test compares both for npm, gem, Maven, apk, deb and rpm packages.
- A scan and the output of an evaluation become findings: type, identifier, severity, title, target, package and version or lines, fixed version, the primary URL with only scheme, host and path, and for an ignored finding the statement of its rule. Code lines, descriptions, references and `Message`, where Trivy checks put command lines from the scanned input, stay out.
- An ignore file becomes ignore rules: the entries for vulnerabilities and licenses with `id`, `paths`, `purls`, `statement` and `expired_at`, which act in `trivy sbom` like the original file. The sections for misconfigurations and secrets act in CI, whose scan reports the findings they ignore.

Leaving out the scanned path, time stamps and serial numbers, and the tag or digest of a scanned image at the start of a scan's targets, also lets commits and image versions with the same contents share one inventory and one scan (ADR 0013). Errors about unreadable files never quote them, because parser messages contain parts of the input, and the uploaded files are filtered from the request log.

## Considered Options

- The raw files, encrypted with Active Record Encryption: rejected, the key sits in the same app.
- A blocklist of known leaking fields: rejected, as in ADR 0003; every review of the old app found another field, and new Trivy versions can add more.
- The projection again as raw JSON beside the findings: rejected, as in ADR 0003; it repeats what the columns hold.

## Consequences

- Supersedes ADR 0003.
- No code preview for secrets and misconfigurations and no description of a finding; the commit page links to its primary URL.
- A field added to a projection needs a check whether it can carry secrets in plain text, and applies only to new uploads.
