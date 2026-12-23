# Rebuild plan

Trivista is rebuilt from scratch (ADR 0012). The old instance, its database and its code were removed first; the previous version is in the history up to commit `ab41534` and serves as reference for behaviour worth carrying over, not for structure.

## Approach

- Build on `main` with short-lived branches and PRs, starting from a fresh `rails new` (Postgres, Hotwire, Solid Queue, Solid Cache), so the generator defaults of ADR 0016 replace the old config.
- Bring back the operational shell: Dockerfile, `bin/ci`, CI workflows, design system (`docs/design-system.md`, `docs/design/`), vendored Chart.js, Trivy fixtures.
- The deployment returns to `metawave/server` (`apps/trivista`, database `ensure: present`) once slices 0–2 are worth running, without the `trivy-server` deployment: the app pod gets a volume for the vulnerability database and egress to its source; the suspended `trivy-scan` CronJob still speaks the old upload contract and resumes only as the reporter in slice 6. Until then every Trivista upload from CI fails; that is accepted.
- One agent per slice in sequence; Grok reviews each slice before merge. Each slice: API + model + page + tests, `bin/ci` green, specs updated.

## Carried over (rewritten the Rails way)

- OIDC sign-in, DB sessions, users, groups, owners, visibility, service accounts, upload tokens.
- SBOM and ignore-file projections, the misconfiguration and secret part of the report parser, the trivy call of the evaluation (now the CLI without server, ADR 0013), KEV download, alarm mail.

## Slices

0. Skeleton: sign-in, sessions, admin users, design shell, image build. Only OIDC groups with the configured prefix (`OIDC_GROUP_PREFIX`, required at boot) count, login and admin group included; ADR 0017 replaces ADR 0006 with this rule, and ADR 0018 replaces ADR 0001.
1. Products (created on first upload, CI sends product and repo), visibility, service accounts, upload tokens; ADR 0019 and 0020 replace ADR 0005 and 0007.
2. Commits: SBOM and scan upload, shared inventories, evaluation (`vuln,license`), commit page with inventory, findings and both diffs; the next state as risk for products without environments.
3. Images: image-version SBOM and scan with digest and commit; the next state with the latest image versions.
4. Runtime: systems, environments, environment reports with the missing-SBOM/scan answer, assignment, running state, risk per product, environment and system, gaps.
5. Nightly: evaluation of all inventories, lifetimes (ADR 0015), daily counts and trend for products, systems and environments without a product, KEV, alarms for products and systems.
6. CI and cluster, by a parallel agent once the contracts of slices 2–4 stand: `ci/actions` sends product, digest, commit and the ignore file; the `trivy-scan` CronJob in `metawave/server` becomes the nightly reporter (namespace label → product).
7. README, screenshots, and a new English ADR for the domain core of ADR 0003 once its slice lands.
8. Hardening review (ADR 0016), `docs/security.md`.

## Defaults

- The default branch stays inferred (`main`, `master`, first uploaded) with a manager override.
- The reporter runs once a night, before the evaluation.
- The hardening target is set at the review.
