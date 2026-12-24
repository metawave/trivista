# Rebuild plan

Trivista is rebuilt from scratch (ADR 0012). The old instance, its database and its code were removed first; the previous version is in the history up to commit `ab41534` and serves as reference for behaviour worth carrying over, not for structure.

All slices are done.

## Approach

- Build on `main` with short-lived branches and PRs, starting from a fresh `rails new` (Postgres, Hotwire, Solid Queue, Solid Cache), so the generator defaults of ADR 0016 replace the old config.
- Bring back the operational shell: Dockerfile, `bin/ci`, CI workflows, design system (`docs/design-system.md`), Trivy fixtures.
- The deployment returns to `metawave/server` (`apps/trivista`, database `ensure: present`) once slices 0–2 are worth running, without the `trivy-server` deployment: the app pod gets a volume for the vulnerability database and egress to its source; the suspended `trivy-scan` CronJob still speaks the old upload contract and resumes only as the reporter in slice 6. Until then every Trivista upload from CI fails; that is accepted.
- One agent per slice in sequence; Grok reviews each slice before merge. Each slice: API + model + page + tests, `bin/ci` green, specs updated.

## Carried over (rewritten the Rails way)

- OIDC sign-in, DB sessions, users, groups, owners, visibility, upload tokens.
- SBOM and ignore-file projections, the misconfiguration and secret part of the report parser, the trivy call of the evaluation (now the CLI without server, ADR 0013), KEV download, alarm mail.

## Slices

0. Skeleton: sign-in, sessions, admin users, design shell, image build. Only OIDC groups with the configured prefix (`OIDC_GROUP_PREFIX`, required at boot) count, login and admin group included; ADR 0017 replaces ADR 0006 with this rule, and ADR 0018 replaces ADR 0001.
1. Products (created on first upload, CI sends product and repo), visibility, upload tokens; ADR 0019 and 0020 replace ADR 0005 and 0007.
2. Commits: SBOM and scan upload, shared inventories, evaluation (`vuln,license`), commit page with inventory, findings and both diffs; the next state as risk for products without environments. ADR 0021 replaces ADR 0003 with its data minimization.

2b. Design: Ledger becomes the design system (`docs/design-system.md`): tokens for light and dark mode with the contrast check, the theme cookie, header and account menu, stacked rows on phones, the verdict sentences of the commit and the product page, every page of slices 0–2 converted, `/design` with the patterns of later slices. Ledger's other needs from the model come with the slices below; the fixed version per vulnerability (`findings.fixed_version`, "fixable") and the evaluated-at per inventory (`evaluations.evaluated_at`, "Not evaluated") are already there.

3. Images: image-version SBOM and scan with digest and commit (`POST /api/image_versions`); the next state with, of each image, the image version uploaded last of those built from a default branch or a Git Tag, a package in both the source and the image inventory of the same commit counted once. The base OS of each image version and its upgrade come from the operating-system component its inventory already keeps. Third-party images join the next state as they run, with slice 4.
4. Runtime: systems, environments, environment reports with the missing-SBOM/scan answer (`POST /api/environment_reports`), assignment, running state, risk per product, environment and system, gaps. Third-party images that a reporter uploads without a product belong to the owner of its token; a reported digest finds its image version among the images of the environment's product first, then among those, and within each a digest is one image version (ADR 0014). An environment keeps its latest report as the digests it lists, so uploads and assignments after it count at once; image versions keep when a report last found them running, for inactive images (period per product, 30 days). Systems have the visibility of products; an environment is visible with its system or its product, and what runs in it with it (ADR 0019).
5. Nightly, in two parts:

5a. The nightly run (`config/recurring.yml`, 2:00 UTC): lifetimes (ADR 0015) first, with the period per system for environments without a product, then the evaluation of every inventory that stays, one at a time; the run finishes behind its evaluations and records when and the date of the vulnerability database. A failed evaluation is stored and stays "Not evaluated"; one that failed in the last nightly run and the one before becomes the gap "Evaluation failing". The header shows the freshness: the latest nightly evaluation and the date of the vulnerability database, a gap before the first run and once the latest is more than a day old.

5b. Daily counts and trend for products, systems and environments without a product, KEV, alarms for products and systems, after the nightly run's evaluations (`NightlyRun#finish!`). For Ledger: the date a CRITICAL or KEV finding entered a risk, recorded by the alarm de-duplication also without an alarm address ("New since yesterday" on the Overview); daily counts of both the running and the next state per product, for the dashed next-state line (updates ADR 0014, which stored one state per day); the date of the KEV catalog beside that of the vulnerability database in the header; the Overview's verdict, trend and "Next deploy" column; running against next computed once per change of what a risk is computed from, as after every evaluation, and cached. The KEV catalog comes from NVD in the nightly run before the evaluations; the evaluation of an upload lets the products and systems of its owner alarm, the nightly run all of them once its evaluations are through; production sends alarms over SMTP with required STARTTLS (`SMTP_*`, `MAIL_FROM`).
5c. Upload tokens belong to an owner themselves, with a description that uploads and environment reports keep as text; one page lists, creates and revokes them (ADR 0020).
6. CI and cluster, by a parallel agent once the contracts of slices 2–4 stand: `ci/actions` sends product, digest, commit and the ignore file, for an image version with the branch or Git Tag it was built from; the `trivy-scan` CronJob in `metawave/server` becomes the nightly reporter (namespace label → product).
7. README and screenshots: `bin/screenshots` renders them from demo data under invented names, uploaded through the upload API: the commits with the Trivy fixtures of the tests, the images with scans of old public images.
8. Hardening review (ADR 0016), `docs/security.md`.

## Defaults

- The default branch stays inferred (`main`, `master`, first uploaded) with a manager override; image uploads can name `main` or `master` before a commit lands there, the first uploaded branch is that of a commit.
- The reporter runs once a night, before the evaluation.
- The hardening target is ASVS 5.0 Level 1 with the Level 2 requirements listed in `docs/security.md`, set at the review.
