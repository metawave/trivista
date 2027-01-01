# Trivista

Rails 8 / PostgreSQL app that shows the risk of each product across its source, images and environments, and how it moves over time. Vocabulary lives in `CONTEXT.md`, decisions in `docs/adr/`: read the ADR of an area before changing it, and record a decision that departs from an ADR as a new or updated ADR.

Trivista was rebuilt slice by slice along `docs/rebuild-plan.md` (ADR 0012). The previous version is in the history up to commit `ab41534` (`git show ab41534:<path>`): carry over behaviour from it, not structure.

## Commands

- Setup: `mise install`, then `mise exec -- pre-commit install`, then start Postgres with `docker run -d --name trivista-postgres -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55432:5432 postgres:18` and load Trivy's vulnerability database once with `mise exec -- trivy image --download-db-only`. Development env vars come from `[env]` in `mise.toml`; run commands through `mise exec --` unless mise is activated in the shell. Signing in locally needs `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` of the development client in `mise.local.toml`; `mise exec -- bin/dev` starts the app.
- Done means `mise exec -- bin/ci` (setup, RuboCop, audits, Brakeman, tests, seeds) and `mise exec -- pre-commit run --all-files` are green.
- Reporter: `reporter/` holds the reporter, its tests and its image (ADR 0022); `bin/ci` runs the tests, `docker build -t trivista-reporter reporter` builds the image.
- Screenshots: `mise exec -- bin/screenshots` renders the README screenshots in `docs/screenshots` from demo data, outside `bin/ci`; it needs Chrome and network, and its first run scans the demo images into `tmp/screenshots`. Run it after changing a page they show.

## Conventions

- Code and specs move together. The specs are `CONTEXT.md`, `docs/adr/`, `docs/design-system.md` and `docs/security.md`, and the README sections on configuration, the reporter and the upload API. A change to behavior or vocabulary updates code, tests and every affected spec in the same commit, and a spec change brings code and tests along; search the specs for the changed term before committing. Specs are written in English.
- Rails way first (ADR 0016): sessions, CSRF, CSP, cookies, encryption, validations, jobs and the like use what Rails ships or generates (for example the session part of `bin/rails generate authentication`) as is, changing only what the app forces. Where Rails has nothing, keep the code minimal, explain in a comment why the framework does not cover it, and test it. Security beyond Rails follows the target in `docs/security.md` (ASVS 5.0 Level 1 with chosen Level 2 requirements): a change in one of its areas updates its row, and a new risk accepted goes into its table with the reason.
- Test-first. Every rule that guards data (authorization, data minimization, data lifetime) has a test that turns red when the rule is removed; confirm it by removing the rule once.
- Failures surface: explicit status codes and exceptions; DB constraints and counters stay strict instead of being clamped.
- UI and styling (views, CSS, helpers that render markup): follow `docs/design-system.md`.

## Gotchas

- The app does not boot without `OIDC_GROUP_PREFIX` and an `OIDC_LOGIN_GROUP` that starts with it (ADR 0017), tests included; `mise.toml` sets both for development and tests, the CI workflow for CI.
- Minitest 6 has no `stub`; swap the collaborator explicitly (for example `Rails.cache = ActiveSupport::Cache::NullStore.new`, restored in `ensure`).
- Jobs run in Solid Queue inside Puma on the app's database connection, so `perform_later` inside a transaction commits or rolls back with it (ADR 0018); `ApplicationJob` keeps `enqueue_after_transaction_commit` false.
- Puma validates `config/recurring.yml` at start: a task whose job class is missing stops Puma.
- Puma enforces the request body limit (`http_content_length_limit` in `config/puma.rb`) before Rails; Rails-level size checks come too late.
- Production assumes TLS (`assume_ssl`); signing in to the production image over plain http fails the CSRF origin check.
- Concurrent writes that read state first (tokens, the commits of a repo) lock the row with `lock!` / `with_lock` and re-check under the lock. The default branch is inferred on read, so no upload writes it.
- In development and tests the evaluation runs `trivy sbom` with `--skip-db-update` (`config.x.trivy.skip_db_update`) against the database in Trivy's cache; without it they fail, and nothing there updates it. Production lets Trivy update it during evaluations (ADR 0013). Run trivy in an empty directory, so that no `trivy.yaml` or `.trivyignore` applies.
- Trivy fixtures come from `script/generate_trivy_fixtures` (needs network for the images); they contain fake secrets, which `.gitleaks.toml` and the private-key hook allow there only.
- The reporter uses Ruby's standard library only and runs without Rails (ADR 0022): nothing from ActiveSupport or a gem in `reporter/`. Trivy is pinned in `mise.toml`, `Dockerfile` and `reporter/Dockerfile`; Renovate bumps them together.
- An upload keeps projections, never the uploaded file (ADR 0021): a new field from an SBOM, report or ignore file needs a check whether it can carry secrets.
