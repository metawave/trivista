# Trivista

Rails 8 / PostgreSQL app that collects Trivy reports and SBOMs from CI, evaluates the SBOMs for vulnerabilities and shows the finding history per project. Vocabulary lives in `CONTEXT.md`, decisions in `docs/adr/`: read the ADR of an area before changing it, and record a decision that departs from an ADR as a new or updated ADR.

## Commands

- Setup: `mise install`, then `mise exec -- pre-commit install`, then start Postgres with `docker run -d --name trivista-postgres -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55432:5432 postgres:18`, and load Trivy's vulnerability DB once with `mise exec -- trivy image --download-db-only` (model tests run `trivy sbom` against it and never update it). SBOM evaluations in development need `mise run trivy:server` beside the app. Development env vars come from `[env]` in `mise.toml`; run commands through `mise exec --` unless mise is activated in the shell.
- Done means `mise exec -- bin/ci` is green: setup, RuboCop, bundler-audit, importmap audit, Brakeman, tests, seeds. Pre-commit hooks cover the same local checks on commit and push; CI also runs `pre-commit run --all-files`.
- Single test: `mise exec -- bin/rails test test/models/upload_test.rb -n /quota/`
- Trivy report and SBOM fixtures: `script/generate_trivy_fixtures` (needs Docker).

## Conventions

- Code and specs move together. The specs are `CONTEXT.md`, `docs/adr/`, `docs/design-system.md` and the README sections on configuration and the upload API. A change to behavior or vocabulary updates code, tests and every affected spec in the same commit, and a spec change brings code and tests along; search the specs for the changed term before committing. `docs/plan.md` is the completed MVP plan and stays as written.
- Security target is OWASP ASVS 5.0 Level 2 (ADR 0010): a change to authentication, sessions, the upload path or deployment checks the affected ASVS chapters, and a deliberate deviation goes into `docs/security.md`.
- Rails built-ins first, above all for security: sessions, CSRF, CSP, cookies, rate limiting, encryption, validations and the like use what Rails ships or generates (for example the session part of `bin/rails generate authentication`) as is, changing only what the app forces. Home-grown security code is hard to maintain and tends to open new holes; where Rails has nothing, keep it minimal, explain in a comment why the framework does not cover it, and test it.
- Test-first. Every security- or data-relevant rule (authorization, allowlist, locks, quota) has a test that turns red when the rule is removed; confirm it by removing the rule once.
- Authorization goes through scopes: `Project.visible_to` / `manageable_by`, nested records through their own `visible_to`. Records outside the scope answer 404.
- Trivy data enters only through the allowlists of `TrivyReport`, `TrivySbom` and `TrivyIgnore` (ADR 0003); logs and error messages carry generic text, file content stays out of them (exception: trivy's FATAL line of a failed SBOM evaluation, docs/security.md).
- Failures surface: explicit status codes and exceptions; DB constraints and counters stay strict instead of being clamped.
- UI and styling (views, CSS, helpers that render markup): follow `docs/design-system.md`.
- A change to UI or behavior that shows on a page also refreshes the README screenshots: run `mise exec -- bin/screenshots`, review `docs/screenshots/` and commit them with the change. A new screen worth showing gets its own capture in `test/system/readme_screenshots_test.rb` and a line in the README section.
- Integration tests sign in with `sign_in(sub:, groups:)` from `test/test_helper.rb` (OmniAuth test mode) and build on `test/fixtures`.

## Gotchas

- Minitest 6 has no `stub`; swap the collaborator explicitly (for example `Rails.cache = ActiveSupport::Cache::NullStore.new`, restored in `ensure`).
- The app refuses to boot without `OIDC_LOGIN_GROUP`, also for `bin/rails runner` and `console`, and in production without `TRIVY_SERVER_URL` and `TRIVY_SERVER_TOKEN`.
- Jobs run in Solid Queue inside Puma on the app's own database connection, so `perform_later` inside a transaction commits or rolls back with it (`ApplicationJob` keeps `enqueue_after_transaction_commit` false); tests use the `:test` adapter, and `production_boot_test.rb` checks the shared connection pool. A Puma that a test spawns inherits `SOLID_QUEUE_IN_PUMA` from mise and starts Solid Queue unless the test unsets it.
- Puma validates `config/recurring.yml` at start: a task whose job class is missing stops Puma.
- Puma enforces the upload body limit before Rails; Rails-level size checks come too late.
- Production assumes TLS (`assume_ssl`); signing in to the production image over plain http fails the CSRF origin check.
- Chart.js is a vendored bundled ESM build (`vendor/javascript/chart.js.js`); `bin/importmap pin chart.js` fetches builds that load chunks by relative path and break.
- Concurrent writes that read state first (tokens, default branch, quota) lock the row with `lock!` / `with_lock` and re-check under the lock.
