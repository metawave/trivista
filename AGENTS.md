# Trivista

Rails 8 / PostgreSQL app that shows the risk of each product across its source, images and environments, and how it moves over time. Vocabulary lives in `CONTEXT.md`, decisions in `docs/adr/`: read the ADR of an area before changing it, and record a decision that departs from an ADR as a new or updated ADR.

Trivista is being rebuilt slice by slice along `docs/rebuild-plan.md` (ADR 0012). The previous version is in the history up to commit `ab41534` (`git show ab41534:<path>`): carry over behaviour from it, not structure.

## Commands

- Setup: `mise install`, then `mise exec -- pre-commit install`, then start Postgres with `docker run -d --name trivista-postgres -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55432:5432 postgres:18`. Development env vars come from `[env]` in `mise.toml`; run commands through `mise exec --` unless mise is activated in the shell.
- Done means `mise exec -- bin/ci` is green once slice 0 has brought it back, together with the RuboCop, Brakeman and bundler-audit hooks; until then `mise exec -- pre-commit run --all-files`.

## Conventions

- Code and specs move together. The specs are `CONTEXT.md`, `docs/adr/` and `docs/design-system.md`, and the README sections on configuration and the upload API once they return. A change to behavior or vocabulary updates code, tests and every affected spec in the same commit, and a spec change brings code and tests along; search the specs for the changed term before committing. Specs are written in English.
- Rails way first (ADR 0016): sessions, CSRF, CSP, cookies, encryption, validations, jobs and the like use what Rails ships or generates (for example the session part of `bin/rails generate authentication`) as is, changing only what the app forces. Where Rails has nothing, keep the code minimal, explain in a comment why the framework does not cover it, and test it. Security beyond Rails waits for the hardening step at the end of the rebuild, which records it in `docs/security.md`.
- Test-first. Every rule that guards data (authorization, data minimization, data lifetime) has a test that turns red when the rule is removed; confirm it by removing the rule once.
- Failures surface: explicit status codes and exceptions; DB constraints and counters stay strict instead of being clamped.
- UI and styling (views, CSS, helpers that render markup): follow `docs/design-system.md`.

## Gotchas

- Minitest 6 has no `stub`; swap the collaborator explicitly (for example `Rails.cache = ActiveSupport::Cache::NullStore.new`, restored in `ensure`).
- Puma validates `config/recurring.yml` at start: a task whose job class is missing stops Puma.
- Puma enforces the upload body limit before Rails; Rails-level size checks come too late.
- Production assumes TLS (`assume_ssl`); signing in to the production image over plain http fails the CSRF origin check.
- Chart.js is a vendored bundled ESM build (`vendor/javascript/chart.js.js`); `bin/importmap pin chart.js` fetches builds that load chunks by relative path and break.
- Concurrent writes that read state first (tokens, default branch) lock the row with `lock!` / `with_lock` and re-check under the lock.
