# Rails 8 on PostgreSQL, set up as generated

Trivista is a Rails 8 app (Hotwire, Solid Cache, Solid Queue) on PostgreSQL, shipped as one Docker image for Kubernetes. Rails, because the developer knows it well and it brings an ORM and, through OmniAuth, OIDC; Go was considered but brings no compelling advantage here. PostgreSQL, because it already runs in the target environment and allows rolling updates with several replicas, where SQLite would mean one pod with a ReadWriteOnce volume.

Databases and jobs stay as `rails new` sets them up (ADR 0016). In production Solid Cache and Solid Queue each have their own database beside the primary one; development and test use one database, with the in-memory cache and Active Job's async adapter in development. Solid Queue runs inside the Puma process through its plugin (`SOLID_QUEUE_IN_PUMA`, set in the image), without a pod of its own. Action Cable and Solid Cable are left out: nothing is broadcast.

## Considered Options

- One database with Solid Queue on the app's connection pool and async mode, so that a job commits or rolls back with the transaction that enqueued it (ADR 0001): rejected. It changed the generated setup for a rule of our own.

## Consequences

- Supersedes ADR 0001.
- Production needs three databases, given by `DATABASE_URL`, `CACHE_DATABASE_URL` and `QUEUE_DATABASE_URL`. `db:prepare` at container start creates them if the database user may, otherwise they have to exist.
- Enqueuing takes no part in the app's transactions: a job enqueued inside one is stored at once, even if the transaction rolls back, and can run before it commits. Where that matters, Active Job's `enqueue_after_transaction_commit` defers the enqueue to the commit.
