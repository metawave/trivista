# Rails 8 on PostgreSQL, one database

Trivista is a Rails 8 app (Hotwire, Solid Cache, Solid Queue) on PostgreSQL, shipped as one Docker image for Kubernetes. Rails, because the developer knows it well and it brings an ORM and, through OmniAuth, OIDC; Go was considered but brings no compelling advantage here. PostgreSQL, because it already runs in the target environment and allows rolling updates with several replicas, where SQLite would mean one pod with a ReadWriteOnce volume.

One database per environment. Solid Cache and Solid Queue live in the app's database. Solid Queue runs inside Puma through its plugin (`SOLID_QUEUE_IN_PUMA`, set in the image and in `mise.toml`) in async mode, as threads of the Puma process with one worker thread, without a process or pod of its own, and writes through the app's connection: a job enqueued inside a transaction commits or rolls back with it. `ApplicationJob` keeps `enqueue_after_transaction_commit` false, so a changed Rails default cannot move the enqueue after the commit. Action Cable and Solid Cable are left out: nothing is broadcast.

## Considered Options

- Separate databases for Solid Cache and Solid Queue, as `rails new` sets them up: rejected. It needs three databases in CNPG, and the enqueue leaves the app's transaction: the job is stored even if the transaction rolls back, or, enqueued after the commit, it is lost if the process dies in between.

## Consequences

- Supersedes ADR 0001.
- Production needs one database (`DATABASE_URL`). Each replica's pool holds the Puma threads plus up to ten for Solid Queue's threads, which count against `max_connections`; connections open on demand.
- The tables of Solid Cache and Solid Queue come as migrations in `db/migrate` instead of the separate schema files their installers generate.
- During a rolling update two workers run for a short time; Solid Queue hands no job out twice.
