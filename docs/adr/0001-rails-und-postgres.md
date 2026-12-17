# Rails 8 mit Postgres als Stack

Trivista ist eine Rails-8-App (Hotwire, Chart.js, Solid Cache) auf Postgres, ausgeliefert als ein Docker-Image für Kubernetes. Rails, weil der Entwickler es beherrscht und OIDC und ORM mitbringt; Go wurde erwogen, bringt hier aber keinen zwingenden Vorteil. Postgres, weil es in der Betriebsumgebung bereits existiert und Rolling Updates mit mehreren Replicas erlaubt (SQLite hieße ein Pod mit RWO-PVC).

Eine einzige DB pro Umgebung. Solid Cache liegt in der primary-DB und dient als `cache_store`, den `rate_limit` (ADR 0004) braucht. Solid Queue und Solid Cable entfallen, weil der Import synchron läuft (ADR 0004) und es keinen Anwendungsfall für Broadcasts gibt.

## Considered Options

- Rails-8-Standard mit eigenen DBs für queue, cache und cable: verworfen, ohne Hintergrund-Jobs und Broadcasts ohne Nutzen.

## Consequences

- Der DB-User braucht kein `CREATEDB`, wenn die DB vorab existiert.
- DB-Connections pro Replica (Puma-Threads) zählen gegen `max_connections`.

## SBOM-Auswertung (ADR 0011)

Für die SBOM-Auswertung kommt Solid Queue dazu; es läuft mit `SOLID_QUEUE_IN_PUMA=true` und `solid_queue_mode :async` als Threads in Puma und legt seine Tabellen in der primary-DB ab (ADR 0011), nicht in der eigenen Queue-DB des Rails-8-Standards. So bleibt es bei einer DB pro Umgebung wie bei Solid Cache, und das Speichern der SBOM und das Enqueue können in einer Transaktion laufen. DB-Connections pro Replica zählen dann Puma-Threads, Solid-Queue-Threads und deren Dispatcher- und Scheduler-Threads gegen `max_connections`. Im `async`-Modus holen diese Threads ihre Verbindungen aus demselben Active-Record-Pool wie die Puma-Threads; der Pool pro Prozess (`max_connections` in `config/database.yml`) muss deshalb Puma-Threads, Worker-Threads und einige Verbindungen für Dispatcher, Scheduler und Heartbeat umfassen, sonst warten Requests oder Jobs bis zum `ActiveRecord::ConnectionTimeoutError`. Die Worker-Threads in `config/queue.yml` werden nicht über den generierten Wert hinaus erhöht: Der generierte Worker hat `threads: 3`, bis zu drei parallele `trivy`-Clients sind akzeptiert (ADR 0011).
