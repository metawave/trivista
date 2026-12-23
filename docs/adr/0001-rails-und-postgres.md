# Rails 8 mit Postgres als Stack

Gilt auch für den Neubau (ADR 0012), bis ein englisches ADR es ersetzt; die Verweise auf ADR 0004 und 0011 betreffen das entfernte System.

Trivista ist eine Rails-8-App (Hotwire, Chart.js, Solid Cache, Solid Queue) auf Postgres, ausgeliefert als ein Docker-Image für Kubernetes. Rails, weil der Entwickler es beherrscht und OIDC und ORM mitbringt; Go wurde erwogen, bringt hier aber keinen zwingenden Vorteil. Postgres, weil es in der Betriebsumgebung bereits existiert und Rolling Updates mit mehreren Replicas erlaubt (SQLite hieße ein Pod mit RWO-PVC).

Eine einzige DB pro Umgebung. Solid Cache liegt in der primary-DB und dient als `cache_store`, den `rate_limit` (ADR 0004) braucht. Solid Queue liegt ebenfalls dort und führt die Auswertung der SBOMs, den Mail-Alarm und die nächtlichen Aufgaben aus `config/recurring.yml` aus (ADR 0011). Es läuft im `async`-Modus als Threads im Puma-Prozess mit einem Worker-Thread, ohne eigenen Prozess oder Pod, und nutzt die Verbindung der App, sodass ein Job mit der Transaktion festgeschrieben oder verworfen wird, in der er eingereiht wurde. Solid Cable entfällt, weil es keinen Anwendungsfall für Broadcasts gibt.

## Considered Options

- Rails-8-Standard mit eigenen DBs für queue, cache und cable: verworfen. Eine eigene Queue-DB bräuchte eine zweite Verbindung, und das Einreihen liefe nicht mehr in der Transaktion des Uploads; Broadcasts gibt es keine.

## Consequences

- Der DB-User braucht kein `CREATEDB`, wenn die DB vorab existiert.
- DB-Connections pro Replica (Puma-Threads plus bis zu zehn für die Threads von Solid Queue) zählen gegen `max_connections`; Verbindungen öffnen erst bei Bedarf.
- Die App läuft mit einem Puma-Prozess pro Pod (ADR 0011). Während eines Rolling Updates laufen kurz zwei Worker; Solid Queue vergibt keinen Job doppelt.
