# Upload, Prüfung und Speicherung synchron in einem Request

Der teure Teil eines Uploads, das Parsen des Trivy-Reports und das Lesen der Allowlist-Felder (ADR 0003), muss ohnehin synchron im Request laufen, damit unbereinigte Daten nie gespeichert werden. Danach bleiben nur Inserts der reduzierten Findings. Deshalb importiert der Request auch: Scan, Findings, Occurrences und Zähler werden in einer Transaktion geschrieben (`insert_all`/`upsert_all`). Die CI erhält Erfolg oder Fehler direkt in der Antwort.

Dasselbe gilt für SBOM-Uploads (`POST /api/sboms`, ADR 0011): Prüfung, Kanonisierung und Speicherung laufen synchron im Request. Nur die Bewertung mit `trivy sbom` läuft danach asynchron über Solid Queue, und die Antwort ist `202 Accepted` statt `201`.

## Request

1. Request-Body über dem Limit (Default 50 MB, konfigurierbar): `413` durch Pumas `http_content_length_limit`, bevor der Body vollständig gelesen ist, auch bei chunked Requests. Puma liest den Body vor jeder App-Logik in ein Tempfile; Prüfungen in Rails kämen zu spät. Die Durchsetzung bei chunked Requests ist Puma-versionsabhängig; die Puma-Version wird gepinnt und das Verhalten per Test abgesichert.
2. Upload Token prüfen (nicht abgelaufen, nicht widerrufen), sonst `401` mit `WWW-Authenticate`. Die Prüfung läuft als Rack-Middleware vor `Rack::MethodOverride`, das POST-Bodies sonst schon vor jedem Controller in Tempfiles parst, und gilt für alle Pfade unter `/api/`, damit Varianten wie `/api/scans.json` sie nicht umgehen; anonyme Uploads füllen so kein `/tmp`.
3. Mehr als 60 Uploads pro Stunde pro Token (Zähler im Rails-Cache, konfigurierbar; nicht Rails `rate_limit`, das bei nicht erreichbarem Cache durchlässt): `429`. Das Limit gilt näherungsweise; parallele erste Requests können es knapp überschreiten. Ist der Cache nicht erreichbar, bricht der Upload mit `503` ab, statt ungebremst durchzulassen.
4. Kein `multipart/form-data`: `415`. Der Trivy-Report kommt als Dateipart und landet als Tempfile statt als Params im Speicher.
5. Dateipart fehlt, ungültiges JSON, Pflichtfelder `project`, `repo`, `branch`, `commit` fehlen, sind keine Strings, länger als erlaubt (Namen 255, `commit` 64, `tag` 255 Zeichen) oder enthalten Steuerzeichen, ungültiger `trigger`, oder Report-Werte ausserhalb der Datenbankbereiche (Zahlen ab 2^31, Jahre vor 1970 oder nach 9999, NUL-Bytes): `400`. Die Felder werden nicht aus Trivys `Metadata` abgeleitet.
6. `trivy k8s`-Report (Top-Level-Key `ClusterName`), `SchemaVersion` ungleich 2, mehr als 5 Mio. Arrays, Objekte und Kommas (das begrenzt den Speicher des Parsers schon vor dem Parsen; echte Reports haben ein solches Zeichen auf 35 bis 60 Bytes), mehr Findings als `MAX_FINDINGS_PER_REPORT` oder ein identifizierender Wert über 1000 Zeichen (ADR 0003): `422` mit Meldung.
7. Allowlist-Felder lesen (ADR 0003) und in einer Transaktion importieren; unmittelbar davor wird das Token erneut geprüft, weil es während des Wartens auf den Import widerrufen worden sein kann (`401`): `201` mit `Location` auf den Scan. Die Transaktion sperrt den Owner und prüft die Quote: Würden die Occurrences des Owners die Quote überschreiten (Default 5 Mio., konfigurierbar), wird nichts gespeichert und die Antwort ist `507`. Die Postgres-Instanz ist geteilt; eine volle Disk träfe alle Owner. Auswege sind die Retention (ADR 0002) und das Löschen von Scans (ADR 0007). Fehlendes oder leeres `Results` ist ein gültiger Scan ohne Findings. Scheitert der Import, wird nichts gespeichert und die Antwort nennt den Fehler; kein Fehler verschwindet still.

## Branch bei Tag- und PR-Scans

`branch` ist immer ein Branch. Ein Tag-Scan gehört per Konvention zum Default Branch, weil ein Git-Tag keinem Branch gehört und keine CI den Ursprungs-Branch liefert; die CI schickt dafür z. B. `CI_DEFAULT_BRANCH` (GitLab) oder `github.event.repository.default_branch` (GitHub), der Tag steht in `tag`. Ein PR-Scan gehört zum Source-Branch. Die README zeigt die passenden Variablen für GitLab, GitHub, Bamboo und Woodpecker.

## Considered Options

- Asynchroner Import per Solid Queue: verworfen. Er brachte transaktionales Enqueue, einen `pending`-Status samt Limit, einen Status-Endpoint für die CI und hängende Scans bei Worker-Abstürzen mit sich, für einen Arbeitsschritt, der nur noch aus Inserts besteht.

## Consequences

- Parsen und Import belegen einen Puma-Thread für die Dauer des Requests und brauchen ein Vielfaches der Report-Größe an Speicher. Gemessen mit einem echten 49,6-MB-Report (`node:18-bullseye`, 11.210 Vulnerabilities): 4 Sekunden, Spitze rund 450 MB. Deshalb parst und importiert pro Prozess immer nur ein Upload gleichzeitig; weitere warten. Dauert der Import über etwa 10 Sekunden, wird Asynchronität neu bewertet; reicht der Speicher nicht, wird das Upload-Limit gesenkt, als letzte Stufe ein Streaming-Parser eingeführt. Die README empfiehlt `--list-all-pkgs=false`.
- Ingress bzw. Gateway vor Trivista müssen Request-Bodies bis zum Upload-Limit und die Request-Dauer zulassen, sollen das Limit zusätzlich selbst durchsetzen und Uploads pro IP rate- und connection-limitieren, weil Puma auch unauthentifizierte Bodies vor der Token-Prüfung puffert.
- Der Pod braucht ein `ephemeral-storage`-Limit für die Tempfiles.

## SBOM-Auswertung (ADR 0011)

Mit ADR 0011 stellt Schritt 3 auf Rails `rate_limit` um: `rate_limit to: …, within: 1.hour, by: -> { @upload_token.id }, scope: "uploads"` in den Controllern von `/api/scans` und `/api/sboms` ergibt denselben Cache-Key pro Upload-Token, das Limit steigt auf 120 Uploads pro Stunde. Der eigene Zähler `enforce_rate_limit` und der `503`-Pfad entfallen. Der Grund dafür, `rate_limit` nicht zu nutzen, trägt nicht: Solid Cache liegt in der primary-DB (ADR 0001), und ohne DB scheitert der Upload ohnehin. Der Test, der rot wird, wenn die Regel fehlt, bleibt. Außerdem legt die Middleware aus Schritt 2 das gefundene Upload Token in `env` ab, und der Controller liest es von dort, statt es erneut nachzuschlagen.

## SBOM-Uploads (ADR 0011)

Für `POST /api/sboms` gelten die Schritte 1 bis 4 ebenso: Body-Limit, Token-Prüfung vor dem Parsen, Rate-Limit und `multipart/form-data`. Statt des Reports kommt die SBOM als Dateipart. Vor dem Parsen gilt außerdem das Strukturbudget aus Schritt 6 (`MAX_JSON_NODES`). Danach prüft der Request die Upload-Felder, den Erzeuger, die Eingabelimits der SBOM und die Quote, erzeugt die kanonische SBOM (ADR 0011) und speichert sie als neue SBOM. `/api/scans` und `/api/sboms` teilen sich das Rate-Limit-Kontingent pro Upload-Token. Weil pro Artifact künftig zwei Uploads anfallen und `TRIVISTA_TOKEN` in `ci/actions` ein Org-Secret ist, hebt der Umsetzungs-PR den Default von `UPLOAD_RATE_LIMIT_PER_HOUR` von 60 auf 120 an. Die Quote zählt neben Occurrences auch die Komponenten gespeicherter SBOM-Payloads.
