# Upload und Import synchron in einem Request

Geändert durch ADR 0011 (beschlossen, noch nicht umgesetzt): Ein SBOM-Upload reiht die Auswertung ein, deren Import denselben Mutex nutzt.

Der teure Teil eines Uploads, das Parsen des Trivy-Reports und das Lesen der Allowlist-Felder (ADR 0003), muss ohnehin synchron im Request laufen, damit unbereinigte Daten nie gespeichert werden. Danach bleiben nur Inserts der reduzierten Findings. Deshalb importiert der Request auch: Scan, Findings, Occurrences und Zähler werden in einer Transaktion geschrieben (`insert_all`/`upsert_all`). Die CI erhält Erfolg oder Fehler direkt in der Antwort.

## Request

1. Request-Body über dem Limit (Default 50 MB, konfigurierbar): `413` durch Pumas `http_content_length_limit`, bevor der Body vollständig gelesen ist, auch bei chunked Requests. Puma liest den Body vor jeder App-Logik in ein Tempfile; Prüfungen in Rails kämen zu spät. Die Durchsetzung bei chunked Requests ist Puma-versionsabhängig; die Puma-Version wird gepinnt und das Verhalten per Test abgesichert.
2. Upload Token prüfen (nicht abgelaufen, nicht widerrufen), sonst `401` mit `WWW-Authenticate`. Die Prüfung läuft als Rack-Middleware vor `Rack::MethodOverride`, das POST-Bodies sonst schon vor jedem Controller in Tempfiles parst, und gilt für alle Pfade unter `/api/`, damit Varianten wie `/api/scans.json` sie nicht umgehen; anonyme Uploads füllen so kein `/tmp`.
3. Mehr als 120 Uploads pro Stunde und Token, `/api/scans` und `/api/sboms` zusammen (Rails `rate_limit` mit gemeinsamem `scope`, konfigurierbar): `429`. Ist der Cache nicht erreichbar, lässt `rate_limit` durch; das ist eine Abweichung in `docs/security.md` (ADR 0010, ADR 0011).
4. Kein `multipart/form-data`: `415`. Der Trivy-Report kommt als Dateipart und landet als Tempfile statt als Params im Speicher.
5. Dateipart fehlt, ungültiges JSON, Pflichtfelder `project`, `repo`, `branch`, `commit` fehlen, sind keine Strings, länger als erlaubt (Namen 255, `commit` 64, `tag` 255 Zeichen) oder enthalten Steuerzeichen, ungültiger `trigger`, oder Report-Werte ausserhalb der Datenbankbereiche (Zahlen ab 2^31, Jahre vor 1970 oder nach 9999, NUL-Bytes): `400`. Die Felder werden nicht aus Trivys `Metadata` abgeleitet.
6. `trivy k8s`-Report (Top-Level-Key `ClusterName`), `SchemaVersion` ungleich 2, `ArtifactType` `cyclonedx` (solche Scans entstehen nur aus der Auswertung hochgeladener SBOMs, ADR 0011), mehr als 5 Mio. Arrays, Objekte und Kommas (das begrenzt den Speicher des Parsers schon vor dem Parsen; echte Reports haben ein solches Zeichen auf 35 bis 60 Bytes), mehr Findings als `MAX_FINDINGS_PER_REPORT` oder ein identifizierender Wert über 1000 Zeichen (ADR 0003): `422` mit Meldung.
7. Allowlist-Felder lesen (ADR 0003) und in einer Transaktion importieren; unmittelbar davor wird das Token erneut geprüft, weil es während des Wartens auf den Import widerrufen worden sein kann (`401`): `201` mit `Location` auf den Scan. Die Transaktion sperrt den Owner, zählt seine gespeicherten Occurrences und prüft die Quote: Würden sie zusammen mit denen des Reports die Quote überschreiten (Default 5 Mio., konfigurierbar), wird nichts gespeichert und die Antwort ist `507`. Gezählt wird bei jedem Upload statt über einen mitgeführten Zähler, den sonst jedes Löschen pflegen müsste (ADR 0011); gemessen 0,6 s bei 5 Mio. Occurrences. Retention und Löschen sperren den Owner ebenfalls, damit sie keine Findings entfernen, die ein laufender Import gerade wiederverwendet. Die Postgres-Instanz ist geteilt; eine volle Disk träfe alle Owner. Auswege sind die Retention (ADR 0002) und das Löschen von Scans (ADR 0007). Fehlendes oder leeres `Results` ist ein gültiger Scan ohne Findings. Scheitert der Import, wird nichts gespeichert und die Antwort nennt den Fehler; kein Fehler verschwindet still.

`POST /api/sboms` (ADR 0011) durchläuft dieselben Schritte mit den Dateiparts `sbom` und `ignore` statt des Reports. Statt zu importieren, überschreibt er die SBOM des Branches und Artifacts unter demselben Owner-Lock, prüft dort die Quote und das SBOM-Limit und antwortet mit `202`.

## Branch bei Tag- und PR-Scans

`branch` ist immer ein Branch. Ein Tag-Scan gehört per Konvention zum Default Branch, weil ein Git-Tag keinem Branch gehört und keine CI den Ursprungs-Branch liefert; die CI schickt dafür z. B. `CI_DEFAULT_BRANCH` (GitLab) oder `github.event.repository.default_branch` (GitHub), der Tag steht in `tag`. Ein PR-Scan gehört zum Source-Branch. Die README zeigt die passenden Variablen für GitLab, GitHub, Bamboo und Woodpecker.

## Considered Options

- Eigener Zähler im Rails-Cache, der bei nicht erreichbarem Cache mit `503` abbricht: durch Rails `rate_limit` ersetzt (ADR 0010, ADR 0011).
- Asynchroner Import per Solid Queue: verworfen. Er brachte transaktionales Enqueue, einen `pending`-Status samt Limit, einen Status-Endpoint für die CI und hängende Scans bei Worker-Abstürzen mit sich, für einen Arbeitsschritt, der nur noch aus Inserts besteht.

## Consequences

- Parsen und Import belegen einen Puma-Thread für die Dauer des Requests und brauchen ein Vielfaches der Report-Größe an Speicher. Gemessen mit einem echten 49,6-MB-Report (`node:18-bullseye`, 11.210 Vulnerabilities): 4 Sekunden, Spitze rund 450 MB. Deshalb parst und importiert pro Prozess immer nur ein Upload gleichzeitig, Report oder SBOM (`ImportLock`); weitere warten. Dauert der Import über etwa 10 Sekunden, wird Asynchronität neu bewertet; reicht der Speicher nicht, wird das Upload-Limit gesenkt, als letzte Stufe ein Streaming-Parser eingeführt. Die README empfiehlt `--list-all-pkgs=false`.
- Ingress bzw. Gateway vor Trivista müssen Request-Bodies bis zum Upload-Limit und die Request-Dauer zulassen, sollen das Limit zusätzlich selbst durchsetzen und Uploads pro IP rate- und connection-limitieren, weil Puma auch unauthentifizierte Bodies vor der Token-Prüfung puffert.
- Der Pod braucht ein `ephemeral-storage`-Limit für die Tempfiles.
