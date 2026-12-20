# Findings einmal pro Fingerprint und Project speichern

Geändert durch ADR 0011 (beschlossen, noch nicht umgesetzt): Die Retention läuft über `recurring.yml` statt als CronJob, und der Import einer Auswertung kappt ältere Auswertungen.

Ein Finding wird einmal pro Fingerprint und Project gespeichert; jedes Auftreten in einem Scan ist eine Occurrence. Das vermeidet Redundanz bei unveränderten Cron-Scans und liefert "neu" und "nicht mehr gemeldet" für den Diff ohne Zusatzaufwand. Pro Project, damit Findings nie über Projects mit unterschiedlicher Visibility geteilt werden. Trivys eigener `Fingerprint` ist ungeeignet, weil er `ArtifactID` enthält und sich bei jedem Image-Rebuild ändert.

## Zusammensetzung

| Typ | Fingerprint |
|---|---|
| Vulnerability | `VulnerabilityID` + `PkgName` + `Target`; bei `Class=os-pkgs` statt `Target`: `Class` + `Type` (OS-Familie) |
| Misconfiguration | `ID` + Namespace (`builtin.*` zählt als ein gemeinsamer Namespace, eigene Checks behalten ihren) + `Target` + `CauseMetadata.Resource`, bei leerem `Resource` stattdessen `CauseMetadata.StartLine`; nur `Status=FAIL`. Fehlen beide, fallen Treffer derselben Regel im selben Target bewusst zu einem Finding zusammen. `ID` wird normalisiert (Präfix `AVD-` entfernen, Nummer vierstellig mit Bindestrich, `DS005` → `DS-0005`), weil Trivy das ID-Format geändert hat |
| Secret | `RuleID` + `Target` + `StartLine` |
| License | `Name` + `Target` + (`PkgName` oder `FilePath`) |

Bei OS-Paketen enthält `Target` Image-Tag und OS-Version (`app:1.2.3 (debian 12.4)`) und ist deshalb nicht stabil. Bei Misconfigurations und Secrets aus der Image-Konfiguration ist `Target` der Image-Name samt Tag; es wird wie das Artifact um Tag und Digest gekürzt (ADR 0008), Datei-Targets bleiben unverändert. Bei der Auswertung einer SBOM (ADR 0011) beginnt `Target` von OS-Paketen mit dem Pfad der temporären Datei; er wird wie `ArtifactName` durch den Artifact-Namen ersetzt. `PkgPath` enthält bei Sprachpaketen oft die Version im Dateinamen (`spring-beans-5.3.15.jar`, `activesupport-6.0.2.1.gemspec`) und gehört deshalb ebenfalls nicht in den Fingerprint. Identifizierende Werte werden nie gekürzt; zu lange lehnt der Upload ab (ADR 0003).

Das Finding trägt nur Identität und Beschreibung (`Title`, `Description`, `References`, `PrimaryURL`). Beobachtete Werte hängen an der Occurrence: installierte Version, `PkgPath`, `FixedVersion`, `Status`, Severity und ob eine Ignore-Regel sie unterdrückt, mit deren Begründung (ADR 0011). Sonst erschiene ein Upgrade ohne Fix oder eine Neubewertung als "nicht mehr gemeldet + neu". Eine Occurrence ist eindeutig pro Scan, Artifact, Finding, installierter Version und Fundort (`PkgPath`, bei Licenses `FilePath`); ein Finding kann pro Scan mehrere Occurrences haben (z. B. `lodash@4.17.20` und `lodash@3.10.1` im selben Lockfile) und zählt als ein Finding mit der höchsten Severity seiner nicht ignorierten Occurrences; ist jede ignoriert, zählt es nicht. Ebenso fehlen ignorierte Occurrences in Trends und Top Vulnerabilities, und eine später geänderte Ignore-Regel ändert die Zähler früherer Scans nicht. Im Diff bleibt ein ignoriertes Finding mit seinem Fingerprint, sonst erschiene ein neues Ignore als "nicht mehr gemeldet + neu". Bei Secrets und Misconfigurations ohne `Resource` erscheint eine verschobene Zeile bewusst als "nicht mehr gemeldet + neu".

## Consequences

- Jede Nacht entsteht pro SBOM eines Default Branches eine Auswertung als vollständiger Scan (ADR 0011). Deshalb kappt ihr Import den Bestand: In derselben Transaktion verlieren ältere Auswertungen desselben Branches und Artifacts ausser dem Predecessor ihre Occurrences wie in der Retention, Findings ohne Occurrences fallen weg. Ihre Zähler bleiben für den Trend, der Diff der neuesten bleibt möglich.
- Trivys `Packages` (Inventar) aus Reports werden nicht gespeichert; die Pakete kommen als SBOM über `/api/sboms` (ADR 0011).
- Zähler werden pro Scan vorberechnet und bleiben dauerhaft. Die Retention löscht die Occurrences von Scans, die älter als `RETENTION_DAYS` sind (Default 90, `0` schaltet sie ab), ausser beim neuesten Scan pro Branch und Artifact; Findings ohne Occurrences fallen weg, ihr Fingerprint entsteht beim nächsten Auftreten neu. Der Scan behält seine Zähler und vermerkt den Zeitpunkt (`occurrences_pruned_at`); Trends bleiben vollständig, Detail und Diff alter Scans entfallen. Ein Diff gegen einen Predecessor ohne Details wird nicht angezeigt, sonst wäre alles "neu". Wiederholte Scans desselben Commits (Cron) erzeugen jeweils eigene Occurrences; ohne Retention würde die Quote (ADR 0004) stetig wachsen. Die Retention läuft als `bin/rails trivista:retention` (nächtlich, z. B. als Kubernetes-CronJob mit dem App-Image); ein Job-Backend ist dafür nicht nötig (ADR 0001).
