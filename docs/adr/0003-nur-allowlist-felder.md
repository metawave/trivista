# Nur Allowlist-Felder speichern, kein Roh-JSON

Im Neubau bleibt nur die Datenminimierung (ADR 0013, 0016), bis ein englisches ADR dieses ersetzt; die Details beschreiben das entfernte System.

Trivy-Reports können Secrets an vielen Stellen im Klartext enthalten: in den Kontextzeilen von Secret-Findings (`Code`, Trivy maskiert nur den Regeltreffer), in Image-Konfiguration und Build-Befehlen (`ImageConfig`, `Layer.CreatedBy`), in Code-Vorschauen und Rego-Traces von Misconfigurations (`CauseMetadata.Code`, `RenderedCause`, `Traces`) und in Repo-URLs mit Zugangsdaten. Dasselbe gilt für SBOMs (`repository_url` in PURLs) und Ignore-Dateien (ADR 0011). Deshalb liest der Upload-Request aus dem Trivy-Report ausschließlich die Felder einer Allowlist und speichert sie in Spalten von Scan, Finding und Occurrence; aus SBOM und Ignore-Datei speichert er nur die Projektion auf ihre Allowlist. Alles andere wird verworfen, auch Felder künftiger Trivy-Versionen. Ein Roh-JSON wird nicht gespeichert. Trivista hält damit keine Kopie von Secrets in DB, Backups oder Dumps.

## Allowlist

| Ebene | Felder |
|---|---|
| Report | `SchemaVersion`, `CreatedAt`, `ArtifactName` (bei URLs nur `scheme://host/path`, ohne Userinfo, Query und Fragment), `ArtifactType`, `Metadata.OS.Family`, `Metadata.OS.Name`, `Trivy.Version`, `Trivy.Server.VulnerabilityDB.UpdatedAt` (nur für die SBOM-Zeile, ADR 0011) |
| Result | `Target`, `Class`, `Type` |
| Ignoriertes Finding (`ExperimentalModifiedFindings`) | `Type`, `Status` (nur `ignored`), `Statement`, aus `Finding` die Felder seines Typs |
| Vulnerability | `VulnerabilityID`, `PkgName`, `PkgPath`, `InstalledVersion`, `FixedVersion`, `Status`, `Severity`, `Title`, `Description`, `PrimaryURL`, `References`, `PublishedDate`, `LastModifiedDate` |
| Misconfiguration | `ID`, `Namespace`, `Type`, `Title`, `Description`, `Resolution`, `Severity`, `Status`, `PrimaryURL`, `References`, `CauseMetadata.Resource`, `CauseMetadata.Provider`, `CauseMetadata.Service`, `CauseMetadata.StartLine`, `CauseMetadata.EndLine` |
| Secret | `RuleID`, `Category`, `Severity`, `Title`, `StartLine`, `EndLine` |
| License | `Name`, `Category`, `Severity`, `PkgName`, `FilePath`, `Confidence`, `Link` |

## SBOM

Angenommen wird nur CycloneDX-JSON, das Trivy erzeugt hat (`bomFormat` `CycloneDX`, Trivy unter `metadata.tools.components`), sonst `422`. Gespeichert wird als `jsonb` (`TrivySbom`):

| Ebene | Felder |
|---|---|
| Dokument | `bomFormat`, `specVersion`, `version`, `dependencies` (`ref`, `dependsOn`) |
| Root (`metadata.component`) | `type`, `name`, `bom-ref` |
| Komponente | `type`, `group`, `name`, `version`, `purl`, `bom-ref`, Properties `aquasecurity:trivy:*` (`name`, `value`) |

In PURLs bleiben nur die Qualifier `arch`, `distro`, `epoch` und `modularitylabel`, die Trivy selbst schreibt; ohne `distro` griffe eine aus Trivy kopierte PURL in einer Ignore-Regel nicht mehr. Weil Trivy die volle PURL auch in `bom-ref` schreibt, wird jede `bom-ref` durch eine laufende Nummer ersetzt, auch in `dependencies`; eine doppelte oder unbekannte `bom-ref` ergibt `400`. Der Root-Name wird wie `ArtifactName` bereinigt, bei `type` `container` ohne Tag und Digest (ADR 0008), und ist der Name des Artifacts. Jeder übernommene Wert darf höchstens 1000 Zeichen lang sein, sonst `422`; Strukturbudget und Body-Limit gelten wie beim Report (ADR 0004). Ein Test vergleicht die Findings von `trivy sbom` für rohe und gespeicherte SBOMs mit deb-, rpm-, apk- und Sprachpaketen, ein zweiter eine Ignore-Regel mit kopierter PURL.

## Ignore-Datei

Aus `.trivyignore.yaml` bleiben nur die Einträge unter `vulnerabilities` mit `id`, `paths`, `purls`, `statement` und `expired_at` (`TrivyIgnore`); die übrigen Abschnitte wirken nur in der CI. Die Datei darf höchstens 64 KB groß sein und höchstens 10 000 Klammern `[` und `{` enthalten, sonst `422`; libyaml braucht für tief verschachtelte Flow-Collections quadratisch Zeit. Gelesen wird der YAML-Knotenbaum statt Ruby-Objekten, damit kein Tag ein Objekt erzeugt: Jeder Skalar ist ein String wie in yaml.v3, mit dem Trivy liest (`statement: yes`), Aliase ergeben `422`, andere Tags als `!!str` und Merge-Keys `<<`, die yaml.v3 in die Regel einmischt, `400`. Werte bleiben, wie sie sind, auch leer, weil ein leerer Pfad eine Regel noch einschränkt. `expired_at` ist ein YAML-Datum, eine YAML-Zeit oder ein gequoteter RFC-3339-String mit Zone, wie Trivy es annimmt, und wird als RFC-3339-Zeit in UTC gespeichert, ein Datum als Mitternacht UTC; liegt das Jahr in UTC ausserhalb 0 bis 9999, gibt es `400`, weil Trivy nur vierstellige Jahre liest. Das Ergebnis lässt sich unverändert als `.trivyignore.yaml` für Trivy schreiben; ein Test prüft mit `trivy sbom --show-suppressed`, dass es wie das Original wirkt, ein zweiter, dass Trivista es unverändert wieder einliest.

## Längen

Texte werden auf 1000 Zeichen gekürzt, `Description` und `Resolution` auf 10000, `References` auf 50 Einträge, damit ein einzelnes Finding die Quote (ADR 0004) nicht mit riesigen Texten umgeht. Werte, die ein Artifact, Finding oder eine Occurrence identifizieren (ADR 0002 und 0008: `ArtifactName`, `Target`, `Class`, `Type`, die IDs, `PkgName`, `PkgPath`, `InstalledVersion`, `Namespace`, `CauseMetadata.Resource`, `FilePath`), werden nie gekürzt: Ab 1001 Zeichen wird der Report mit `422` abgelehnt, weil zwei lange Pfade mit gleichem Anfang sonst still zu einem Finding verschmölzen.

## Flüchtige Kopien

Vor der Projektion liegt der unbereinigte Report kurzzeitig im Speicher von Traefik, das den Upload puffert, und in Tempfiles von Puma und Rack. Traefik hält den Body im RAM statt auf der Disk; die Tempfiles liegen auf flüchtigem Speicher (`emptyDir`). Beide Kopien werden nach dem Request verworfen. Der Upload-Pfad schreibt weder Request-Body noch Parser-Meldungen in Logs oder Error-Tracker; Gleiches gilt für SBOM und Ignore-Datei. Ungültiges JSON oder YAML ergibt eine generische `400` ohne Exception-Text, weil Parser-Fehler Ausschnitte des Inputs enthalten.

## URLs aus Reports

`PrimaryURL`, `References` und `Link` stammen von externen Uploadern. Sie werden wie `ArtifactName` nur als `scheme://host/path` gespeichert, ohne Userinfo, Query und Fragment; bereinigt wird vor dem Kürzen, damit eine lange Userinfo nicht als Host stehen bleibt. Dargestellt werden sie nur als Link, wenn sie absolute `http`- oder `https`-URLs sind; alles andere erscheint als Text, damit z. B. `javascript:`-URLs keinen Code im Browser eines Lesers ausführen.

## Considered Options

- Unbereinigt speichern und nur über die Anwendung nicht ausliefern: verworfen, Backups, Dumps und DB-Zugriff legen die Secrets offen.
- Unbereinigt mit Active Record Encryption: verworfen, der Schlüssel liegt in derselben App.
- Blocklist bekannter Leck-Felder: verworfen, jede Prüfrunde fand ein weiteres Feld (`Code`, `ImageConfig`, `Layer.CreatedBy`, `Traces`), und neue Trivy-Versionen können neue bringen.
- Allowlist-Projektion zusätzlich als Roh-JSON speichern: verworfen. Sie enthält nur Felder, die ohnehin in Spalten stehen, wiederholt Beschreibungen bei jedem Scan und dominiert den Speicherbedarf; ein Neu-Import daraus brächte kaum Gewinn.

## Consequences

- Keine Code-Vorschau bei Secrets und Misconfigurations, keine Image-Konfiguration. Die Pakete gibt es nur in der SBOM-Projektion (ADR 0011), ohne Lizenzen, Hashes und Supplier.
- Alte Scans lassen sich nicht neu importieren; Schemaänderungen arbeiten mit den gespeicherten Spalten.
- Jede Erweiterung der Allowlist braucht eine Prüfung, ob das Feld Secret-Klartext enthalten kann. `Message` bei Misconfigurations ist bewusst nicht enthalten, weil Trivy-Checks dort Befehlszeilen aus dem gescannten Input einsetzen (z. B. DS025).
