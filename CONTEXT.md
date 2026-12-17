# Trivista

Sammelt Trivy-Reports pro Project und zeigt die Historie der Findings über Zeit, read-only.

## Language

### Struktur

**Project**:
Oberste Einheit, gehört einem Owner und hat eine Visibility. Enthält Repos oder, für einen Cluster, direkt Scans.
_Avoid_: Application, Product, Projekt

**Repo**:
Ein Source-Repository innerhalb eines Projects.
_Avoid_: Repository, Codebase

**Branch**:
Ein Branch eines Repos. (Geplant nach ADR 0011: Branches außer dem Default Branch löscht das Housekeeping `RETENTION_DAYS` (Default 90) nach ihrem letzten Upload vollständig, samt Scans, SBOMs, Auswertungen und Occurrences.)
_Avoid_: Ref

**Default Branch**:
Der Branch eines Repos, der den aktuellen Stand des Repos in der Projektübersicht repräsentiert.
_Avoid_: Main branch, Hauptbranch

**Cluster**:
Ein Kubernetes-Cluster, abgebildet als eigenes Project.
_Avoid_: Environment

**Trivy-Report**:
Die von Trivy erzeugte JSON-Datei, die hochgeladen wird.
_Avoid_: Result, Output

**Scan**:
Ein hochgeladener Trivy-Report für einen Branch zu einem Commit, oder für einen Cluster. Tag-Scans gehören zum Default Branch, PR-Scans zum Source-Branch.
_Avoid_: Run, Report

**Commit**:
Der Git-Commit, auf dem ein Scan eines Branches basiert.
_Avoid_: Revision, SHA

**Tag**:
Optionale Release-Bezeichnung eines Scans.
_Avoid_: Version, Label

**Trigger**:
Optionaler Auslöser eines Scans (`push`, `tag`, `schedule`, `manual`, `pr`), sonst `unknown`.
_Avoid_: Source, Event

**Artifact**:
Ein von Trivy gescanntes Objekt, z. B. ein Image, ein Filesystem oder eine Kubernetes-Resource; identifiziert durch Kategorie und Name ohne Tag oder Digest.
_Avoid_: Target

### Findings

**Finding**:
Ein einzelner Trivy-Befund vom Typ Vulnerability, Misconfiguration, Secret oder License.
_Avoid_: Issue, Alert, Package

**Occurrence**:
Ein Auftreten eines Findings in einem Scan und Artifact, mit den dort beobachteten Werten wie installierter Version, Fundort und Severity. (Geplant nach ADR 0011: auch ein Auftreten in einer SBOM-Auswertung.)
_Avoid_: Instance, Hit

**Severity**:
Schweregrad eines Findings gemäß Trivy (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`).
_Avoid_: Priority, Risk

**Fingerprint**:
Stabile Identität eines Findings innerhalb eines Projects über Scans hinweg.
_Avoid_: Hash, Key

**Predecessor**:
Der letzte Scan desselben Branches bzw. Cluster-Projects und Artifacts vor einem Scan. (Geplant nach ADR 0011: für eine SBOM-Auswertung die vorherige Auswertung desselben Branches und Artifacts.)
_Avoid_: Previous, Baseline

**Diff**:
Neue und nicht mehr gemeldete Findings eines Scans gegenüber seinem Predecessor. "Nicht mehr gemeldet" heißt nicht zwingend behoben, die Scan-Konfiguration kann sich geändert haben. (Geplant nach ADR 0011: entsprechend für eine SBOM-Auswertung gegenüber ihrem Predecessor.)
_Avoid_: Comparison, Delta

**Trend**:
Verlauf der Finding-Anzahl pro Typ und Severity über die Scans eines Branches bzw. Cluster-Projects und Artifacts. Für ein oder mehrere Projects pro Tag summiert über den jeweils letzten Scan pro Artifact auf den Default Branches. (Geplant nach ADR 0011: ein Punkt pro UTC-Tag; Vulnerabilities aus den SBOM-Auswertungen, die übrigen Typen aus den Scans.)
_Avoid_: History, Chart

**Retention**:
Löscht die Occurrences von Scans, die älter als die Aufbewahrungsdauer sind; der Scan behält seine Zähler für den Trend, Detail und Diff entfallen. Der neueste Scan pro Branch und Artifact bleibt immer vollständig. (Geplant nach ADR 0011: Teil des nächtlichen Housekeepings, das auch die Occurrences von Auswertungen außer den letzten zwei pro Branch und Artifact löscht, SBOM-Payloads außer bei der aktiven SBOM eines Default Branches leert und Branches außer dem Default Branch nach `RETENTION_DAYS` ohne Upload vollständig löscht.)
_Avoid_: Cleanup, Archivierung

### Zugriff

**User**:
Eine über OIDC angemeldete Person.
_Avoid_: Account, Member

**Group**:
Eine Gruppe, der ein User laut Identity Provider angehört.
_Avoid_: Team

**Owner**:
Der User oder die Group, dem ein Project oder Service Account gehört.
_Avoid_: Creator, Maintainer

**Admin**:
User mit Rolle `admin`, sieht und verwaltet alle Projects, Service Accounts und User.
_Avoid_: Superuser, Root

**Visibility**:
Wer ein Project sehen darf: der Owner-User (`user`), eine Group (`group`) oder alle User (`public`).
_Avoid_: Permission, Access level

**Service Account**:
In Trivista angelegte, nicht anmeldefähige Identität eines Owners, die Upload Tokens besitzt. Der Name hat höchstens 100 Zeichen und keine Steuerzeichen.
_Avoid_: Bot, Technical user, Service-User

**Upload Token**:
Einem Service Account zugeordnetes Geheimnis, das ausschließlich Scan-Uploads erlaubt. (Geplant nach ADR 0011: auch SBOM-Uploads.)
_Avoid_: API key, PAT

## Geplant: SBOM-Auswertung (ADR 0011)

ADR 0011 plant die folgenden Begriffe. Sie sind noch nicht umgesetzt.

**SBOM**:
Eine von Trivy erzeugte und hochgeladene CycloneDX-Stückliste der Pakete eines Artifacts auf einem Branch, gespeichert nur in kanonischer Form.
_Avoid_: Inventar, Package-Liste

**Aktive SBOM**:
Pro Branch und Artifact die neueste SBOM nach `created_at`. Auf dem Default Branch bleibt sie aktiv, bis eine neuere kommt oder die SBOMs des Artifacts auf dem Branch gelöscht werden; gelöscht wird nur pro Branch und Artifact.
_Avoid_: Neueste SBOM, Current SBOM

**SBOM-Auswertung**:
Das Ergebnis eines Laufs von `trivy sbom` auf einer SBOM gegen die aktuelle Trivy-DB, direkt nach dem Upload oder, auf Default Branches, im nächtlichen Lauf.
_Avoid_: Re-Scan, Neubewertung

**KEV**:
Eintrag im Katalog Known Exploited Vulnerabilities der CISA; ein Finding, dessen CVE dort steht, wird markiert.
_Avoid_: Exploited-Flag

**Alarm**:
E-Mail über Findings, die in der aktuellen Auswertung eines Default Branches `CRITICAL` sind oder im KEV-Katalog stehen. Eine Mail pro Auswertung an die Alarm-Adresse des Projects; ohne Adresse keine Mail. Jedes Finding einmal pro Artifact, Finding und Grund.
_Avoid_: Notification, Alert
