# Trivista

Sammelt Trivy-Reports und SBOMs aus der CI pro Project, ermittelt die Vulnerabilities aus den SBOMs und zeigt die Historie der Findings über Zeit, read-only.

## Language

### Struktur

**Project**:
Oberste Einheit, gehört einem Owner und hat eine Visibility. Enthält Repos.
_Avoid_: Application, Product, Projekt

**Repo**:
Ein Source-Repository innerhalb eines Projects, im Project eines Clusters ein Image-Repository.
_Avoid_: Repository, Codebase

**Branch**:
Ein Branch eines Repos.
_Avoid_: Ref

**Default Branch**:
Der Branch eines Repos, der den aktuellen Stand des Repos in der Projektübersicht repräsentiert.
_Avoid_: Main branch, Hauptbranch

**Cluster**:
Ein Kubernetes-Cluster, abgebildet als eigenes Project mit einem Repo pro Image-Repository seiner laufenden Images und dem Branch `live` als Default Branch.
_Avoid_: Environment

**Trivy-Report**:
Die von Trivy erzeugte JSON-Datei, die hochgeladen wird. Sie darf keine Vulnerabilities enthalten, auch keine ignorierten; die ermittelt Trivista in der Auswertung der SBOM.
_Avoid_: Result, Output

**SBOM**:
Die von Trivy im CycloneDX-Format erzeugte Liste der Pakete eines Artifacts. Trivista hält pro Branch und Artifact die zuletzt hochgeladene, reduziert auf die Allowlist (ADR 0003), mit Service Account, Commit, Tag, Trigger und den Ignore-Regeln des Uploads.
_Avoid_: BOM, Inventory, Stückliste

**Ignore-Regel**:
Ein Eintrag unter `vulnerabilities` in der `.trivyignore.yaml` eines Repos, mit ID und optional Pfaden, PURLs, Begründung und Ablaufdatum; nimmt ein Finding bewusst aus. Die CI schickt die Datei mit jeder SBOM mit.
_Avoid_: Suppression, Exception, Allowlist, Whitelist

**Scan**:
Ein hochgeladener Trivy-Report für einen Branch zu einem Commit oder eine Auswertung. Tag-Scans gehören zum Default Branch, PR-Scans zum Source-Branch.
_Avoid_: Run, Report

**Auswertung**:
Ein Scan, den Trivista selbst erzeugt, indem es eine gespeicherte SBOM samt ihren Ignore-Regeln mit Trivy prüft: nach jedem Upload und für Default Branches jede Nacht. Er liegt auf dem Artifact der SBOM und übernimmt deren Service Account, Commit und Tag. Ihr Import nimmt älteren Auswertungen desselben Branches und Artifacts ausser dem Predecessor die Occurrences.
_Avoid_: Rescan, Re-Scan

**Commit**:
Der Git-Commit, auf dem ein Scan oder eine SBOM eines Branches basiert.
_Avoid_: Revision, SHA

**Tag**:
Optionale Release-Bezeichnung eines Scans oder einer SBOM.
_Avoid_: Version, Label

**Trigger**:
Optionaler Auslöser eines Scans oder einer SBOM (`push`, `tag`, `schedule`, `manual`, `pr`), sonst `unknown`.
_Avoid_: Source, Event

**Artifact**:
Ein von Trivy gescanntes Objekt, z. B. ein Image, ein Filesystem oder eine Kubernetes-Resource; identifiziert durch Kategorie und Name ohne Tag oder Digest.
_Avoid_: Target

### Findings

**Finding**:
Ein einzelner Trivy-Befund vom Typ Vulnerability, Misconfiguration, Secret oder License.
_Avoid_: Issue, Alert, Package

**Occurrence**:
Ein Auftreten eines Findings in einem Scan und Artifact, mit den dort beobachteten Werten wie installierter Version, Fundort und Severity. Unterdrückt eine Ignore-Regel sie, ist sie ignoriert: Sie erscheint mit Begründung in Listen und Diff, aber nicht in Zählern, Trends und Top Vulnerabilities.
_Avoid_: Instance, Hit

**Severity**:
Schweregrad eines Findings gemäß Trivy (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`).
_Avoid_: Priority, Risk

**Fingerprint**:
Stabile Identität eines Findings innerhalb eines Projects über Scans hinweg.
_Avoid_: Hash, Key

**Predecessor**:
Der letzte Scan desselben Branches und Artifacts vor einem Scan.
_Avoid_: Previous, Baseline

**Diff**:
Neue und nicht mehr gemeldete Findings eines Scans gegenüber seinem Predecessor. "Nicht mehr gemeldet" heißt nicht zwingend behoben, die Scan-Konfiguration kann sich geändert haben.
_Avoid_: Comparison, Delta

**Trend**:
Verlauf der Finding-Anzahl pro Typ und Severity über die Scans eines Branches und Artifacts. Für ein oder mehrere Projects pro Tag summiert über den jeweils letzten Scan pro Artifact auf den Default Branches.
_Avoid_: History, Chart

**Retention**:
Löscht die Occurrences von Scans, die älter als die Aufbewahrungsdauer sind; der Scan behält seine Zähler für den Trend, Detail und Diff entfallen. Der neueste Scan pro Branch und Artifact bleibt immer vollständig.
_Avoid_: Cleanup, Archivierung

### Alarm

**Alarm**:
Mail an die Alarm-Adresse eines Projects, wenn die Auswertung einer SBOM auf einem Default Branch ein Finding findet, das `CRITICAL` und nicht ignoriert ist oder im KEV-Katalog steht, und das für dieses Artifact aus diesem Grund noch nicht alarmiert hat. Nennt nur Kennungen, Severities, ob ein KEV-Finding ignoriert ist, sowie Project, Repo, Branch und Artifact.
_Avoid_: Notification, Alert, Benachrichtigung

**Alarm-Adresse**:
E-Mail-Adresse eines Projects, an die seine Alarme gehen; Verwaltungsberechtigte setzen sie. Ohne Alarm-Adresse gibt es keinen Alarm.
_Avoid_: Notification email, Kontakt

**KEV**:
Der Katalog der Known Exploited Vulnerabilities der CISA: CVEs, die nachweislich ausgenutzt werden. Trivista lädt ihn jede Nacht und ergänzt seine Liste nur.
_Avoid_: Exploit-Liste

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
Einem Service Account zugeordnetes Geheimnis, das ausschließlich Uploads von Trivy-Reports und SBOMs erlaubt.
_Avoid_: API key, PAT
