# Trivista

Zeigt pro Software, welche Risiken in ihrem Source, ihren Images und den Umgebungen stecken, in denen sie läuft, und ob diese Risiken über die Zeit steigen oder sinken.

## Language

### Software und Source

**Software**:
Eine App, ein Service oder eine Library mit eigenem Lebenszyklus, deren Risiko Trivista zeigt: ihre **Repos**, die daraus gebauten **Images** und die **Umgebungen**, in denen sie läuft. Gehört einem **Owner**.
_Avoid_: Project, Projekt, Application, Product

**Repo**:
Ein Git-Repository einer **Software**.
_Avoid_: Repository, Codebase

**Branch**:
Ein Branch eines **Repos**. Ein **Inaktiver Branch** verschwindet aus Trivista.
_Avoid_: Ref

**Default Branch**:
Der **Branch** eines **Repos**, aus dem der **Nächste Stand** kommt; verschwindet nie.
_Avoid_: Main branch, Hauptbranch

**Inaktiver Branch**:
Ein **Branch** ausser dem **Default Branch**, für den seit einer pro **Software** festgelegten Anzahl Tage nichts hochgeladen wurde.
_Avoid_: Stale branch, Toter Branch

**Commit**:
Ein Git-Commit eines **Repos**, hochgeladen auf einem **Branch**; kann ein **Inventar** und einen **Scan** haben. Hält eine **Image-Version** ihn, bleibt er auch ohne seinen **Branch**.
_Avoid_: Revision, SHA

### Images und Laufzeit

**Image**:
Ein Container-Image, identifiziert durch seinen Namen samt Registry, ohne Tag und Digest; entweder aus einem **Repo** der **Software** gebaut oder ein **Fremdes Image**.
_Avoid_: Container, Artifact

**Image-Version**:
Ein **Image** mit einem bestimmten Digest; kann ein **Inventar** und einen **Scan** haben. Ist es aus einem **Repo** gebaut, kennt es den **Commit**, aus dem es entstand.
_Avoid_: Tag, Build, Release

**Fremdes Image**:
Ein **Image**, das nicht aus einem **Repo** der **Software** gebaut wird, etwa Postgres oder Redis.
_Avoid_: Third-party image, Umsystem

**System**:
Eine Laufzeitplattform mit **Umgebungen**, etwa ein Kubernetes-Cluster oder ein Docker-Host. Gehört einem **Owner**.
_Avoid_: Cluster, Plattform, Infrastruktur

**Umgebung**:
Ein benannter Teil eines **Systems**, in dem **Image-Versionen** laufen, etwa ein Namespace oder ein Compose-Projekt. Gehört zu einer **Software** oder, wenn sie geteilt ist, nur zum **System**.
_Avoid_: Namespace, Environment, Stage, Deployment-Einheit

**Meldung**:
Die Liste der **Image-Versionen**, die zu einem Zeitpunkt in einer **Umgebung** laufen, gepusht von einem **Melder**.
_Avoid_: Snapshot, Report, Inventory

**Melder**:
Was **Meldungen** schickt: ein Job im **System**, ein Skript auf dem Host oder ein Deploy-Schritt der CI.
_Avoid_: Agent, Collector

**Laufender Stand**:
Die **Image-Versionen** der letzten **Meldungen** aller **Umgebungen** einer **Software** mit ihren **Inventaren** und **Scans**, bei eigenen **Images** dazu **Inventar** und **Scan** des **Commits**, aus dem sie gebaut sind. Bestimmt das **Risiko** der **Software**.
_Avoid_: Production, Live

**Nächster Stand**:
Die Spitzen der **Default Branches** einer **Software** und die zuletzt aus ihnen gebauten **Image-Versionen**: was beim nächsten Deployment kommt.
_Avoid_: Staging, Main

### Inventar

**SBOM**:
Die Datei im CycloneDX-Format, die Trivy für einen **Commit** oder eine **Image-Version** erzeugt und die CI oder ein **Melder** hochlädt.
_Avoid_: BOM, Stückliste

**Bestandteil**:
Ein Paket mit Ökosystem, Name, Version und Lizenz, etwa ein Gem, eine Maven-Library oder ein Debian-Paket; identifiziert durch seine PURL.
_Avoid_: Component, Dependency, Package, Library

**Abhängigkeit**:
Die Beziehung, dass ein **Bestandteil** einen anderen braucht; direkt oder transitiv.
_Avoid_: Dependency, Edge

**Inventar**:
Die **Bestandteile** und **Abhängigkeiten** eines **Commits** oder einer **Image-Version**, aus deren **SBOM**. **Commits** und **Image-Versionen** mit gleichem Bestand teilen sich ein Inventar.
_Avoid_: SBOM, BOM, Bestand

**Inventar-Diff**:
Die **Bestandteile**, die zwischen zwei **Inventaren** hinzugekommen, weggefallen oder in anderer Version vorhanden sind.
_Avoid_: Dependency diff, Changeset

### Findings

**Finding**:
Ein Risiko vom Typ Vulnerability, Misconfiguration, Secret oder License.
_Avoid_: Issue, Alert, Vuln

**Fundort**:
Wo ein **Finding** auftritt: ein **Bestandteil** in einem **Inventar** bei Vulnerabilities und Licenses, ein Pfad in einem **Commit** oder einer **Image-Version** bei Misconfigurations und Secrets.
_Avoid_: Occurrence, Location, Target

**Auswertung**:
Die Prüfung eines **Inventars** gegen die aktuelle Schwachstellen-Datenbank, den **KEV**-Katalog und Trivys Einstufung von Lizenzen; ergibt seine Vulnerability- und License-**Findings**.
_Avoid_: Rescan, Bewertung, Scan

**Scan**:
Der Trivy-Report eines **Commits** oder einer **Image-Version** mit den Misconfigurations und Secrets, die die CI oder ein **Melder** hochlädt.
_Avoid_: Report, Run, Auswertung

**Severity**:
Schweregrad eines **Findings** gemäss Trivy (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`).
_Avoid_: Priority, Risk

**Ignore-Regel**:
Ein Eintrag einer `.trivyignore.yaml` mit Begründung, die mit einer **SBOM** oder einem **Scan** kommt, bei eigenen **Images** und **Commits** aus dem **Repo**; nimmt ein **Finding** bewusst aus. Ein ignoriertes **Finding** bleibt sichtbar, zählt aber nicht zum **Risiko**.
_Avoid_: Suppression, Exception, Whitelist

**Risiko**:
Die nicht ignorierten **Findings** einer **Software** im **Laufenden Stand**, gezählt pro **Fundort**; ohne **Umgebung** im **Nächsten Stand**. Ein **Bestandteil**, der im Source- und im Image-**Inventar** desselben **Commits** steht, zählt einmal. Das Risiko eines **Systems** sind die **Findings** seiner **Umgebungen** ohne **Software**.
_Avoid_: Score, Exposure

**Tagesstand**:
Das **Risiko** einer **Software** oder eines **Systems** an einem Tag, gezählt pro Typ und **Severity**.
_Avoid_: Snapshot, History

**Trend**:
Der Verlauf der **Tagesstände** einer **Software**, eines **Systems** oder mehrerer davon zusammen.
_Avoid_: Chart, Historie

### Alarm

**Alarm**:
Mail an die **Alarm-Adresse**, wenn das **Risiko** einer **Software** oder eines **Systems** ein **Finding** erhält, das `CRITICAL` und nicht ignoriert ist oder im **KEV**-Katalog steht.
_Avoid_: Notification, Alert, Benachrichtigung

**Alarm-Adresse**:
E-Mail-Adresse einer **Software** oder eines **Systems** für **Alarme**; ohne sie gibt es keinen **Alarm**.
_Avoid_: Notification email, Kontakt

**KEV**:
Der Katalog der Known Exploited Vulnerabilities der CISA: CVEs, die nachweislich ausgenutzt werden.
_Avoid_: Exploit-Liste

### Zugriff

**User**:
Eine über OIDC angemeldete Person.
_Avoid_: Account, Member

**Group**:
Eine Gruppe, der ein **User** laut Identity Provider angehört.
_Avoid_: Team

**Owner**:
Der **User** oder die **Group**, dem eine **Software**, ein **System** oder ein **Service Account** gehört.
_Avoid_: Creator, Maintainer

**Admin**:
**User**, der jede **Software**, jedes **System**, jeden **Service Account** und jeden **User** sieht und verwaltet.
_Avoid_: Superuser, Root

**Visibility**:
Wer eine **Software** oder ein **System** sehen darf: der **Owner**-**User**, eine **Group** oder alle **User**.
_Avoid_: Permission, Access level

**Service Account**:
Eine nicht anmeldefähige Identität eines **Owners**, die **Upload Tokens** besitzt; die CI und **Melder** laden damit hoch.
_Avoid_: Bot, Technical user, Service-User

**Upload Token**:
Einem **Service Account** zugeordnetes Geheimnis, das nur Uploads von **SBOMs**, **Scans** und **Meldungen** erlaubt.
_Avoid_: API key, PAT
