# Neubau: Risiko pro Project über Source, Images und Umgebungen

Trivista begann als Sammler von Trivy-Reports mit Finding-Historie pro Branch (ADR 0008, 0009) und bekam später die Auswertung von SBOMs (ADR 0011). Gefragt ist aber eine andere Sicht: welches Risiko ein Project hat, über seine Repos, die daraus gebauten Images und die Umgebungen, in denen es läuft, einschliesslich fremder Images wie Postgres, und ob dieses Risiko über ein Quartal steigt oder sinkt. Das bisherige Modell Project → Repo → Branch → Scan bildet das nicht ab. Trivista wird deshalb neu gebaut, im selben Repo und mit frischer Datenbank, ohne Migration der bisherigen Daten.

Das Modell hat drei Ebenen. Ein Project hat Repos mit Branches und Commits. Es hat Images, deren Image-Versionen über ihren Digest identifiziert sind und, wenn sie aus einem Repo gebaut sind, ihren Commit kennen. Und es hat Umgebungen in einem System. Eine Umgebung ohne Project, etwa ein geteilter Namespace mit PocketID und Mail, gehört nur zum System. Project und System gehören je einem Owner (ADR 0005, 0007).

Daten kommen nur per Push. Die CI lädt pro Commit und pro gebauter Image-Version eine SBOM und einen Scan hoch. Melder schicken Meldungen: welche Image-Versionen gerade in einer Umgebung laufen. Trivista kennt dabei keine Plattform; ob eine Umgebung ein Kubernetes-Namespace, ein Compose-Projekt oder ein Host ist, entscheidet der Melder. Trivista holt nie selbst Images oder Repos und führt Trivy nur auf hochgeladenen SBOMs aus (ADR 0013).

Das bisherige System läuft bis zur Ablösung weiter. Schritt 6 von ADR 0011 wird dort nicht mehr gebaut. Die CI-Seite aus ADR 0011, SBOM bei jedem Push und Scan ohne Vulnerabilities, gilt auch für den Neubau.

## Nicht vorgesehen

- Pull-Scanning und andere Scanner als Trivy.
- Triage und Kommentare in der UI; Ignore-Regeln bleiben im Repo.
- Eine Anbindung an Git oder an die Plattform eines Systems.
- Historie der Findings über die Tagesstände hinaus (ADR 0014).

## Considered Options

- Das bestehende Modell erweitern: verworfen. Die SBOM-Auswertung als eigener Scan auf einem `cyclonedx`-Artifact machte aus jedem Image zwei Artifacts und zählte CVEs doppelt. Artifacts ohne Version können nicht sagen, welche Image-Version läuft. Der Cluster wurde ein Project mit dem künstlichen Branch `live` und je einem Repo pro Image.
- Historie migrieren: verworfen, sie wird nicht gebraucht.
- Namespace als feste Umgebung: verworfen, Trivista soll auch Compose-Hosts und andere Setups abbilden.

## Consequences

- Ersetzt ADR 0008 und 0009.
- Zwei Images, die gleich heissen, aber in verschiedenen Registries liegen, sind verschiedene Images; ein Image ohne Tag gleichen Namens aus einer anderen Quelle ist dasselbe.
