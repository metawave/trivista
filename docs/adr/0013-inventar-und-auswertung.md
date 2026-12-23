# Inventar pro Commit und Image-Version, Vulnerabilities und Lizenzen nur aus der Auswertung

Ein Code-Fix ändert den Bestand an Paketen meist nicht, ein Dependency-Update schon; Misconfigurations und Secrets kann dagegen jeder Commit bringen. Trivista trennt deshalb zwei Quellen. Das Inventar eines Commits oder einer Image-Version kommt aus der SBOM und liefert durch die Auswertung die Vulnerabilities und Licenses. Der Scan eines Commits oder einer Image-Version liefert Misconfigurations und Secrets. Ein Scan mit Vulnerabilities oder Licenses wird abgelehnt, sonst zählten sie doppelt.

Commits und Image-Versionen mit gleichem Bestand teilen sich ein Inventar. Ein Inventar wird also nur neu gespeichert, wenn sich Bestandteile oder Abhängigkeiten ändern, und nur einmal ausgewertet. Bestandteile sind über ihre PURL identifiziert und tragen ihre Lizenz. Gespeichert wird eine Projektion der SBOM, nie die rohe Datei, weil SBOMs und Reports Zugangsdaten enthalten können (etwa in Repo-URLs); dasselbe gilt für Scans und Ignore-Dateien.

Die Auswertung prüft ein Inventar mit `trivy sbom --scanners vuln,license` gegen einen eigenen `trivy server`: Vulnerabilities gegen die Schwachstellen-Datenbank und den KEV-Katalog, Lizenzen nach Trivys Einstufung. Sie läuft nach jedem Upload und jede Nacht für alle gespeicherten Inventare; ADR 0015 behält nur die gebrauchten. So erscheint ein neues CVE ohne neuen Commit. Nach einem Upload wertet sie auch den Vorgänger neu aus, also den vorigen hochgeladenen Commit desselben Branches bzw. die vorige Image-Version desselben Images, damit der Vergleich nur Änderungen des Bestands zeigt und keine Änderung der Schwachstellen-Datenbank. Das Inventar selbst bleibt gespeichert; von der Auswertung nur das letzte Ergebnis. Den Verlauf halten die Tagesstände (ADR 0014).

Ignore-Regeln kommen als `.trivyignore.yaml` mit SBOM und Scan: bei eigenen Commits und Images aus dem Repo, bei fremden Images vom Melder. Ein ignoriertes Finding bleibt mit seiner Begründung sichtbar, zählt aber nicht zum Risiko.

Ein Commit zeigt sein Inventar und seine Findings, dazu den Inventar-Diff und den Diff der Findings zu seinem Vorgänger: Dependency eingeführt, CRITICAL gesehen, Dependency aktualisiert, CRITICAL behoben. Das gilt für die Commits, die ADR 0015 behält; eine Commit-Historie gibt es nicht.

## Considered Options

- Auswertung als eigener Scan, ein Inventar pro Branch und Artifact (ADR 0011): verworfen. Ein Upload überschrieb das Inventar, ältere Stände fehlten, und jede Nacht entstand ein voller Scan mit allen Occurrences, den der Import wieder kappen musste.
- Vulnerabilities und Lizenzen weiter aus dem CI-Scan: verworfen. Sie veralten ab dem Upload und zählen neben der Auswertung doppelt.
- Verlauf der Findings pro Auswertung speichern (ADR 0002): verworfen. Er wuchs mit jeder Nacht und brauchte Retention und Quote; die Fragen dahinter beantworten Tagesstand und Diff.

## Consequences

- Ersetzt ADR 0011 und die Speicherung von Scans und Occurrences aus ADR 0002. Die Datenminimierung aus ADR 0003 bleibt fachlich: Gespeichert wird nur, was Trivista anzeigt oder für die Auswertung braucht.
- Source- und Image-SBOM desselben Commits ergänzen sich: Das Image bringt die OS-Pakete samt Basis-Image, der Source etwa ein gebündeltes npm-Frontend. Ein Bestandteil, der in beiden steht, zählt einmal (ADR 0014).
- Ohne SBOM gibt es für einen Commit oder eine Image-Version keine Vulnerabilities und Licenses; die UI zeigt die Lücke.
