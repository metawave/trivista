# Inventar pro Commit und Image-Version, Vulnerabilities nur aus der Auswertung

Ein Code-Fix ändert den Bestand an Paketen meist nicht, ein Dependency-Update schon; Misconfigurations und Secrets kann dagegen jeder Commit bringen. Trivista trennt deshalb zwei Quellen. Das Inventar eines Commits oder einer Image-Version kommt aus der SBOM und liefert durch die Auswertung die Vulnerabilities und Licenses. Der Scan liefert Misconfigurations und Secrets. Ein Scan mit Vulnerabilities oder Licenses wird abgelehnt, sonst zählten sie doppelt.

Commits und Image-Versionen mit gleichem Bestand teilen sich ein Inventar. Ein Inventar wird also nur neu gespeichert, wenn sich Bestandteile oder Abhängigkeiten ändern, und nur einmal ausgewertet. Bestandteile sind über ihre PURL identifiziert und tragen ihre Lizenz. Gespeichert wird eine Projektion der SBOM, nie die rohe Datei, weil SBOMs und Reports Zugangsdaten enthalten können (etwa in Repo-URLs); dasselbe gilt für Scans und Ignore-Dateien.

Die Auswertung prüft ein Inventar mit `trivy sbom` gegen einen eigenen `trivy server`: nach jedem Upload und jede Nacht für alle Inventare im Laufenden und im Nächsten Stand. So erscheint ein neues CVE ohne neuen Commit. Nach einem Upload auf einem Branch wertet sie auch das Inventar des vorigen Commits neu aus, damit der Vergleich nur Änderungen des Bestands zeigt und keine Änderung der Schwachstellen-Datenbank. Gespeichert wird jeweils nur das Ergebnis der letzten Auswertung; den Verlauf halten die Tagesstände (ADR 0014).

Ignore-Regeln stehen in der `.trivyignore.yaml` des Repos und kommen mit jeder SBOM und jedem Scan. Ein ignoriertes Finding bleibt mit seiner Begründung sichtbar, zählt aber nicht zum Risiko.

Die Seite eines Commits zeigt sein Inventar und seine Findings, dazu den Inventar-Diff und den Diff der Findings zum vorigen Commit desselben Branches: Dependency eingeführt, CRITICAL gesehen, Dependency aktualisiert, CRITICAL behoben.

## Considered Options

- Auswertung als eigener Scan, ein Inventar pro Branch und Artifact (ADR 0011): verworfen. Ein Upload überschrieb das Inventar, ältere Stände fehlten, und jede Nacht entstand ein voller Scan mit allen Occurrences, den der Import wieder kappen musste.
- Vulnerabilities weiter aus dem CI-Scan: verworfen. Sie veralten ab dem Upload und zählen neben der Auswertung doppelt.
- Verlauf der Findings pro Auswertung speichern (ADR 0002): verworfen. Er wuchs mit jeder Nacht, brauchte Retention und Quote; die Fragen dahinter beantworten Tagesstand und Diff.

## Consequences

- Ersetzt ADR 0011 und die Speicherung von Scans und Occurrences aus ADR 0002. Die Datenminimierung aus ADR 0003 bleibt fachlich: Gespeichert wird nur, was Trivista anzeigt oder für die Auswertung braucht.
- Source- und Image-SBOM desselben Commits ergänzen sich: das Image bringt die OS-Pakete und das Basis-Image, der Source etwa ein gebündeltes npm-Frontend. Ein Bestandteil, der in beiden steht, zählt einmal (ADR 0014).
- Ohne SBOM gibt es für einen Commit keine Vulnerabilities; die UI zeigt die Lücke.
