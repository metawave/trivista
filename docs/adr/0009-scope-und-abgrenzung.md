# Leichtgewichtiger, Trivy-nativer Collector und Evaluator

Trivista ist bewusst schmal: Es nimmt Trivy-Reports und Trivy-SBOMs per Push an und zeigt die Findings über Zeit. Für Vulnerabilities wertet es die hochgeladenen SBOMs mit `trivy sbom` selbst aus, sofort nach dem Upload und auf Default Branches jede Nacht gegen die aktuelle Trivy-DB und den CISA-KEV-Katalog, und alarmiert per E-Mail (ADR 0011). Dependency-Track wurde verworfen, weil es auch bei wenigen Scans mindestens 4 GB RAM braucht; DefectDojo, weil wesentliche Funktionen der "Pro Edition" vorbehalten sind und in der Evaluation fehlten.

## Explizit nicht vorgesehen

- Pull-Scanning von Images, Repos oder Clustern: Trivista holt keine Scan-Ziele selbst, es bewertet nur hochgeladene SBOMs.
- Andere Scanner als Trivy; SBOM-Uploads werden nur angenommen, wenn Trivy sie erzeugt hat (ADR 0011).
- Triage, Kommentare, `.trivyignore`- oder VEX-Export (Kandidat für Phase 2).
- Export; Benachrichtigungen nur als E-Mail-Alarm bei CRITICAL- und KEV-Funden (ADR 0011).
- Vergleich beliebiger Scans; der Diff gilt nur zum Predecessor.
- `trivy k8s`-Reports im MVP (Phase 2, siehe ADR 0008).
- Owner-Transfer von Projects (Phase 2). Ein Owner-Wechsel geschieht im MVP durch Uploads in den neuen Namensraum; die Historie bleibt beim alten Project. Team-Projects überleben Austritte über Group-Service-Accounts.

## Consequences

Trivy scannt per Default nur `vuln,secret`. Für Misconfig, Secret und License muss die CI `--scanners misconfig,secret,license` setzen; Vulnerabilities nimmt `/api/scans` ab der Umstellung auf ADR 0011 nicht mehr an. Trivista kennt die Scan-Konfiguration nicht und zeigt deshalb "nicht mehr gemeldet" statt "behoben"; die README empfiehlt eine gleichbleibende Konfiguration pro Artifact.
