# Leichtgewichtiger, Trivy-nativer Read-only-Collector

Ersetzt durch ADR 0012 (Neubau); gilt bis zur Ablösung für das bestehende System.

Trivista ist bewusst schmal: Es sammelt Trivy-Reports und SBOMs per Push und zeigt sie an; die SBOMs wertet es selbst mit Trivy aus (ADR 0011). Dependency-Track wurde verworfen, weil es auch bei wenigen Scans mindestens 4 GB RAM braucht; DefectDojo, weil wesentliche Funktionen der "Pro Edition" vorbehalten sind und in der Evaluation fehlten.

## Explizit nicht vorgesehen

- Pull-Scanning: Trivista holt nie selbst Images oder Repos, um sie zu scannen. Es führt Trivy nur als `trivy sbom` auf hochgeladenen SBOMs aus, gegen einen eigenen `trivy server` (ADR 0011).
- Andere Scanner als Trivy.
- Triage, Kommentare, `.trivyignore`- oder VEX-Export (Kandidat für Phase 2).
- Export und Benachrichtigungen außer der Alarm-Mail bei `CRITICAL`- und KEV-Findings (ADR 0011).
- Vergleich beliebiger Scans; der Diff gilt nur zum Predecessor.
- `trivy k8s`-Reports im MVP (Phase 2, siehe ADR 0008).
- Owner-Transfer von Projects (Phase 2). Ein Owner-Wechsel geschieht im MVP durch Uploads in den neuen Namensraum; die Historie bleibt beim alten Project. Team-Projects überleben Austritte über Group-Service-Accounts.

## Consequences

Trivy scannt per Default nur `vuln,secret`. Für alle Finding-Typen muss die CI `--scanners vuln,misconfig,secret,license` setzen. Trivista kennt die Scan-Konfiguration nicht und zeigt deshalb "nicht mehr gemeldet" statt "behoben"; die README empfiehlt eine gleichbleibende Konfiguration pro Artifact.
