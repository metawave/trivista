# Rails way zuerst, gezielte Härtung zuletzt

Bisher war Security die Basisarchitektur: ASVS 5.0 Level 2 als Ziel ab dem ersten Entwurf (ADR 0010) und Sicherheitsregeln in fast jedem ADR. Das hat das Design verzerrt: eigene Upload-Limits, Strukturbudgets, Locks, Quote und Rate-Limit (ADR 0004), Sonderfälle in Login und Sessions (ADR 0006), und Fragen der Fachlichkeit wurden als Sicherheitsfragen entschieden. Rails ist von Haus aus sicher. Der Neubau folgt deshalb dem Rails way: Generatoren, Defaults und Bordmittel, so wie Rails sie liefert. Die Härtung ist ein eigener, letzter Schritt: Eine Prüfung, etwa gegen ASVS, zeigt, wo Trivista über Rails hinaus gezielt etwas braucht, und `docs/security.md` hält das an einer Stelle fest.

Fachlich bleibt, was auch ohne Sicherheitsziel gilt: Anmeldung nur über OIDC mit Groups aus den Claims (ADR 0006), Uploads nur mit Upload Tokens von Service Accounts (ADR 0005), Owner und Visibility (ADR 0007), im Neubau für Software und System, und keine rohen Reports, SBOMs oder Ignore-Dateien in der Datenbank (ADR 0013).

## Considered Options

- Security als Basisarchitektur mit ASVS Level 2 (ADR 0010): verworfen, siehe oben.

## Consequences

- Ersetzt ADR 0004 und 0010. ADR 0005, 0006 und 0007 werden im Neubau auf ihren fachlichen Kern gekürzt.
- Die Härtung kann Regeln zurückbringen, die heute wegfallen, etwa ein Rate-Limit; dann mit Begründung aus der Prüfung.
