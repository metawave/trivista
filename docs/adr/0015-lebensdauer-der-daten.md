# Feature-Branches verfallen, Commits leben, solange sie gebraucht werden

Feature-Branches sind flüchtig. Auf ihnen zählt der aktuelle Stand und der Vergleich zum Vorgänger; dass ein Finding vor einem Monat behoben wurde, interessiert nicht mehr. Ob ein Branch in Git gelöscht ist, weiss Trivista ohne Anbindung an Git nicht. Deshalb löscht der Nachtlauf Inaktive Branches: Branches ausser dem Default Branch, für die seit einer Frist nichts hochgeladen wurde. Die Frist ist pro Software einstellbar, Default 30 Tage; für Umgebungen ohne Software gilt die Frist ihres Systems.

Inventar, Scan und Findings hängen am Commit oder an der Image-Version, nicht am Branch. Ein Commit bleibt, solange ihn etwas braucht: als Spitze eines Branches oder deren Vorgänger, oder weil eine gespeicherte Image-Version aus ihm gebaut ist; dann bleibt er auch ohne seinen Branch. Ältere Commits, auch des Default Branches, löscht der Nachtlauf, und mit ihnen ein Inventar, das niemand mehr nutzt.

Eine Image-Version bleibt, solange sie in der letzten Meldung einer Umgebung steht oder zum Nächsten Stand gehört, und danach noch eine Frist lang. Eine Umgebung, die eine Frist lang keine Meldung geschickt hat, verschwindet; von jeder Umgebung bleibt nur die letzte Meldung. Tagesstände bleiben dauerhaft. Software und Systeme löschen nur Menschen.

## Considered Options

- Branches behalten, bis jemand sie löscht (ADR 0008): verworfen, Feature-Branches blieben für immer.
- Branch-Löschung über ein CI-Ereignis melden: zurückgestellt, die Frist reicht. Wenn 30 Tage stören, kann ein `delete`-Ereignis der CI den Branch sofort entfernen.
- Feste Retention nach Alter wie ADR 0002: verworfen. Was gebraucht wird, hängt am Bezug, nicht am Alter.

## Consequences

- Ein gelöschter Branch, dessen Commit noch läuft, schadet nicht: Die UI zeigt den Commit mit seinem Repo.
- Es gibt keine Commit-Historie: Inventar-Diff und Finding-Diff gibt es nur zwischen den Commits, die bleiben.
- Es gibt keine Quote: Die Menge der Daten folgt aus Branches, Image-Versionen und geteilten Inventaren.
