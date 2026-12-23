# Feature-Branches verfallen, Commits leben, solange sie gebraucht werden

Feature-Branches sind flüchtig. Auf ihnen zählt der aktuelle Stand und der Vergleich zum vorigen Commit; dass ein Finding vor einem Monat behoben wurde, interessiert nicht mehr. Ob ein Branch in Git gelöscht ist, weiss Trivista ohne Anbindung an Git nicht. Deshalb löscht Trivista jede Nacht Inaktive Branches: Branches ausser dem Default Branch, für die seit einer pro Project einstellbaren Anzahl Tage (Default 30) nichts hochgeladen wurde.

Inventar, Scan und Findings hängen am Commit, nicht am Branch. Ein Commit bleibt, solange ihn etwas braucht: die Spitze eines Branches und der Commit davor, eine Image-Version im Laufenden oder Nächsten Stand. Danach löscht ihn der Nachtlauf, und mit ihm ein Inventar, das kein Commit und keine Image-Version mehr nutzt. Ebenso fallen Image-Versionen weg, die seit der Frist in keiner Meldung mehr vorkamen und nicht im Nächsten Stand sind. Tagesstände bleiben.

## Considered Options

- Branches behalten, bis jemand sie löscht (ADR 0008): verworfen, Feature-Branches blieben für immer.
- Branch-Löschung über ein CI-Ereignis melden: zurückgestellt, die Frist reicht. Wenn 30 Tage stören, kann ein `delete`-Ereignis der CI den Branch sofort entfernen.
- Feste Retention nach Alter wie ADR 0002: verworfen. Was gebraucht wird, hängt am Bezug, nicht am Alter.

## Consequences

- Ein gelöschter Feature-Branch, dessen Commit noch läuft, schadet nicht: Die Image-Version hält den Commit samt Inventar.
- Ein langlebiger Release-Branch ohne Uploads verschwindet nach der Frist. Läuft eines seiner Images, bleibt dessen Commit über die Image-Version erhalten.
- Es gibt keine Quote: Die Menge der Daten folgt aus Branches, Image-Versionen und geteilten Inventaren.
