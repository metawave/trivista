# Risiko aus dem Laufenden Stand, Trend aus gespeicherten Tagesständen

Das meiste läuft wenige Minuten nach dem Merge: aus dem Default Branch gebaut, getaggt und per Flux ausgerollt. Gefährdet ist trotzdem, was läuft, nicht was auf `main` liegt. Das Risiko einer Software kommt deshalb aus dem Laufenden Stand, der Nächste Stand steht daneben.

## Laufender Stand

Ein Melder schickt mindestens täglich für jede Umgebung eine Meldung mit den Digests der laufenden Image-Versionen, auch wenn sich nichts geändert hat. Die CI lädt die SBOM einer gebauten Image-Version mit Digest und Commit hoch. Über den Digest findet Trivista zu einer gemeldeten eigenen Image-Version den Commit und dessen Inventar und Scan; das OCI-Label `org.opencontainers.image.revision` dient nur als Ersatz, wenn die CI keinen Commit mitschickt. Eine fremde Image-Version hat nur ihr eigenes Inventar und ihren Scan.

Die Antwort auf eine Meldung nennt pro Digest, ob SBOM oder Scan fehlen. Diese erzeugt der Melder und lädt sie hoch, vor allem für fremde Images; sie landen beim Owner seines Service Accounts. Fehlt einer eigenen Image-Version der Commit, kann der Melder das nicht beheben. Fehlende Teile, eine Umgebung ohne Meldung und eine Meldung, die älter als zwei Tage ist, zeigt die UI als Lücke, statt still den Default Branch zu nehmen.

Eine Meldung kann ihre Umgebung einer Software zuordnen, aber nur einer Software desselben Owners wie ihr Service Account. Eine Zuordnung in Trivista übersteuert die Meldung, auch alle späteren. Eine Umgebung ohne Zuordnung gehört nur zum System. Fremde Images in der Umgebung einer Software zählen zu deren Risiko, die in geteilten Umgebungen zum Risiko des Systems.

## Risiko

Das Risiko einer Software sind die nicht ignorierten Findings aller Image-Versionen ihrer Umgebungen, bei eigenen Images samt Inventar und Scan ihrer Commits. Gezählt wird pro Fundort: Dieselbe CVE in zwei Images zählt zweimal, weil sie an zwei Stellen zu beheben ist. Nur wenn Source- und Image-Inventar desselben Commits denselben Bestandteil enthalten, zählt er einmal. Die UI zeigt das Risiko auch pro Umgebung.

Der Nächste Stand sind die Spitzen der Default Branches und die zuletzt aus ihnen gebauten Image-Versionen. Eine Software ohne Umgebung, etwa eine Library, hat ihn als Risiko. Eine Software mit Umgebung zeigt ihn daneben, mit dem Unterschied zum Laufenden: was der nächste Deploy behebt oder neu bringt.

## Tagesstand und Trend

Jede Nacht nach der Auswertung speichert Trivista den Tagesstand jeder Software und jedes Systems: Anzahl Findings pro Typ und Severity, und ob er aus dem Laufenden oder dem Nächsten Stand kommt. Der Trend liest nur diese Zeilen; Tagesstände bleiben dauerhaft. Ein Quartal kostet damit 90 kleine Zeilen pro Software.

## Alarm

Nach jeder Auswertung geht eine Mail an die Alarm-Adresse einer Software oder eines Systems, wenn deren Risiko ein Finding erhält, das `CRITICAL` und nicht ignoriert ist oder im KEV-Katalog steht, und für das noch nicht alarmiert wurde.

## Considered Options

- Trend aus den Scans berechnen (ADR 0008): verworfen. Er brauchte ein Aktivitätsfenster, das ruhige Artifacts nach 30 Tagen aus dem Trend warf, und eine Retention, die die Zähler alter Scans schonte.
- Risiko aus dem Default Branch: verworfen, er zeigt einen Stand, der noch nicht oder nicht mehr läuft.
- Nur eine produktive Umgebung zählen: verworfen. Auch eine Testumgebung im selben System ist angreifbar.
- Den Commit nur aus dem OCI-Label lesen: verworfen. Nicht jeder Build setzt es, und fremde Images haben keines.
- Umgebungen nur in Trivista zuordnen: verworfen. Wer seine Namespaces schon per Label deklariert, müsste jeden zusätzlich von Hand zuordnen.

## Consequences

- Ersetzt den Trend und die Zähler aus ADR 0008.
- Ein Melder, der ausfällt, friert den Laufenden Stand ein; die UI zeigt das Alter der letzten Meldung.
- Ein Tagesstand ändert sich nicht mehr, wenn später eine Ignore-Regel dazukommt.
