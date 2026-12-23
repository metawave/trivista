# Risiko aus dem Laufenden Stand, Trend aus gespeicherten Tagesständen

Das meiste läuft wenige Minuten nach dem Merge: aus dem Default Branch gebaut, getaggt und per Flux ausgerollt. Gefährdet ist trotzdem, was läuft, nicht was auf `main` liegt. Das Risiko eines Projects kommt deshalb aus dem Laufenden Stand, der Nächste Stand steht daneben.

## Laufender Stand

Ein Melder schickt mindestens täglich für jede Umgebung eine Meldung mit den Digests der laufenden Image-Versionen, auch wenn sich nichts geändert hat. Die CI lädt die SBOM einer gebauten Image-Version mit Digest und Commit hoch; über den Digest findet Trivista zu einer gemeldeten Image-Version den Commit und dessen Inventar und Scan. Das OCI-Label `org.opencontainers.image.revision` dient nur als Ersatz, wenn die CI keinen Commit mitschickt. Die Antwort auf eine Meldung nennt die Digests ohne SBOM. Nur für diese, also vor allem für fremde Images, erzeugt der Melder SBOM und Scan und lädt sie hoch. Fehlt einer Image-Version das Inventar oder der Commit, zeigt die UI die Lücke, statt still den Default Branch zu nehmen.

Eine Umgebung gehört zu einem Project, wenn die Meldung oder eine Zuordnung in Trivista das sagt; sonst gehört sie nur zum System. Fremde Images in der Umgebung eines Projects zählen zu dessen Risiko, die in geteilten Umgebungen zum Risiko des Systems.

## Risiko

Das Risiko eines Projects sind die nicht ignorierten Findings aller Image-Versionen seiner Umgebungen, samt Inventar und Scan ihrer Commits. Gezählt wird pro Fundort: Dieselbe CVE in zwei Images zählt zweimal, weil sie an zwei Stellen zu beheben ist. Nur wenn Source- und Image-Inventar desselben Commits denselben Bestandteil enthalten, zählt er einmal. Die UI zeigt das Risiko auch pro Umgebung.

Ein Project ohne Umgebung, etwa eine Library, hat als Risiko seinen Nächsten Stand. Ein Project mit Umgebung zeigt den Nächsten Stand daneben, mit dem Unterschied zum Laufenden: was der nächste Deploy behebt oder neu bringt.

## Tagesstand und Trend

Jede Nacht nach der Auswertung speichert Trivista den Tagesstand jedes Projects und jedes Systems: Anzahl Findings pro Typ und Severity, und ob er aus dem Laufenden oder dem Nächsten Stand kommt. Der Trend liest nur diese Zeilen; Tagesstände bleiben dauerhaft. Ein Quartal oder ein Jahr kostet damit 90 oder 365 kleine Zeilen pro Project.

## Alarm

Nach jeder Auswertung geht eine Mail an die Alarm-Adresse eines Projects, wenn sein Risiko ein Finding erhält, das `CRITICAL` und nicht ignoriert ist oder im KEV-Katalog steht, und für das noch nicht alarmiert wurde. Der Versand wie in ADR 0011: erst senden, dann vermerken, Wiederholung bei Fehlern.

## Considered Options

- Trend aus den Scans berechnen (ADR 0008): verworfen. Er brauchte ein Aktivitätsfenster, das ruhige Artifacts nach 30 Tagen aus dem Trend warf, und eine Retention, die die Zähler alter Scans schonte.
- Risiko aus dem Default Branch: verworfen, er zeigt einen Stand, der noch nicht oder nicht mehr läuft.
- Nur eine produktive Umgebung zählen: verworfen. Auch eine Testumgebung im selben System ist angreifbar.
- Den Commit nur aus dem OCI-Label lesen: verworfen. Nicht jeder Build setzt es, und fremde Images haben keines.

## Consequences

- Ersetzt den Trend und die Zähler aus ADR 0008.
- Ein Melder, der ausfällt, friert den Laufenden Stand ein. Die UI zeigt das Datum der letzten Meldung und warnt nach zwei Tagen.
- Ein Tagesstand ändert sich nicht mehr, wenn später eine Ignore-Regel dazukommt.
