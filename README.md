# Datenschutz-Filter

Lokale Windows-App, die Personenangaben (Namen, Adressen, Bankdaten usw.) in einem Text durch Platzhalter ersetzt, bevor der Text an eine Cloud-KI geht. Die Erkennung läuft mit einem Sprachmodell über Ollama auf dem eigenen Rechner.

## Die drei Reiter

1. **Bereinigen** – Text einfügen, Personenangaben finden lassen, prüfen und durch Platzhalter wie `[NAME_1]` ersetzen.
2. **Zurückübersetzen** – Antwort der Cloud-KI einfügen; die Platzhalter werden wieder durch die echten Angaben ersetzt.
3. **Lebenslauf** – Lebenslauf öffnen, Angaben zur Person finden und die bereinigte Fassung als Word und PDF speichern.

Die Zuordnung Platzhalter → echte Angabe liegt nur im Arbeitsspeicher und wird nicht gespeichert. Die App spricht nur mit Ollama auf diesem Rechner (`127.0.0.1`).

## Voraussetzungen

- Windows
- Python 3.14 (die Oberfläche nutzt tkinter, das bei Python mitgeliefert wird)
- [Ollama](https://ollama.com) mit einem installierten Modell, z. B. `qwen3.5:2b` (Standard) oder `ministral-3:3b`
- Für Reiter 3: Microsoft Word

## Start und Tests

```powershell
python datenschutz_filter.py
python test_logik.py
```

## Testmails

`testmail_1.txt` und `testmail_2.txt` sind Beispieltexte zum Ausprobieren. Die Dateien `testmail_*_loesung.txt` nennen, was gefunden werden muss und was kein Fehlalarm ist.
**Alle Daten in den Testmails und Tests sind frei erfunden.**
