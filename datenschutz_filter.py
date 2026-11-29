"""Datenschutz-Filter: ersetzt Personendaten lokal durch Platzhalter.

Die App spricht nur mit Ollama auf diesem Rechner (127.0.0.1:11434).
Die Zuordnung Platzhalter -> echte Angabe liegt nur im Arbeitsspeicher
und wird nirgends gespeichert.

Start:  python datenschutz_filter.py
"""

import base64
import contextlib
import ctypes
import http.client
import io
import json
import math
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import uuid
from ctypes import wintypes

OLLAMA_URL = "http://127.0.0.1:11434"
STANDARD_MODELL = "qwen3.5:2b"  # wird beim Start vorausgewählt, wenn es geladen ist

# Verbindungen laufen direkt über http.client: Das nutzt nie einen Proxy, Anfragen
# gehen also ausschließlich an den eigenen Rechner.

# Arten von Personendaten: Schlüssel = Platzhalter-Name, Wert = Anzeige
TYPEN = {
    "NAME": "Name",
    "EMAIL": "E-Mail",
    "TELEFON": "Telefon",
    "ADRESSE": "Adresse",
    "GEBURTSDATUM": "Geburtsdatum",
    "BANK": "Bankverbindung",
    "KENNNUMMER": "Kennnummer",
    "ONLINE": "Online-Kennung",
}

# Festes Antwortformat: je Art eine eigene Liste. So geht das kleine Modell
# jede Art einzeln durch (im Test deutlich mehr Treffer, weniger Fehlalarme
# als eine gemeinsame Liste).
FELDER = {
    "namen": ("NAME", "Vor- und Nachnamen von Personen (ohne Herr/Frau)"),
    "emails": ("EMAIL", "E-Mail-Adressen"),
    "telefonnummern": ("TELEFON", "Telefon-, Handy- und Faxnummern"),
    "adressen": ("ADRESSE", "Straße mit Hausnummer, Postleitzahl mit Ort"),
    "geburtsdaten": ("GEBURTSDATUM", "Geburtsdaten"),
    "bankdaten": ("BANK", "IBAN, BIC, Kontonummern, Kreditkartennummern"),
    "kennnummern": ("KENNNUMMER", "Kunden-, Vertrags-, Mitglieds-, Ausweis-, Steuer-, "
                                  "Versicherungsnummern, Kfz-Kennzeichen"),
    "online_kennungen": ("ONLINE", "Benutzernamen, @-Namen, IP-Adressen, "
                                   "persönliche Webadressen"),
}

ANWEISUNG = (
    "Finde alle Personendaten im Text. Trage jede Angabe wörtlich und ohne "
    "Zusatzwörter in das passende Feld ein:\n"
    + "\n".join(f"- {feld}: {beschreibung}" for feld, (_, beschreibung) in FELDER.items())
    + "\nNicht eintragen: Firmen, Produkte, Preise, Bestellnummern, Bestell- oder "
      "Lieferdaten. Leere Felder bleiben []. Antworte nur mit JSON."
)

SCHEMA = {
    "type": "object",
    "properties": {feld: {"type": "array", "items": {"type": "string"}} for feld in FELDER},
    "required": list(FELDER),
}


# --------------------------------------------------------------------------
# Logik (ohne Fenster, wird von test_logik.py geprüft)
# --------------------------------------------------------------------------

def im_text_finden(text, wert):
    """Gibt die Angabe so zurück, wie sie im Text steht, sonst None.

    Erlaubt abweichende Leerzeichen/Zeilenumbrüche und notfalls
    abweichende Groß-/Kleinschreibung. Was nicht im Text steht, hat das
    Modell erfunden und wird verworfen.
    """
    if not wert:
        return None
    if wert in text:
        return wert
    muster = r"\s+".join(re.escape(teil) for teil in wert.split())
    if not muster:
        return None
    treffer = re.search(muster, text) or re.search(muster, text, re.IGNORECASE)
    return treffer.group(0) if treffer else None


def antwort_umwandeln(antwort, felder=None):
    """Wandelt {"namen": [...], ...} in eine Liste [{"text", "typ"}] um.

    Felder für Lebensläufe haben zusätzlich eine Rolle (z. B. Kandidat oder Referenz).
    """
    funde = []
    if not isinstance(antwort, dict):
        return funde
    for feld, angaben in (felder or FELDER).items():
        typ = angaben[0]
        rolle = angaben[2] if len(angaben) > 2 else None
        werte = antwort.get(feld) or []
        if isinstance(werte, str):
            werte = [werte]
        for wert in werte if isinstance(werte, list) else []:
            fund = {"text": str(wert), "typ": typ}
            if rolle:
                fund["rolle"] = rolle
            funde.append(fund)
    return funde


def wert_saeubern(text, wert):
    """Entfernt Satzzeichen am Ende und Vorsätze wie „IBAN: “, wenn der Rest im Text steht."""
    wert = wert.strip()
    kandidaten = [wert, wert.rstrip(".,;:")]
    if ": " in wert:
        rest = wert.split(": ", 1)[1].strip()
        kandidaten += [rest, rest.rstrip(".,;:")]
    for kandidat in reversed(kandidaten):  # kürzeste saubere Form zuerst
        if len(kandidat) >= 2 and im_text_finden(text, kandidat):
            return kandidat
    return wert


def funde_pruefen(text, roh_funde):
    """Prüft die Funde des Modells gegen den Text und entfernt Doppelte."""
    ergebnis = []
    gesehen = set()
    for fund in roh_funde or []:
        if not isinstance(fund, dict):
            continue
        wert = wert_saeubern(text, str(fund.get("text", "")))
        typ = str(fund.get("typ", "")).strip().upper()
        if len(wert) < 2:
            continue
        if typ not in TYPEN:
            typ = "KENNNUMMER"
        echt = im_text_finden(text, wert)
        if not echt or echt in gesehen:
            continue
        gesehen.add(echt)
        neu = {"text": echt, "typ": typ, "quelle": "Modell", "aktiv": True}
        if fund.get("rolle"):
            neu["rolle"] = fund["rolle"]
        ergebnis.append(neu)
    return ergebnis


# Sicherheitsnetz: Angaben mit festem Format, die sich ohne Modell sicher erkennen lassen.
_OKTETT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
SICHERHEITSNETZ = (
    ("EMAIL", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")),
    ("BANK", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b")),
    ("ONLINE", re.compile(r"(?<![\w.@])@[A-Za-z0-9_][A-Za-z0-9_.]*[A-Za-z0-9_]")),
    ("ONLINE", re.compile(rf"(?<![\d.]){_OKTETT}(?:\.{_OKTETT}){{3}}(?!\.?\d)")),
)


def sicherheitsnetz(text, funde):
    """Ergänzt Angaben mit festem Format, die das Modell übersehen hat.

    Hat das Modell nur einen Teil erkannt (z. B. den @-Namen ohne @), wird der
    Fund auf die ganze Angabe erweitert. Gibt eine neue Liste zurück.
    """
    funde = [dict(f) for f in funde]
    neu = []
    for typ, muster in SICHERHEITSNETZ:
        for treffer in muster.finditer(text):
            wert = treffer.group(0)
            if typ == "BANK" and sum(z.isdigit() for z in wert) < 10:
                continue  # sieht nur zufällig aus wie eine IBAN
            if any(wert in f["text"] for f in funde + neu):
                continue  # schon gefunden
            teil = next((f for f in funde if f["typ"] == typ and f["text"] in wert), None)
            if teil:
                teil["text"] = wert
                continue
            neu.append({"text": wert, "typ": typ, "quelle": "Sicherheitsnetz", "aktiv": True})
    return funde + neu


def zwischenablage_geschuetzt(fenster, text):
    """Kopiert Text so, dass Windows ihn nicht im Verlauf (Win + V) speichert und nicht
    mit anderen Geräten synchronisiert. Löst OSError aus, wenn das nicht klappt."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]

    def ablegen(format_nr, roh):
        speicher = kernel32.GlobalAlloc(0x0002, len(roh))  # GMEM_MOVEABLE
        if not speicher:
            raise OSError("Kein Speicher für die Zwischenablage")
        ziel = kernel32.GlobalLock(speicher)
        ctypes.memmove(ziel, roh, len(roh))
        kernel32.GlobalUnlock(speicher)
        if not user32.SetClipboardData(format_nr, speicher):
            kernel32.GlobalFree(speicher)
            raise OSError("Zwischenablage hat die Daten nicht angenommen")

    for _ in range(20):  # ein anderes Programm hält die Zwischenablage vielleicht kurz fest
        if user32.OpenClipboard(fenster):
            break
        time.sleep(0.02)
    else:
        raise OSError("Zwischenablage ist belegt")
    try:
        user32.EmptyClipboard()
        ablegen(13, (text + "\0").encode("utf-16-le"))  # CF_UNICODETEXT
        nein = (0).to_bytes(4, "little")
        for name in ("ExcludeClipboardContentFromMonitorProcessing",
                     "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"):
            ablegen(user32.RegisterClipboardFormatW(name), nein)
    finally:
        user32.CloseClipboard()


ANREDEN = {"Herr", "Frau", "Dr.", "Prof.", "Dr", "Prof"}


def _als_wort(teil):
    """Muster, das nur ganze Wörter trifft („Jana“, aber nicht „Janas“ oder „jana.w…“)."""
    return r"(?<!\w)" + re.escape(teil) + r"(?!\w)"


def personen_zusammenfassen(text, funde):
    """Gleiche Person erkennen: Vor- oder Nachname allein bekommt den Platzhalter der Person.

    - Teil gehört eindeutig zu einem vollen Namen („Jana“ → „Jana Wiesner“):
      gleicher Platzhalter (als Zusatzschreibweise „aliase“ oder, wenn das Modell
      den Teil schon einzeln gemeldet hat, über „gehoert_zu“).
    - Teil passt zu mehreren Personen („Wiesner“ bei Jana und Tobias Wiesner):
      eigener Fund, damit der Nachname trotzdem nicht stehen bleibt.
    Ändert die Liste funde direkt und gibt sie zurück.
    """
    for fund in funde:
        fund["aliase"] = []
        if fund.get("quelle") != "von Hand":
            fund.pop("gehoert_zu", None)
    namen = [f for f in funde if f["typ"] == "NAME"
             and len([w for w in f["text"].split() if w not in ANREDEN]) >= 2]
    besitzer = {}
    for fund in namen:
        woerter = [w for w in fund["text"].split() if w not in ANREDEN and len(w) >= 3]
        for teil in {woerter[0], woerter[-1]} if woerter else ():
            besitzer.setdefault(teil, set()).add(fund["text"])
    # Text ohne die vollen Namen: kommt der Teil dort noch allein vor?
    rest = text
    for name in sorted({f["text"] for f in namen}, key=len, reverse=True):
        rest = rest.replace(name, " ")
    vorhanden = {f["text"]: f for f in funde}
    for teil, eigner in sorted(besitzer.items()):
        if not (re.search(_als_wort(teil), rest) or re.search(_als_wort(teil.upper()), rest)):
            continue
        if len(eigner) == 1:
            name = next(iter(eigner))
            if teil in vorhanden:
                vorhanden[teil]["gehoert_zu"] = name
            else:
                vorhanden[name]["aliase"].append(teil)
        elif teil not in vorhanden:
            neu = {"text": teil, "typ": "NAME", "quelle": "Teilname", "aktiv": True,
                   "aliase": []}
            funde.append(neu)
            vorhanden[teil] = neu
    # Dieselben Namen in GROSSBUCHSTABEN (z. B. „MAX MUSTERMANN“ als Überschrift)
    for fund in funde:
        if fund["typ"] != "NAME":
            continue
        for schreibweise in [fund["text"], *fund["aliase"]]:
            for treffer in re.finditer(_als_wort(schreibweise), text, re.IGNORECASE):
                form = treffer.group(0)
                if (form != schreibweise and form.isupper() and form not in vorhanden
                        and form not in fund["aliase"]):
                    fund["aliase"].append(form)
    return funde


def zuordnung_bilden(text, funde):
    """Vergibt Platzhalter wie [NAME_1] in der Reihenfolge des Auftretens.

    Nur aktive (nicht abgewählte) Funde bekommen einen Platzhalter. Funde, die
    zu einer Person gehören („gehoert_zu“), bekommen deren Platzhalter.
    Rückgabe: dict {Platzhalter: echte Angabe}.
    """
    aktive = {f["text"]: f for f in funde if f.get("aktiv", True)}
    # Stellen der aktiven Angaben: ein Teil („Wiesner“) zählt erst dort, wo er
    # nicht in einer längeren Angabe („Jana Wiesner“) steckt.
    belegt = [(m.start(), m.end(), t) for t in aktive
              for m in re.finditer(re.escape(t), text)]

    def position(fund):
        stellen = []
        for s in [fund["text"], *fund.get("aliase", [])]:
            for m in re.finditer(re.escape(s), text):
                if not any(a <= m.start() and m.end() <= e and len(t) > len(s)
                           for a, e, t in belegt):
                    stellen.append(m.start())
                    break
        return min(stellen) if stellen else len(text)

    def eltern(fund):
        person = aktive.get(fund.get("gehoert_zu"))
        return person if person is not None and person is not fund else None

    zaehler = {}
    zuordnung = {}
    for fund in funde:
        fund["platzhalter"] = ""
    for fund in sorted((f for f in funde if f.get("aktiv", True)), key=position):
        if eltern(fund):
            continue
        zaehler[fund["typ"]] = zaehler.get(fund["typ"], 0) + 1
        platzhalter = f"[{fund['typ']}_{zaehler[fund['typ']]}]"
        fund["platzhalter"] = platzhalter
        zuordnung[platzhalter] = fund["text"]
    for fund in funde:
        if fund.get("aktiv", True) and eltern(fund):
            fund["platzhalter"] = eltern(fund)["platzhalter"]
    return zuordnung


def zusatz_ersetzungen(funde):
    """Weitere Schreibweisen derselben Person: {Schreibweise: Platzhalter}."""
    zusatz = {}
    for fund in funde:
        if not fund.get("aktiv", True) or not fund.get("platzhalter"):
            continue
        for alias in fund.get("aliase", []):
            zusatz[alias] = fund["platzhalter"]
        if fund.get("gehoert_zu"):
            zusatz[fund["text"]] = fund["platzhalter"]
    return zusatz


def ersetzen(text, zuordnung, zusatz=None):
    """Ersetzt alle echten Angaben in einem Durchgang durch Platzhalter.

    Längere Angaben gehen vor (z. B. die E-Mail vor dem Namen darin).
    Zusätzliche Schreibweisen (zusatz) werden nur als ganze Wörter ersetzt.
    """
    eintraege = {original: (platzhalter, False) for platzhalter, original in zuordnung.items()}
    for schreibweise, platzhalter in (zusatz or {}).items():
        eintraege.setdefault(schreibweise, (platzhalter, True))
    if not eintraege:
        return text
    muster = "|".join(_als_wort(s) if eintraege[s][1] else re.escape(s)
                      for s in sorted(eintraege, key=len, reverse=True))
    return re.sub(muster, lambda m: eintraege[m.group(0)][0], text)


PLATZHALTER_MUSTER = re.compile(r"\[\s*([A-Za-zÄÖÜäöü]+)_(\d+)\s*\]")


def zurueckuebersetzen_stellen(antwort, zuordnung):
    """Wie zurueckuebersetzen, liefert dazu die Stellen der eingesetzten Angaben.

    Rückgabe: (Text, [(Anfang, Ende, Platzhalter), …])
    """
    teile, stellen = [], []
    alt, laenge = 0, 0
    for treffer in PLATZHALTER_MUSTER.finditer(antwort):
        schluessel = f"[{treffer.group(1).upper()}_{treffer.group(2)}]"
        davor = antwort[alt:treffer.start()]
        teile.append(davor)
        laenge += len(davor)
        if schluessel in zuordnung:
            wert = zuordnung[schluessel]
            stellen.append((laenge, laenge + len(wert), schluessel))
        else:
            wert = treffer.group(0)
        teile.append(wert)
        laenge += len(wert)
        alt = treffer.end()
    teile.append(antwort[alt:])
    return "".join(teile), stellen


def zurueckuebersetzen(antwort, zuordnung):
    """Setzt die echten Angaben wieder ein.

    Rückgabe: (Text, Anzahl ersetzt, Liste unbekannter Platzhalter)
    """
    ersetzt = 0
    unbekannt = []

    def einsetzen(treffer):
        nonlocal ersetzt
        schluessel = f"[{treffer.group(1).upper()}_{treffer.group(2)}]"
        if schluessel in zuordnung:
            ersetzt += 1
            return zuordnung[schluessel]
        if treffer.group(0) not in unbekannt:
            unbekannt.append(treffer.group(0))
        return treffer.group(0)

    return PLATZHALTER_MUSTER.sub(einsetzen, antwort), ersetzt, unbekannt


# --------------------------------------------------------------------------
# Ollama (nur 127.0.0.1)
# --------------------------------------------------------------------------

class AbgebrochenFehler(Exception):
    """Die Person hat auf „Abbrechen“ geklickt."""


class Abbruch:
    """Merkt sich laufende Verbindungen zu Ollama, damit „Abbrechen“ sie trennen kann.

    Trennt die App die Verbindung, hört Ollama auf zu rechnen.
    """

    def __init__(self):
        self._sperre = threading.Lock()
        self._verbindungen = set()
        self.abgebrochen = False

    def anmelden(self, verbindung):
        with self._sperre:
            if self.abgebrochen:
                raise AbgebrochenFehler()
            self._verbindungen.add(verbindung)

    def abmelden(self, verbindung):
        with self._sperre:
            self._verbindungen.discard(verbindung)

    def abbrechen(self):
        with self._sperre:
            self.abgebrochen = True
            offen = list(self._verbindungen)
        for verbindung in offen:
            sock = verbindung.sock
            if not sock:
                continue
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:  # Windows weckt ein wartendes Lesen erst beim Schließen auf. close()
                # allein wartet, solange die Antwort noch liest – daher _real_close.
                getattr(sock, "_real_close", sock.close)()
            except OSError:
                pass


def _oeffnen(pfad, daten=None, timeout=10, abbruch=None):
    """Öffnet eine Anfrage an Ollama. Rückgabe: (Verbindung, Antwort) zum Weiterlesen."""
    ziel = urllib.parse.urlsplit(OLLAMA_URL)
    verbindung = http.client.HTTPConnection(ziel.hostname, ziel.port or 80, timeout=timeout)
    if abbruch:
        abbruch.anmelden(verbindung)
    try:
        if daten is None:
            verbindung.request("GET", pfad)
        else:
            verbindung.request("POST", pfad, body=json.dumps(daten).encode("utf-8"),
                               headers={"Content-Type": "application/json"})
        antwort = verbindung.getresponse()
    except (OSError, http.client.HTTPException) as fehler:
        _schliessen(verbindung, abbruch)
        if abbruch and abbruch.abgebrochen:
            raise AbgebrochenFehler() from fehler
        raise urllib.error.URLError(fehler) from fehler
    if antwort.status >= 400:
        inhalt = antwort.read()
        _schliessen(verbindung, abbruch)
        raise urllib.error.HTTPError(OLLAMA_URL + pfad, antwort.status, antwort.reason,
                                     antwort.headers, io.BytesIO(inhalt))
    return verbindung, antwort


def _schliessen(verbindung, abbruch=None):
    verbindung.close()
    if abbruch:
        abbruch.abmelden(verbindung)


def _anfrage(pfad, daten=None, timeout=10, abbruch=None):
    verbindung, antwort = _oeffnen(pfad, daten, timeout, abbruch)
    try:
        inhalt = antwort.read()
    except (OSError, http.client.HTTPException) as fehler:
        if abbruch and abbruch.abgebrochen:
            raise AbgebrochenFehler() from fehler
        raise urllib.error.URLError(fehler) from fehler
    finally:
        _schliessen(verbindung, abbruch)
    return json.loads(inhalt.decode("utf-8"))


def modelle_laden():
    """Nur lokale Modelle, Cloud-Modelle werden ausgeblendet."""
    daten = _anfrage("/api/tags", timeout=5)
    namen = [
        m["name"] for m in daten.get("models", [])
        if "cloud" not in m.get("name", "") and not m.get("remote_host")
    ]
    return sorted(namen)


# Ollama arbeitet hier mit 4096 Tokens für Anweisung, Text und Antwort zusammen.
# Abschnitte von höchstens 6000 Zeichen (gut 1.500 Tokens) passen sicher hinein.
ABSCHNITT_ZEICHEN = 6000


def abschnitte_bilden(text, hoechstens=ABSCHNITT_ZEICHEN):
    """Teilt lange Texte an Zeilengrenzen in Abschnitte.

    Die letzte Zeile eines Abschnitts steht auch am Anfang des nächsten, damit
    Angaben an der Grenze (z. B. Straße / Ort) nicht verloren gehen.
    """
    if len(text) <= hoechstens:
        return [text]
    teile = []
    for zeile in text.splitlines(keepends=True):
        while len(zeile) > hoechstens:  # sehr lange Zeile: an Satzende oder Leerzeichen teilen
            schnitt = max(zeile.rfind(". ", 0, hoechstens), zeile.rfind(" ", 0, hoechstens))
            schnitt = schnitt + 1 if schnitt > 0 else hoechstens
            teile.append(zeile[:schnitt])
            zeile = zeile[schnitt:]
        teile.append(zeile)
    abschnitte, aktuell, laenge = [], [], 0
    for teil in teile:
        if aktuell and laenge + len(teil) > hoechstens:
            abschnitte.append("".join(aktuell))
            letzte = aktuell[-1]
            aktuell = [letzte] if len(letzte) + len(teil) <= hoechstens else []
            laenge = sum(map(len, aktuell))
        aktuell.append(teil)
        laenge += len(teil)
    if aktuell:
        abschnitte.append("".join(aktuell))
    return abschnitte


def personendaten_finden(modell, text, abbruch=None, fortschritt=None, art=None):
    """Fragt das Modell nach Personendaten; lange Texte Abschnitt für Abschnitt.

    fortschritt(nummer, anzahl) wird vor jedem Abschnitt aufgerufen.
    art: None für Mails, sonst (Anweisung, Schema, Felder), z. B. ART_LEBENSLAUF.
    """
    abschnitte = abschnitte_bilden(text)
    funde = []
    for nummer, abschnitt in enumerate(abschnitte, 1):
        if abbruch and abbruch.abgebrochen:
            raise AbgebrochenFehler()
        if fortschritt:
            fortschritt(nummer, len(abschnitte))
        if art is None:
            funde += _abschnitt_pruefen(modell, abschnitt, abbruch)
        else:
            funde += _abschnitt_pruefen(modell, abschnitt, abbruch, art)
    return funde


def _abschnitt_pruefen(modell, text, abbruch=None, art=None):
    """Fragt das Modell nach Personendaten, Antwort im festen JSON-Format."""
    anweisung, schema, felder = art or (ANWEISUNG, SCHEMA, FELDER)
    daten = {
        "model": modell,
        "messages": [
            {"role": "system", "content": anweisung},
            {"role": "user", "content": text},
        ],
        "format": schema,
        "stream": False,
        "think": False,
        # Temperatur 0: gleichbleibende Antworten; Obergrenze gegen Endlosantworten
        "options": {"temperature": 0, "num_predict": 1000},
    }
    try:
        antwort = _anfrage("/api/chat", daten, timeout=900, abbruch=abbruch)
    except urllib.error.HTTPError as fehler:
        meldung = fehler.read().decode("utf-8", "replace")
        if "think" in meldung.lower():
            daten.pop("think")
            antwort = _anfrage("/api/chat", daten, timeout=900, abbruch=abbruch)
        else:
            raise RuntimeError(f"Ollama meldet einen Fehler: {meldung}") from fehler
    inhalt = antwort.get("message", {}).get("content", "")
    try:
        return antwort_umwandeln(json.loads(inhalt), felder)
    except json.JSONDecodeError as fehler:
        raise RuntimeError("Das Modell hat kein gültiges JSON geliefert. "
                           "Bitte noch einmal versuchen.") from fehler


def andere_modelle_entladen(modell):
    """Bei 8 GB Arbeitsspeicher passt nur ein Modell gut hinein.

    Andere geladene Modelle werden aus dem Speicher genommen (die Dateien
    bleiben auf der Festplatte), damit Windows nicht auslagern muss.
    """
    try:
        for m in _anfrage("/api/ps", timeout=5).get("models", []):
            name = m.get("name") or m.get("model")
            if name and name != modell:
                _anfrage("/api/generate", {"model": name, "keep_alive": 0}, timeout=30)
    except (OSError, ValueError):
        pass


# --------------------------------------------------------------------------
# Lebenslauf lesen: Word öffnet PDF, DOCX und DOC unsichtbar und liefert den Text
# --------------------------------------------------------------------------

# PowerShell-Skript (Word über COM, ohne Zusatzpakete). Startet ein eigenes, unsichtbares
# Word, öffnet die Datei nur zum Lesen und beendet nur dieses eigene Word wieder.
_WORD_LESEN = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
# Word-Befehle mit Referenz-Parametern (Open, Close, Quit) über InvokeMember aufrufen
function Rufe($obj, $name, [object[]]$werte) {
  [System.__ComObject].InvokeMember($name, [Reflection.BindingFlags]::InvokeMethod, $null, $obj, $werte)
}
$pfad = '<<PFAD>>'
$vorher = @(Get-Process WINWORD -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
$word = New-Object -ComObject Word.Application
$eigenes = @(Get-Process WINWORD -ErrorAction SilentlyContinue |
             Where-Object { $vorher -notcontains $_.Id } | ForEach-Object { $_.Id })
[Console]::Out.WriteLine('PID ' + ($eigenes -join ','))
[Console]::Out.Flush()
$doc = $null
try {
  $word.Visible = $false
  $word.DisplayAlerts = 0
  $m = [Type]::Missing
  # Kennwort-Platzhalter: geschützte Dateien melden einen Fehler, statt nachzufragen
  $doc = Rufe $word.Documents 'Open' @($pfad, $false, $true, $false, 'kein-kennwort', $m, $m,
                                       $m, $m, $m, $m, $false)
  $teile = New-Object System.Collections.Generic.List[string]
  $links = New-Object System.Collections.Generic.List[string]
  foreach ($story in $doc.StoryRanges) {
    $s = $story
    while ($s) {
      $teile.Add([string]$s.Text)
      foreach ($h in $s.Hyperlinks) { if ($h.Address) { $links.Add([string]$h.Address) } }
      $s = $s.NextStoryRange
    }
  }
  [Console]::Out.WriteLine('JSON ' + (ConvertTo-Json @{ ok = $true; teile = $teile.ToArray();
                                                         links = $links.ToArray() } -Compress))
} catch {
  [Console]::Out.WriteLine('JSON ' + (ConvertTo-Json @{ ok = $false; fehler = $_.Exception.Message } -Compress))
} finally {
  if ($doc) { try { Rufe $doc 'Close' @(0) | Out-Null } catch {} }
  if ($eigenes.Count) { try { Rufe $word 'Quit' @(0) | Out-Null } catch {} }
  [void][Runtime.InteropServices.Marshal]::ReleaseComObject($word)
}
"""

# Speichern: Word ersetzt im Dokument selbst (Layout bleibt) und speichert DOCX und PDF
_WORD_SPEICHERN = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Rufe($obj, $name, [object[]]$werte) {
  [System.__ComObject].InvokeMember($name, [Reflection.BindingFlags]::InvokeMethod, $null, $obj, $werte)
}
# Word-Suche: ^ verdoppeln; ein Leerzeichen trifft auch geschützte Leerzeichen (^w)
function Suchtext([string]$t) { ($t -replace '\^', '^^') -replace ' ', '^w' }
function Ersatztext([string]$t) { $t -replace '\^', '^^' }
$pfad = '<<PFAD>>'
$zielDocx = '<<DOCX>>'
$zielPdf = '<<PDF>>'
$paare = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<<PAARE>>')) | ConvertFrom-Json
$alte = @($paare | ForEach-Object { ([string]$_[0]).ToLower() })
$vorher = @(Get-Process WINWORD -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
$word = New-Object -ComObject Word.Application
$eigenes = @(Get-Process WINWORD -ErrorAction SilentlyContinue |
             Where-Object { $vorher -notcontains $_.Id } | ForEach-Object { $_.Id })
[Console]::Out.WriteLine('PID ' + ($eigenes -join ','))
[Console]::Out.Flush()
$doc = $null
try {
  $word.Visible = $false
  $word.DisplayAlerts = 0
  $m = [Type]::Missing
  $doc = Rufe $word.Documents 'Open' @($pfad, $false, $true, $false, 'kein-kennwort', $m, $m,
                                       $m, $m, $m, $m, $false)
  # Überarbeitungen annehmen und Kommentare löschen: dort können sonst Namen versteckt sein
  $doc.TrackRevisions = $false
  try { $doc.Revisions.AcceptAll() } catch {}
  try { $doc.DeleteAllComments() } catch {}
  $geschichten = New-Object System.Collections.Generic.List[object]
  foreach ($story in $doc.StoryRanges) {
    $s = $story
    while ($s) { $geschichten.Add($s); $s = $s.NextStoryRange }
  }
  # Links entfernen, die auf die Person zeigen: E-Mail, Profilseiten oder echte Angaben.
  # Nur der Link verschwindet, der sichtbare Text bleibt (und wird unten ersetzt).
  $profile = 'mailto:|linkedin\.|xing\.|facebook\.|instagram\.|twitter\.|//x\.com|github\.|tiktok\.|wa\.me|t\.me/|skype:|tel:'
  $links = 0
  foreach ($s in $geschichten) {
    for ($i = $s.Hyperlinks.Count; $i -ge 1; $i--) {
      $h = $s.Hyperlinks.Item($i)
      $ziel = ([string]$h.Address + ' ' + [string]$h.SubAddress + ' ' + [string]$h.TextToDisplay).ToLower()
      $treffer = ($ziel -match $profile) -or @($alte | Where-Object { $_ -and $ziel.Contains($_) }).Count
      if ($treffer) { $h.Delete(); $links++ }
    }
  }
  # Ersetzen in allen Textteilen: Haupttext, Kopf- und Fußzeilen, Textfelder
  foreach ($paar in $paare) {
    $alt = [string]$paar[0]
    $neu = [string]$paar[1]
    $ganzesWort = $alt -match '^\w+$'
    foreach ($s in $geschichten) {
      $f = $s.Duplicate.Find
      $f.ClearFormatting()
      $f.Replacement.ClearFormatting()
      [void](Rufe $f 'Execute' @((Suchtext $alt), $true, $ganzesWort, $false, $false, $false,
                                 $true, 0, $false, (Ersatztext $neu), 2))
    }
  }
  # Persönliche Dateieigenschaften entfernen (Autor, zuletzt gespeichert von, Firma …)
  foreach ($art in @(4, 8)) { try { [void](Rufe $doc 'RemoveDocumentInformation' @($art)) } catch {} }
  [void](Rufe $doc 'SaveAs2' @($zielDocx, 16))
  [void](Rufe $doc 'SaveAs2' @($zielPdf, 17))
  [Console]::Out.WriteLine('JSON ' + (ConvertTo-Json @{ ok = $true; links = $links } -Compress))
} catch {
  [Console]::Out.WriteLine('JSON ' + (ConvertTo-Json @{ ok = $false; fehler = $_.Exception.Message } -Compress))
} finally {
  if ($doc) { try { Rufe $doc 'Close' @(0) | Out-Null } catch {} }
  if ($eigenes.Count) { try { Rufe $word 'Quit' @(0) | Out-Null } catch {} }
  [void][Runtime.InteropServices.Marshal]::ReleaseComObject($word)
}
"""

LEBENSLAUF_ENDUNGEN = (".pdf", ".docx", ".doc", ".rtf", ".odt")
LINK_UEBERSCHRIFT = "Versteckte Link-Ziele im Dokument (werden beim Speichern entfernt):"


def word_vorhanden():
    """True, wenn Microsoft Word installiert ist."""
    import winreg
    for wurzel in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(wurzel, r"SOFTWARE\Microsoft\Windows\CurrentVersion"
                                        r"\App Paths\Winword.exe"):
                return True
        except OSError:
            continue
    return False


def word_text_saeubern(text):
    """Word-Steuerzeichen (Tabellenzellen, Umbrüche, Seitenwechsel) in normale Zeilen."""
    text = text.replace("\r\x07", "\n").replace("\x07", "\n")
    text = text.replace("\r", "\n").replace("\x0b", "\n").replace("\x0c", "\n")
    text = text.replace("\x1e", "-").replace("\x1f", "").replace("\xa0", " ")
    text = re.sub(r"[\x00-\x08\x0e-\x1d]", "", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


@contextlib.contextmanager
def _pdf_hinweis_aus(aktiv):
    """Schaltet Words Hinweis „Word konvertiert jetzt Ihre PDF-Datei …“ nur für die Dauer
    des Lesens ab (im eigenen Benutzerkonto) und stellt den alten Wert immer wieder her."""
    if not aktiv:
        yield
        return
    import winreg
    schluessel = r"Software\Microsoft\Office\16.0\Word\Options"
    name = "DisableConvertPdfWarning"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, schluessel) as k:
        try:
            alt = winreg.QueryValueEx(k, name)
        except FileNotFoundError:
            alt = None
        winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, 1)
    try:
        yield
    finally:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, schluessel) as k:
            if alt is None:
                try:
                    winreg.DeleteValue(k, name)
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(k, name, 0, alt[1], alt[0])


def _powershell(skript, timeout):
    """Führt ein PowerShell-Skript aus. Rückgabe: (Ausgabe, eigene Word-Prozessnummern)."""
    import base64
    befehl = base64.b64encode(skript.encode("utf-16-le")).decode("ascii")
    prozess = subprocess.Popen(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", befehl],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        ausgabe, _ = prozess.communicate(timeout=timeout)
        zeitueberschreitung = False
    except subprocess.TimeoutExpired:
        prozess.kill()
        ausgabe, _ = prozess.communicate()
        zeitueberschreitung = True
    ausgabe = ausgabe.decode("utf-8", "replace")
    pids = []
    for zeile in ausgabe.splitlines():
        if zeile.startswith("PID "):
            pids = [int(p) for p in zeile[4:].split(",") if p.strip().isdigit()]
    if zeitueberschreitung:
        for pid in pids:  # nur das eigene, unsichtbare Word beenden
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        raise RuntimeError("Word hat nicht rechtzeitig geantwortet. Bitte noch einmal versuchen.")
    return ausgabe


def lebenslauf_lesen(pfad, timeout=180):
    """Liest den Text eines Lebenslaufs (PDF, DOCX, DOC …) über Word.

    Kopf- und Fußzeilen sowie Textfelder sind dabei (dort stehen oft die Kontaktdaten).
    """
    if not os.path.isfile(pfad):
        raise RuntimeError("Die Datei wurde nicht gefunden.")
    if not word_vorhanden():
        raise RuntimeError("Für Lebensläufe wird Microsoft Word benötigt. "
                           "Word ist auf diesem Rechner nicht installiert.")
    # Word öffnet nie das Original, sondern eine Kopie mit zufälligem Namen: Das Original
    # bleibt unberührt, und Word bezieht keine frühere Panne („schwerwiegender Fehler beim
    # letzten Öffnen“) auf die Datei. Die Kopie wird danach gelöscht.
    ordner = tempfile.mkdtemp(prefix="dsf_")
    kopie = os.path.join(ordner, f"{uuid.uuid4().hex}{os.path.splitext(pfad)[1].lower()}")
    try:
        shutil.copyfile(pfad, kopie)
        with _pdf_hinweis_aus(kopie.endswith(".pdf")):
            skript = _WORD_LESEN.replace("<<PFAD>>", kopie.replace("'", "''"))
            ausgabe = _powershell(skript, timeout)
    finally:
        shutil.rmtree(ordner, ignore_errors=True)
    zeile = next((z for z in ausgabe.splitlines() if z.startswith("JSON ")), None)
    if not zeile:
        raise RuntimeError("Word hat keine Antwort geliefert.")
    daten = json.loads(zeile[5:])
    if not daten.get("ok"):
        meldung = str(daten.get("fehler", ""))
        if "kennwort" in meldung.lower() or "password" in meldung.lower():
            raise RuntimeError("Die Datei ist kennwortgeschützt und kann nicht gelesen werden.")
        raise RuntimeError(f"Word konnte die Datei nicht öffnen: {meldung}")
    teile = daten.get("teile") or []
    if isinstance(teile, str):
        teile = [teile]
    text = word_text_saeubern("\n\n".join(t for t in teile if t and t.strip()))
    links = daten.get("links") or []
    if isinstance(links, str):
        links = [links]
    # Link-Ziele stehen nicht im sichtbaren Text, können aber Namen enthalten
    # (z. B. linkedin.com/in/vorname-nachname): anzeigen, damit sie geprüft werden.
    versteckt = sorted({re.sub(r"^mailto:", "", l, flags=re.IGNORECASE) for l in links}
                       - set(re.findall(r"\S+", text)))
    if versteckt:
        text += "\n\n" + LINK_UEBERSCHRIFT + "\n" + "\n".join(versteckt)
    if len(re.sub(r"\W", "", text)) < 20:
        raise RuntimeError("In der Datei wurde kein Text gefunden – vermutlich ein "
                           "eingescannter Lebenslauf (nur Bild). Das geht leider nicht.")
    return text


def _json_zeile(ausgabe):
    zeile = next((z for z in ausgabe.splitlines() if z.startswith("JSON ")), None)
    if not zeile:
        raise RuntimeError("Word hat keine Antwort geliefert.")
    return json.loads(zeile[5:])


def lebenslauf_speichern(original, paare, ziel_docx, timeout=300):
    """Ersetzt die Angaben über Word im Dokument selbst und speichert DOCX und PDF.

    Das Original wird nie verändert (Word arbeitet an einer Kopie). Rückgabe:
    (Pfad DOCX, Pfad PDF, Zahl entfernter Links).
    """
    if not word_vorhanden():
        raise RuntimeError("Zum Speichern wird Microsoft Word benötigt.")
    ziel_docx = os.path.abspath(ziel_docx)
    if not ziel_docx.lower().endswith(".docx"):
        ziel_docx += ".docx"
    ziel_pdf = os.path.splitext(ziel_docx)[0] + ".pdf"
    quelle = os.path.normcase(os.path.abspath(original))
    if quelle in (os.path.normcase(ziel_docx), os.path.normcase(ziel_pdf)):
        raise RuntimeError("So würde der Original-Lebenslauf überschrieben. "
                           "Bitte einen anderen Dateinamen wählen.")
    daten_paare = base64.b64encode(json.dumps(
        [[alt, neu] for alt, neu in paare], ensure_ascii=False).encode("utf-8")).decode("ascii")
    ordner = tempfile.mkdtemp(prefix="dsf_")
    kopie = os.path.join(ordner, f"{uuid.uuid4().hex}{os.path.splitext(original)[1].lower()}")
    try:
        shutil.copyfile(original, kopie)
        with _pdf_hinweis_aus(kopie.endswith(".pdf")):
            skript = (_WORD_SPEICHERN.replace("<<PFAD>>", kopie.replace("'", "''"))
                      .replace("<<DOCX>>", ziel_docx.replace("'", "''"))
                      .replace("<<PDF>>", ziel_pdf.replace("'", "''"))
                      .replace("<<PAARE>>", daten_paare))
            daten = _json_zeile(_powershell(skript, timeout))
    finally:
        shutil.rmtree(ordner, ignore_errors=True)
    if not daten.get("ok"):
        raise RuntimeError(f"Word konnte nicht speichern: {daten.get('fehler', '')}")
    return ziel_docx, ziel_pdf, int(daten.get("links") or 0)


def docx_inhalt(pfad):
    """Text aller Teile einer DOCX-Datei, auch Kopf-/Fußzeilen, Link-Ziele und
    Dateieigenschaften – ohne Word, direkt aus der ZIP-Datei."""
    import html
    import zipfile
    teile = []
    with zipfile.ZipFile(pfad) as archiv:
        for name in archiv.namelist():
            if not name.endswith((".xml", ".rels")):
                continue
            inhalt = archiv.read(name).decode("utf-8", "replace")
            if name.endswith(".rels"):
                teile += re.findall(r'Target="([^"]*)"', inhalt)
            else:
                inhalt = re.sub(r"</w:p>|<w:br/>|<w:tab/>", "\n", inhalt)
                teile.append(html.unescape(re.sub(r"<[^>]+>", "", inhalt)))
    return "\n".join(teile)


def lebenslauf_gegenpruefen(ziel_docx, ziel_pdf, werte):
    """Liest die neuen Dateien und meldet echte Angaben, die noch darin stehen.

    Rückgabe: {"Word-Datei": [...], "PDF": [...]} (leere Listen = alles weg).
    """
    ergebnis = {"Word-Datei": reste_finden(docx_inhalt(ziel_docx), werte)}
    try:
        ergebnis["PDF"] = reste_finden(lebenslauf_lesen(ziel_pdf), werte)
    except RuntimeError as fehler:
        ergebnis["PDF"] = [f"(nicht prüfbar: {fehler})"]
    return ergebnis


# --------------------------------------------------------------------------
# Startklar: Ollama bei Bedarf starten und das Modell vorladen
# --------------------------------------------------------------------------

VORLADEN_HALTEN = "10m"  # so lange bleibt ein vorgeladenes Modell im Arbeitsspeicher


def ollama_pfade():
    """Wo Ollama für den eigenen Benutzer installiert ist: (App mit Symbol, Server)."""
    ordner = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Ollama")
    return os.path.join(ordner, "ollama app.exe"), os.path.join(ordner, "ollama.exe")


def ollama_laeuft():
    try:
        _anfrage("/api/version", timeout=2)
        return True
    except (OSError, ValueError):
        return False


def _warten_bis_bereit(sekunden):
    ende = time.monotonic() + sekunden
    while time.monotonic() < ende:
        if ollama_laeuft():
            return True
        time.sleep(1)
    return False


def ollama_starten(warten=45):
    """Startet Ollama, falls es nicht läuft. Rückgabe: "lief", "gestartet",
    "fehlt" (nicht installiert) oder "keine_antwort"."""
    if ollama_laeuft():
        return "lief"
    app, server = ollama_pfade()
    if not os.path.exists(app) and not os.path.exists(server):
        return "fehlt"
    if os.path.exists(app):
        os.startfile(app)  # wie ein Klick im Startmenü (mit Lama in der Taskleiste)
        if _warten_bis_bereit(warten):
            return "gestartet"
    # Läuft die App schon, aber ihr Hintergrunddienst nicht: Dienst selbst starten.
    if os.path.exists(server):
        subprocess.Popen([server, "serve"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=subprocess.CREATE_NO_WINDOW
                         | subprocess.DETACHED_PROCESS)
        if _warten_bis_bereit(20):
            return "gestartet"
    return "keine_antwort"


def modell_geladen(modell):
    """True, wenn das Modell gerade im Arbeitsspeicher liegt."""
    try:
        return any(m.get("name") == modell or m.get("model") == modell
                   for m in _anfrage("/api/ps", timeout=3).get("models", []))
    except (OSError, ValueError):
        return False


def modell_vorladen(modell):
    """Lädt das Modell in den Arbeitsspeicher, ohne etwas zu fragen."""
    andere_modelle_entladen(modell)
    _anfrage("/api/generate", {"model": modell, "keep_alive": VORLADEN_HALTEN}, timeout=300)


def prozessor_anzeige(modell):
    """Wie die Spalte PROCESSOR in 'ollama ps': CPU, GPU oder geteilt."""
    try:
        for m in _anfrage("/api/ps", timeout=5).get("models", []):
            if m.get("name") == modell or m.get("model") == modell:
                gesamt = m.get("size") or 0
                vram = m.get("size_vram") or 0
                if gesamt <= 0 or vram <= 0:
                    return "100 % CPU"
                if vram >= gesamt:
                    return "100 % GPU"
                gpu = round(vram / gesamt * 100)
                return f"{100 - gpu} %/{gpu} % CPU/GPU"
    except (OSError, ValueError):
        pass
    return "unbekannt"


# --------------------------------------------------------------------------
# CPU- und GPU-Auslastung messen (Windows-Leistungsindikatoren, ohne Zusatzpakete)
# --------------------------------------------------------------------------

class _Wert(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("doubleValue", ctypes.c_double)]


class _Eintrag(ctypes.Structure):
    _fields_ = [("szName", wintypes.LPWSTR), ("FmtValue", _Wert)]


class Auslastung:
    """Liest CPU gesamt und GPU (wie im Task-Manager: stärkste Engine-Art)."""

    FORMAT_DOUBLE = 0x200

    def __init__(self):
        self.pdh = ctypes.WinDLL("pdh")
        self.abfrage = wintypes.HANDLE()
        if self.pdh.PdhOpenQueryW(None, 0, ctypes.byref(self.abfrage)) != 0:
            raise OSError("PDH nicht verfügbar")
        self.cpu = wintypes.HANDLE()
        self.gpu = wintypes.HANDLE()
        self.pdh.PdhAddEnglishCounterW(
            self.abfrage, r"\Processor(_Total)\% Processor Time", 0, ctypes.byref(self.cpu))
        if self.pdh.PdhAddEnglishCounterW(
                self.abfrage, r"\GPU Engine(*)\Utilization Percentage", 0,
                ctypes.byref(self.gpu)) != 0:
            self.gpu = None
        self.pdh.PdhCollectQueryData(self.abfrage)

    def lesen(self):
        self.pdh.PdhCollectQueryData(self.abfrage)
        wert = _Wert()
        self.pdh.PdhGetFormattedCounterValue(
            self.cpu, self.FORMAT_DOUBLE, None, ctypes.byref(wert))
        cpu = wert.doubleValue
        gpu = None
        if self.gpu:
            groesse = wintypes.DWORD(0)
            anzahl = wintypes.DWORD(0)
            self.pdh.PdhGetFormattedCounterArrayW(
                self.gpu, self.FORMAT_DOUBLE, ctypes.byref(groesse), ctypes.byref(anzahl), None)
            if groesse.value:
                puffer = (ctypes.c_byte * groesse.value)()
                if self.pdh.PdhGetFormattedCounterArrayW(
                        self.gpu, self.FORMAT_DOUBLE, ctypes.byref(groesse),
                        ctypes.byref(anzahl), puffer) == 0:
                    eintraege = ctypes.cast(puffer, ctypes.POINTER(_Eintrag))
                    je_art = {}
                    for i in range(anzahl.value):
                        name = eintraege[i].szName or ""
                        art = name.split("engtype_")[-1]
                        je_art[art] = je_art.get(art, 0.0) + eintraege[i].FmtValue.doubleValue
                    gpu = min(100.0, max(je_art.values(), default=0.0))
            else:
                gpu = 0.0
        return cpu, gpu

    def schliessen(self):
        self.pdh.PdhCloseQuery(self.abfrage)


def _messen(stopp, werte):
    try:
        messung = Auslastung()
    except OSError:
        return
    try:
        while not stopp.wait(0.5):
            try:
                werte.append(messung.lesen())
            except OSError:
                pass
    finally:
        messung.schliessen()


def mit_messung(modell, aufgabe):
    """Führt aufgabe() aus und misst Dauer, CPU, GPU und wo das Modell lief."""
    andere_modelle_entladen(modell)
    stopp = threading.Event()
    werte = []
    messfaden = threading.Thread(target=_messen, args=(stopp, werte), daemon=True)
    messfaden.start()
    start = time.perf_counter()
    try:
        ergebnis = aufgabe()
    finally:
        dauer = time.perf_counter() - start
        stopp.set()
        messfaden.join(2)
    cpu = [c for c, _ in werte if c is not None]
    gpu = [g for _, g in werte if g is not None]
    return ergebnis, {
        "dauer": dauer,
        "prozessor": prozessor_anzeige(modell),
        "cpu": (sum(cpu) / len(cpu), max(cpu)) if cpu else None,
        "gpu": (sum(gpu) / len(gpu), max(gpu)) if gpu else None,
    }


def durchlauf(modell, text, abbruch=None, fortschritt=None):
    """Ein Bereinigungs-Durchlauf mit Zeit- und Auslastungsmessung.

    Nach dem Modell prüft das Sicherheitsnetz feste Formate (E-Mail, IBAN, IP, @-Namen).
    """
    roh, messung = mit_messung(
        modell, lambda: personendaten_finden(modell, text, abbruch, fortschritt))
    vom_modell = funde_pruefen(text, roh)
    funde = sicherheitsnetz(text, vom_modell)
    return {"funde": funde, "roh_anzahl": len(roh), "modell_anzahl": len(vom_modell),
            "netz_anzahl": len(funde) - len(vom_modell), "text": text,
            "abschnitte": len(abschnitte_bilden(text)), **messung}


# --------------------------------------------------------------------------
# Lebensläufe: nur die Angaben zur Person ersetzen, Stationen und Ausbildung bleiben
# --------------------------------------------------------------------------

# Feld: (Art, Beschreibung für das Modell, Rolle)
FELDER_LEBENSLAUF = {
    "kandidat_name": ("NAME", "Vor- und Nachname der Person, der der Lebenslauf gehört",
                      "kandidat"),
    "anschrift": ("ADRESSE", "Wohnanschrift dieser Person: Straße mit Hausnummer, "
                             "Postleitzahl mit Ort", "kandidat"),
    "telefon": ("TELEFON", "Telefon- und Handynummern dieser Person", "kandidat"),
    "geburtsdatum": ("GEBURTSDATUM", "Geburtsdatum dieser Person", "kandidat"),
    "email": ("EMAIL", "E-Mail-Adressen dieser Person", "kandidat"),
    "profil_links": ("ONLINE", "LinkedIn-, Xing- und andere Profil- oder Webseiten-Links "
                               "dieser Person", "kandidat"),
    "referenz_namen": ("NAME", "Namen von Referenzpersonen, Ansprechpartnern oder "
                               "Vorgesetzten, ohne Titel wie Dr.", "referenz"),
    "referenz_telefon": ("TELEFON", "Telefonnummern von Referenzpersonen", "referenz"),
}

ANWEISUNG_LEBENSLAUF = (
    "Der Text ist ein Lebenslauf. Finde die persönlichen Angaben und trage jede Angabe "
    "wörtlich und ohne Zusatzwörter in das passende Feld ein:\n"
    + "\n".join(f"- {feld}: {angaben[1]}" for feld, angaben in FELDER_LEBENSLAUF.items())
    + "\nNicht eintragen: Firmen und Arbeitgeber, Schulen, Hochschulen, Abschlüsse, Berufs- "
      "und Positionsbezeichnungen, Zeiträume und Jahreszahlen von Stationen, Orte von "
      "Arbeitgebern oder Schulen, Kenntnisse. Leere Felder bleiben []. Antworte nur mit JSON."
)

SCHEMA_LEBENSLAUF = {
    "type": "object",
    "properties": {feld: {"type": "array", "items": {"type": "string"}}
                   for feld in FELDER_LEBENSLAUF},
    "required": list(FELDER_LEBENSLAUF),
}

ART_LEBENSLAUF = (ANWEISUNG_LEBENSLAUF, SCHEMA_LEBENSLAUF, FELDER_LEBENSLAUF)

LINK_MUSTER = re.compile(r"(?:https?://|www\.)[^\s<>\"']+"
                         r"|\b(?:linkedin\.com|xing\.com)/[^\s<>\"']+", re.IGNORECASE)
GEBURT_VORSATZ = re.compile(r"\b(?:geb(?:oren|\.)?\s*am|geb\.)\s*$", re.IGNORECASE)
GEBURT_MUSTER = re.compile(r"\b(?:geb(?:oren|\.)?(?:\s+am)?|Geburtsdatum)\s*:?\s*"
                           r"(\d{1,2}\.\s?\d{1,2}\.\s?(?:19|20)\d{2})", re.IGNORECASE)

# Sprechender Ersatz je Art (Namen und Geburtsdatum werden eigens behandelt)
ERSATZ_LEBENSLAUF = {"ADRESSE": "Anschrift auf Anfrage", "TELEFON": "auf Anfrage",
                     "EMAIL": "auf Anfrage", "ONLINE": "auf Anfrage", "BANK": "auf Anfrage",
                     "KENNNUMMER": "auf Anfrage"}


def lebenslauf_filtern(funde):
    """Verwirft Funde, die Stationen beschädigen würden: eine „Anschrift“ ohne Hausnummer
    oder Postleitzahl ist meist nur ein Ort (z. B. „Köln“ steht auch bei der Universität)."""
    return [f for f in funde if f["typ"] != "ADRESSE" or re.search(r"\d", f["text"])]


def lebenslauf_netz(text, funde):
    """Sicherheitsnetz für Lebensläufe: E-Mail, @-Namen, IP, IBAN, Links, Geburtsdatum."""
    funde = sicherheitsnetz(text, funde)
    for treffer in LINK_MUSTER.finditer(text):
        wert = treffer.group(0).rstrip(".,;:)")
        if any(wert in f["text"] for f in funde):
            continue
        teil = next((f for f in funde if f["typ"] == "ONLINE" and f["text"] in wert), None)
        if teil:
            teil["text"] = wert
        else:
            funde.append({"text": wert, "typ": "ONLINE", "rolle": "kandidat",
                          "quelle": "Sicherheitsnetz", "aktiv": True})
    for treffer in GEBURT_MUSTER.finditer(text):
        wert = treffer.group(1)
        if not any(wert in f["text"] for f in funde):
            funde.append({"text": wert, "typ": "GEBURTSDATUM", "rolle": "kandidat",
                          "quelle": "Sicherheitsnetz", "aktiv": True})
    return funde


def lebenslauf_ersatz_setzen(text, funde):
    """Setzt in jedem aktiven Fund den sprechenden Ersatz (Feld „ersatz“).

    Vorher personen_zusammenfassen() aufrufen, damit Vor- oder Nachname allein
    denselben Ersatz bekommen wie die ganze Person.
    """
    def stelle(fund):
        position = text.find(fund["text"])
        return position if position >= 0 else len(text)

    for fund in funde:
        fund["ersatz"] = ""
    aktiv = [f for f in funde if f.get("aktiv", True)]
    referenzen = sorted((f for f in aktiv if f["typ"] == "NAME" and f.get("rolle") == "referenz"
                         and not f.get("gehoert_zu")), key=stelle)
    for nummer, fund in enumerate(referenzen, 1):
        fund["ersatz"] = f"Referenz {nummer}"
    for fund in aktiv:
        if fund["ersatz"] or fund.get("gehoert_zu"):
            continue
        if fund["typ"] == "NAME":
            fund["ersatz"] = ("Name auf Anfrage" if fund.get("quelle") == "Teilname"
                              else "Kandidat/in")
        elif fund["typ"] == "GEBURTSDATUM":
            jahr = re.search(r"(?:19|20)\d{2}", fund["text"])
            fund["ersatz"] = f"Jahrgang {jahr.group(0)}" if jahr else "Geburtsdatum auf Anfrage"
        else:
            fund["ersatz"] = ERSATZ_LEBENSLAUF.get(fund["typ"], "auf Anfrage")
    nach_text = {f["text"]: f for f in aktiv}
    for fund in aktiv:
        if fund.get("gehoert_zu") in nach_text:
            fund["ersatz"] = nach_text[fund["gehoert_zu"]]["ersatz"]
    return funde


def _lebenslauf_treffer(text, funde):
    """Alle zu ersetzenden Stellen: [(Anfang, Ende, Ersatz)] – nur ganze Wörter, längere
    Angaben zuerst; „geboren am 14.05.1987“ wird als Ganzes zu „Jahrgang 1987“."""
    eintraege, geburt = {}, set()
    for fund in funde:
        if not fund.get("aktiv", True) or not fund.get("ersatz"):
            continue
        eintraege.setdefault(fund["text"], fund["ersatz"])
        if fund["typ"] == "GEBURTSDATUM":
            geburt.add(fund["text"])
        for alias in fund.get("aliase", []):
            eintraege.setdefault(alias, fund["ersatz"])
    if not eintraege:
        return []
    muster = "|".join(_als_wort(s) for s in sorted(eintraege, key=len, reverse=True))
    treffer_liste, alt = [], 0
    for treffer in re.finditer(muster, text):
        anfang = treffer.start()
        if treffer.group(0) in geburt:
            vorsatz = GEBURT_VORSATZ.search(text[alt:anfang])
            if vorsatz:
                anfang = alt + vorsatz.start()
        ersatz = eintraege[treffer.group(0)]
        # Anschrift in zwei Teilen (Straße / PLZ Ort) direkt hintereinander: nur einmal Ersatz
        if (treffer_liste and ersatz == ERSATZ_LEBENSLAUF["ADRESSE"]
                and treffer_liste[-1][2] in (ersatz, "")
                and not text[alt:anfang].strip(" ,;\n\t")):
            ersatz = ""
        treffer_liste.append((anfang, treffer.end(), ersatz))
        alt = treffer.end()
    return treffer_liste


def lebenslauf_ersetzen(text, funde):
    """Ersetzt alle aktiven Funde (und ihre Kurzformen) durch ihren Ersatz.

    Rückgabe: (Text, [(Anfang, Ende)] des Ersatzes im neuen Text).
    """
    teile, stellen, alt, laenge = [], [], 0, 0
    for anfang, ende, ersatz in _lebenslauf_treffer(text, funde):
        davor = text[alt:anfang]
        if not ersatz:  # zweiter Teil einer Anschrift: samt Trennzeichen davor entfernen
            davor = ""
        teile += [davor, ersatz]
        if ersatz:
            stellen.append((laenge + len(davor), laenge + len(davor) + len(ersatz)))
        laenge += len(davor) + len(ersatz)
        alt = ende
    teile.append(text[alt:])
    return "".join(teile), stellen


def lebenslauf_ersetzungen(text, funde):
    """Liste [(alt, neu)] für Word, längste zuerst – genau die Stellen der Vorschau.

    Word sucht nur innerhalb einer Zeile: Angaben über mehrere Zeilen (z. B. Straße /
    Ort) werden zerlegt, die erste Zeile bekommt den Ersatz, die weiteren werden leer.
    """
    paare = {}
    for anfang, ende, ersatz in _lebenslauf_treffer(text, funde):
        zeilen = [z.strip() for z in text[anfang:ende].split("\n") if z.strip()]
        for nummer, zeile in enumerate(zeilen):
            paare.setdefault(zeile, ersatz if nummer == 0 else "")
    return sorted(paare.items(), key=lambda paar: len(paar[0]), reverse=True)


def lebenslauf_werte(funde):
    """Alle echten Angaben (aktive Funde und Kurzformen) für die Gegenprüfung."""
    werte = set()
    for fund in funde:
        if fund.get("aktiv", True) and fund.get("ersatz"):
            for wert in [fund["text"], *fund.get("aliase", [])]:
                werte.update(z.strip() for z in wert.split("\n") if len(z.strip()) >= 2)
    return sorted(werte, key=len, reverse=True)


def reste_finden(text, werte):
    """Welche echten Angaben stehen noch im Text? (ganze Wörter, ohne Groß/Klein)"""
    return [w for w in werte if re.search(_als_wort(w), text, re.IGNORECASE)]


def lebenslauf_durchlauf(modell, text, abbruch=None, fortschritt=None):
    """Wie durchlauf(), aber mit der Anweisung für Lebensläufe."""
    roh, messung = mit_messung(modell, lambda: personendaten_finden(
        modell, text, abbruch, fortschritt, art=ART_LEBENSLAUF))
    vom_modell = lebenslauf_filtern(funde_pruefen(text, roh))
    funde = lebenslauf_netz(text, [dict(f) for f in vom_modell])
    return {"funde": funde, "roh_anzahl": len(roh), "modell_anzahl": len(vom_modell),
            "netz_anzahl": len(funde) - len(vom_modell), "text": text,
            "abschnitte": len(abschnitte_bilden(text)), **messung}


ENTWURF_ANWEISUNG = (
    "Du bist der Kundenservice eines kleinen Online-Shops. Du bekommst die Mail einer "
    "Kundin oder eines Kunden. Schreibe die ANTWORT DES SHOPS an diese Person: kurz, "
    "freundlich, auf Deutsch, in der Sie-Form.\n"
    "Regeln:\n"
    "- Sprich die Person mit dem Platzhalter an, mit dem sie die Mail unterschrieben hat, "
    "z. B. „Guten Tag [NAME_1],“.\n"
    "- Platzhalter wie [NAME_1], [ADRESSE_1] oder [KENNNUMMER_1] genau so übernehmen, nie "
    "ändern oder ausschreiben. Keine neuen Platzhalter erfinden.\n"
    "- Keine Daten, Termine, Beträge oder Zusagen erfinden, die nicht in der Mail stehen. "
    "Sag zu, dass sich der Shop kümmert und sich meldet.\n"
    "- Telefonnummer und E-Mail der Kundin gehören ihr, nicht dem Shop.\n"
    "- Unterschreibe mit „Ihr Kundenservice“.\n"
    "- Höchstens 100 Wörter. Nur den Antworttext ausgeben, ohne Betreff."
)


def antwort_entwerfen(modell, text, stueck, abbruch=None):
    """Lässt das lokale Modell eine Antwort schreiben; stueck(teil) erhält jedes neue Textstück."""
    daten = {
        "model": modell,
        "messages": [
            {"role": "system", "content": ENTWURF_ANWEISUNG},
            {"role": "user", "content": "Mail der Kundin oder des Kunden:\n\n" + text
                                        + "\n\nSchreibe jetzt die Antwort des Shops."},
        ],
        "stream": True,
        "think": False,
        "options": {"temperature": 0, "num_predict": 450},
    }

    try:
        verbindung, antwort = _oeffnen("/api/chat", daten, timeout=900, abbruch=abbruch)
    except urllib.error.HTTPError as fehler:
        meldung = fehler.read().decode("utf-8", "replace")
        if "think" not in meldung.lower():
            raise RuntimeError(f"Ollama meldet einen Fehler: {meldung}") from fehler
        daten.pop("think")
        verbindung, antwort = _oeffnen("/api/chat", daten, timeout=900, abbruch=abbruch)
    try:
        for zeile in antwort:
            if not zeile.strip():
                continue
            teil = json.loads(zeile.decode("utf-8"))
            if teil.get("error"):
                raise RuntimeError(f"Ollama meldet einen Fehler: {teil['error']}")
            inhalt = teil.get("message", {}).get("content", "")
            if inhalt:
                stueck(inhalt)
            if teil.get("done"):
                break
    except (OSError, http.client.HTTPException, ValueError) as fehler:
        if abbruch and abbruch.abgebrochen:
            raise AbgebrochenFehler() from fehler
        raise
    finally:
        _schliessen(verbindung, abbruch)
    if abbruch and abbruch.abgebrochen:
        raise AbgebrochenFehler()


def erfundene_namen(entwurf):
    """Findet „Frau X“ / „Herr X“ ohne Platzhalter: dann hat das Modell einen Namen erfunden."""
    return sorted({m.group(0) for m in
                   re.finditer(r"\b(?:Frau|Herr|Herrn)\s+(?!\[)[A-ZÄÖÜ][\wäöüß-]+", entwurf)})


# Telefonnummern nur für die Prüfung der Cloud-Antwort (beim Bereinigen findet sie das Modell)
TELEFON_MUSTER = re.compile(r"(?<![\w+])(?:\+\d{2}|0)\d[\d /-]{4,}\d(?![\w])")


def antwort_pruefen(antwort, zuordnung):
    """Sucht in der Antwort einer KI (mit Platzhaltern) nach Angaben, die nicht von der
    Person stammen: erfundene Namen, E-Mails, Telefon, IBAN, IP, @-Namen.

    Rückgabe: Liste [(Art zur Anzeige, Text)] in der Reihenfolge im Text.
    """
    echte = set(zuordnung.values())
    gefunden = [(m.start(), "Name", m.group(0))
                for m in re.finditer(r"\b(?:Frau|Herr|Herrn)\s+(?!\[)[A-ZÄÖÜ][\wäöüß-]+", antwort)]
    for fund in sicherheitsnetz(antwort, []):
        gefunden.append((antwort.find(fund["text"]), TYPEN[fund["typ"]], fund["text"]))
    for m in TELEFON_MUSTER.finditer(antwort):
        if sum(z.isdigit() for z in m.group(0)) >= 7 and not any(
                m.group(0) in text for _, _, text in gefunden):
            gefunden.append((m.start(), "Telefon", m.group(0).strip()))
    ergebnis = []
    for _, art, text in sorted(gefunden):
        if text not in echte and (art, text) not in ergebnis:
            ergebnis.append((art, text))
    return ergebnis


def entwurf_durchlauf(modell, text, stueck, abbruch=None):
    """Antwortentwurf mit Zeit- und Auslastungsmessung."""
    _, messung = mit_messung(modell, lambda: antwort_entwerfen(modell, text, stueck, abbruch))
    return messung


def zahl(wert, stellen=0):
    return f"{wert:.{stellen}f}".replace(".", ",")


# --------------------------------------------------------------------------
# Fenster (Gestaltung angelehnt an hilos und brand.ai: warm, ruhig, Pillen)
# --------------------------------------------------------------------------

import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk

from figuren import FIGUREN, SYMBOL

KARTE = "#FFFFFF"
TEXT = "#141414"
MARKIERT = "#FBEFC6"      # Funde im Originaltext (wie Textmarker)
WARNUNG = "#8A3B12"

# Farbwelten: Hintergrund, leise Schrift (Kontrast > 4,5 : 1), Linien, Punkte,
# Darüberfahren, helle Knopffläche, Zeilen in der Notiz
FARBWELTEN = {
    "Salbei": {"HINTERGRUND": "#DCE6DA", "LEISE": "#4B574E", "LINIE": "#C9D6C6",
               "PUNKT": "#A9BCA6", "SCHWEBEN": "#CBD9C8", "HELL": "#F0F5EE",
               "NOTIZ": "#DCE4DA"},
    "Rosé": {"HINTERGRUND": "#F5DCD6", "LEISE": "#6B4A44", "LINIE": "#E6C6BF",
             "PUNKT": "#D9A99E", "SCHWEBEN": "#EDCBC3", "HELL": "#FBF0ED",
             "NOTIZ": "#F1DDD8"},
    "Butter": {"HINTERGRUND": "#F6ECC9", "LEISE": "#5E5232", "LINIE": "#E6D9AC",
               "PUNKT": "#D4C285", "SCHWEBEN": "#EDE0B4", "HELL": "#FBF6E6",
               "NOTIZ": "#F0E7C9"},
    "Himmel": {"HINTERGRUND": "#DCE6F2", "LEISE": "#44546A", "LINIE": "#C5D3E5",
               "PUNKT": "#A6B9D3", "SCHWEBEN": "#CAD8EA", "HELL": "#EFF4FA",
               "NOTIZ": "#DCE4EF"},
}
FARBWELT = "Salbei"
HINTERGRUND = LEISE = LINIE = PUNKT = SCHWEBEN = HELL = NOTIZ = ""


def farbwelt_setzen(name):
    """Setzt die Farben der gewählten Farbwelt (gilt für alles, was danach gezeichnet wird)."""
    global FARBWELT
    FARBWELT = name
    globals().update(FARBWELTEN[name])


farbwelt_setzen("Salbei")

FAKTOR = 1.0              # Bildschirm-Skalierung, wird in main() gesetzt


def px(n):
    return max(1, int(round(n * FAKTOR)))


_FIGURBILDER = {}


def figur(name, hoehe):
    """Figur aus figuren.py als Bild in der gewünschten Höhe (Pixel)."""
    schluessel = (name, hoehe)
    if schluessel not in _FIGURBILDER:
        try:
            _FIGURBILDER[schluessel] = tk.PhotoImage(
                data=FIGUREN[name], format=f"svg -scaletoheight {hoehe}")
        except tk.TclError:  # ältere Tk-Version ohne SVG: dann ohne Figur
            _FIGURBILDER[schluessel] = None
    return _FIGURBILDER[schluessel]


def ollama_symbol(hoehe):
    """Das Lama-Symbol aus der Ollama-Installation, sauber verkleinert.

    Wird nur angezeigt, nicht mitgeliefert: Es ist das Zeichen von Ollama und
    kommt deshalb direkt aus deren Ordner. Fehlt es, gibt es None zurück.
    """
    try:
        pfad = os.path.join(os.path.dirname(ollama_pfade()[0]), "app.ico")
        with open(pfad, "rb") as datei:
            roh = datei.read()
        anzahl = struct.unpack_from("<H", roh, 4)[0]
        eintraege = [struct.unpack_from("<BBBBHHII", roh, 6 + 16 * i) for i in range(anzahl)]
        groesste = max(eintraege, key=lambda e: e[0] or 256)
        daten = roh[groesste[7]:groesste[7] + groesste[6]]
        if not daten.startswith(b"\x89PNG"):
            return None
        gross = tk.PhotoImage(data=daten)
        zeilen = [gross.tk.splitlist(z) for z in gross.tk.splitlist(
            gross.tk.call(gross, "data", "-format", "default -colorformat rgba"))]
    except (OSError, struct.error, ValueError, tk.TclError):
        return None
    gh, gb = len(zeilen), len(zeilen[0])
    kh, kb = hoehe, max(1, round(hoehe * gb / gh))
    ausgabe = []
    for y in range(kh):
        y0, y1 = y * gh // kh, max(y * gh // kh + 1, (y + 1) * gh // kh)
        zeile = []
        for x in range(kb):
            x0, x1 = x * gb // kb, max(x * gb // kb + 1, (x + 1) * gb // kb)
            r = g = b = a = 0
            for zy in range(y0, y1):
                for farbe in zeilen[zy][x0:x1]:
                    alpha = int(farbe[7:9], 16)
                    r += int(farbe[1:3], 16) * alpha
                    g += int(farbe[3:5], 16) * alpha
                    b += int(farbe[5:7], 16) * alpha
                    a += alpha
            n = (y1 - y0) * (x1 - x0)
            if a:
                zeile.append("#%02x%02x%02x%02x" % (r // a, g // a, b // a, round(a / n)))
            else:
                zeile.append("#00000000")
        ausgabe.append("{" + " ".join(zeile) + "}")
    klein = tk.PhotoImage(width=kb, height=kh)
    klein.put(" ".join(ausgabe))
    return klein


class LeerHinweis(tk.Canvas):
    """Figur mit kurzem Text mitten in einem leeren Textfeld."""

    def __init__(self, feld, figurname, text, hoehe_figur=96, rely=0.45):
        hoehe_figur = px(hoehe_figur)
        breite = px(340)
        tk.Canvas.__init__(self, feld.master, bg=KARTE, highlightthickness=0, bd=0,
                           width=breite, height=hoehe_figur + px(64), cursor="xterm")
        self._feld, self._rely = feld, rely
        bild = figur(figurname, hoehe_figur)
        if bild:
            self.create_image(breite // 2, 0, image=bild, anchor="n")
        self._text = self.create_text(breite // 2, hoehe_figur + px(10), text=text, anchor="n",
                                      width=breite - px(20), justify="center", fill=LEISE,
                                      font=("Segoe UI", 10))
        self.bind("<Button-1>", lambda _e: feld.focus_set())
        if isinstance(feld, tk.Text):  # Textfelder melden Änderungen selbst
            feld.bind("<<Modified>>", self._geaendert, add="+")
        self.aktualisieren()

    def _ist_leer(self):
        if isinstance(self._feld, tk.Text):
            return not self._feld.get("1.0", "end-1c").strip()
        return not self._feld.get_children()  # Fundliste

    def _geaendert(self, _ereignis=None):
        self._feld.edit_modified(False)
        self.aktualisieren()

    def faerben(self):
        self.itemconfigure(self._text, fill=LEISE)

    def aktualisieren(self):
        if self._ist_leer():
            self.place(relx=0.5, rely=self._rely, anchor="center")
        else:
            self.place_forget()


def _rgb(farbe):
    return tuple(int(farbe[i:i + 2], 16) for i in (1, 3, 5))


def _mischen(a, b, anteil):
    return tuple(a[i] + (b[i] - a[i]) * anteil for i in range(3))


def _abstand(x, y, breite, hoehe, radius, einzug):
    """Vorzeichenbehafteter Abstand zu einem Rechteck mit runden Ecken."""
    hx = breite / 2 - einzug
    hy = hoehe / 2 - einzug
    qx = abs(x - breite / 2) - (hx - radius)
    qy = abs(y - hoehe / 2) - (hy - radius)
    aussen = (max(qx, 0) ** 2 + max(qy, 0) ** 2) ** 0.5
    return aussen + min(max(qx, qy), 0) - radius


def _deckung(abstand):
    return min(1.0, max(0.0, 0.5 - abstand))


_BILDER = {}


def rundbild(breite, hoehe, hintergrund, fuellung, radius, einzug=0, rand=None,
             randbreite=0.0, ring=None, ringbreite=0.0, bereich=None):
    """Kantengeglättete Form mit runden Ecken als Bild (tkinter kann das nicht selbst)."""
    schluessel = (breite, hoehe, hintergrund, fuellung, radius, einzug, rand,
                  randbreite, ring, ringbreite, bereich)
    if schluessel in _BILDER:
        return _BILDER[schluessel]
    bg, fu = _rgb(hintergrund), _rgb(fuellung)
    ra = _rgb(rand) if rand else fu
    ri = _rgb(ring) if ring else None
    x0, y0, x1, y1 = bereich or (0, 0, breite, hoehe)
    zeilen = []
    for y in range(y0, y1):
        zeile = []
        for x in range(x0, x1):
            mx, my = x + 0.5, y + 0.5
            farbe = bg
            if ri:
                d_ring = _abstand(mx, my, breite, hoehe, radius + einzug, 0)
                band = _deckung(d_ring) - _deckung(d_ring + ringbreite)
                farbe = _mischen(farbe, ri, band)
            d = _abstand(mx, my, breite, hoehe, radius, einzug)
            farbe = _mischen(farbe, ra, _deckung(d))
            if rand:
                farbe = _mischen(farbe, fu, _deckung(d + randbreite))
            zeile.append("#%02x%02x%02x" % tuple(int(round(k)) for k in farbe))
        zeilen.append("{" + " ".join(zeile) + "}")
    bild = tk.PhotoImage(width=x1 - x0, height=y1 - y0)
    bild.put(" ".join(zeilen))
    _BILDER[schluessel] = bild
    return bild


def _arten():
    """Knopf-Arten: Füllung, Rand, Schrift, Füllung beim Darüberfahren (aus der Farbwelt)."""
    return {
        "haupt": (TEXT, None, "#FFFFFF", "#3B3935"),
        "neben": (KARTE, TEXT, TEXT, HELL),
        "reiter": (None, None, LEISE, SCHWEBEN),
        "reiter_an": (TEXT, None, "#FFFFFF", TEXT),
    }


def _hex(rgb):
    return "#%02x%02x%02x" % tuple(int(round(k)) for k in rgb)


class Kaertchen:
    """Kleines dunkles Hinweis-Kärtchen neben dem Mauszeiger."""

    def __init__(self, wurzel):
        self._wurzel = wurzel
        self._fenster = None

    inhalt = None

    def zeigen(self, x, y, text):
        self.verstecken()
        self.inhalt = text
        fenster = tk.Toplevel(self._wurzel)
        fenster.overrideredirect(True)
        fenster.attributes("-topmost", True)
        tk.Label(fenster, text=text, bg=TEXT, fg="#FFFFFF", font=("Segoe UI", 9),
                 padx=px(10), pady=px(5), justify="left").pack()
        fenster.geometry(f"+{x + px(14)}+{y + px(18)}")
        self._fenster = fenster

    def verstecken(self, _ereignis=None):
        self.inhalt = None
        if self._fenster is not None:
            self._fenster.destroy()
            self._fenster = None


class FarbPunkt(tk.Canvas):
    """Runder Farbknopf zum Wechseln der Farbwelt."""

    def __init__(self, eltern, name, befehl, kaertchen):
        groesse = px(26)
        tk.Canvas.__init__(self, eltern, bg=HINTERGRUND, width=groesse, height=groesse,
                           highlightthickness=0, bd=0, takefocus=1, cursor="hand2")
        self.name, self._befehl, self._groesse = name, befehl, groesse
        self.aktiv = False
        self._fokus = False
        self.bind("<Button-1>", lambda _e: self._befehl(self.name))
        self.bind("<Return>", lambda _e: self._befehl(self.name))
        self.bind("<space>", lambda _e: self._befehl(self.name))
        self.bind("<Enter>", lambda e: kaertchen.zeigen(e.x_root, e.y_root, f"Farbwelt {name}"))
        self.bind("<Leave>", kaertchen.verstecken)
        self.bind("<FocusIn>", lambda _e: self._fokus_setzen(True))
        self.bind("<FocusOut>", lambda _e: self._fokus_setzen(False))
        self.zeichnen()

    def _fokus_setzen(self, wert):
        self._fokus = wert
        self.zeichnen()

    def zeichnen(self):
        g = self._groesse
        farbe = FARBWELTEN[self.name]["HINTERGRUND"]
        rand = TEXT if (self.aktiv or self._fokus) else _hex(_mischen(_rgb(farbe), _rgb(TEXT), 0.3))
        bild = rundbild(g, g, HINTERGRUND, farbe, g / 2 - px(3), px(3), rand=rand,
                        randbreite=(2.2 if self.aktiv else 1.2) * FAKTOR)
        self.configure(bg=HINTERGRUND)
        self.delete("all")
        self.create_image(0, 0, image=bild, anchor="nw")


class PillKnopf(tk.Canvas):
    """Knopf mit runden Enden, bedienbar mit Maus, Tab, Enter und Leertaste."""

    def __init__(self, eltern, text, befehl, art="neben", hintergrund=HINTERGRUND,
                 klein=False):
        tk.Canvas.__init__(self, eltern, bg=hintergrund, highlightthickness=0, bd=0,
                           takefocus=1, cursor="hand2")
        fett = art != "neben"
        self._schrift = tkfont.Font(family="Segoe UI Semibold" if fett else "Segoe UI",
                                    size=9 if klein else 10)
        self._text, self._befehl, self._art, self._bg = text, befehl, art, hintergrund
        self._klein = klein
        self._zustand = "normal"
        self._schweben = self._fokus = self._gedrueckt = False
        self.bind("<Enter>", lambda _e: self._setzen(schweben=True))
        self.bind("<Leave>", lambda _e: self._setzen(schweben=False, gedrueckt=False))
        self.bind("<ButtonPress-1>", lambda _e: self._setzen(gedrueckt=True))
        self.bind("<ButtonRelease-1>", self._loslassen)
        self.bind("<Return>", lambda _e: self.invoke())
        self.bind("<space>", lambda _e: self.invoke())
        self.bind("<FocusIn>", lambda _e: self._setzen(fokus=True))
        self.bind("<FocusOut>", lambda _e: self._setzen(fokus=False))
        self._zeichnen()

    def _setzen(self, **werte):
        for name, wert in werte.items():
            setattr(self, "_" + name, wert)
        self._zeichnen()

    def _loslassen(self, ereignis):
        drinnen = 0 <= ereignis.x < self.winfo_width() and 0 <= ereignis.y < self.winfo_height()
        war_gedrueckt = self._gedrueckt
        self._setzen(gedrueckt=False)
        if war_gedrueckt and drinnen:
            self.invoke()

    def invoke(self):
        if self._zustand != "disabled" and self._befehl:
            self._befehl()

    def art_setzen(self, art):
        self._art = art
        self._zeichnen()

    def configure(self, cnf=None, **kw):
        neu = False
        if "text" in kw:
            self._text = kw.pop("text")
            neu = True
        if "state" in kw:
            self._zustand = kw.pop("state")
            tk.Canvas.configure(self, cursor="arrow" if self._zustand == "disabled" else "hand2")
            neu = True
        if cnf or kw:
            tk.Canvas.configure(self, cnf, **kw)
        if neu:
            self._zeichnen()

    config = configure

    def cget(self, schluessel):
        if schluessel == "text":
            return self._text
        if schluessel == "state":
            return self._zustand
        return tk.Canvas.cget(self, schluessel)

    def _zeichnen(self):
        einzug = px(4)  # Platz für den Fokusring
        polster_x, polster_y = (px(14), px(5)) if self._klein else (px(20), px(8))
        breite = self._schrift.measure(self._text) + 2 * (polster_x + einzug)
        hoehe = self._schrift.metrics("linespace") + 2 * (polster_y + einzug)
        fuellung, rand, schrift, schweben = _arten()[self._art]
        fuellung = fuellung or self._bg
        if self._zustand == "disabled":
            grau = _hex(_mischen(_rgb(TEXT), _rgb(HINTERGRUND), 0.5))
            fuellung, schrift = (grau, "#F4F4F2") if self._art == "haupt" else (fuellung, grau)
        elif self._schweben or self._gedrueckt:
            fuellung = schweben
        bild = rundbild(breite, hoehe, self._bg, fuellung, (hoehe - 2 * einzug) / 2, einzug,
                        rand=rand, randbreite=1.2 * FAKTOR,
                        ring=TEXT if self._fokus else None, ringbreite=2 * FAKTOR)
        tk.Canvas.configure(self, width=breite, height=hoehe)
        self.delete("all")
        self.create_image(0, 0, image=bild, anchor="nw")
        self.create_text(breite / 2, hoehe / 2, text=self._text, fill=schrift,
                         font=self._schrift)


class Schildchen(tk.Canvas):
    """Kleiner runder Wert für die Statuszeile (z. B. „100 % CPU“)."""

    def __init__(self, eltern, text, dunkel=False):
        schrift = tkfont.Font(family="Segoe UI Semibold" if dunkel else "Segoe UI", size=9)
        breite = schrift.measure(text) + 2 * px(12)
        hoehe = schrift.metrics("linespace") + 2 * px(5)
        tk.Canvas.__init__(self, eltern, bg=HINTERGRUND, width=breite, height=hoehe,
                           highlightthickness=0, bd=0)
        self.text = text
        bild = rundbild(breite, hoehe, HINTERGRUND, TEXT if dunkel else KARTE, hoehe / 2,
                        rand=None if dunkel else LINIE, randbreite=FAKTOR)
        self.create_image(0, 0, image=bild, anchor="nw")
        self.create_text(breite / 2, hoehe / 2, text=text, font=schrift,
                         fill="#FFFFFF" if dunkel else TEXT)


class Karte(tk.Canvas):
    """Weiße Fläche mit runden Ecken; Inhalte kommen in .inhalt."""

    def __init__(self, eltern, radius=14, polster=10):
        tk.Canvas.__init__(self, eltern, bg=HINTERGRUND, highlightthickness=0, bd=0,
                           width=px(200), height=px(120))
        self._r, self._polster = px(radius), px(polster)
        self.inhalt = tk.Frame(self, bg=KARTE)
        self._fenster = self.create_window(0, 0, window=self.inhalt, anchor="nw")
        self.bind("<Configure>", self._zeichnen)

    def neu_zeichnen(self):
        self.configure(bg=HINTERGRUND)
        if self.winfo_width() > 1:
            self._zeichnen(None)

    def _zeichnen(self, ereignis):
        b = ereignis.width if ereignis else self.winfo_width()
        h = ereignis.height if ereignis else self.winfo_height()
        r = self._r
        self.delete("karte")
        self.create_rectangle(r, 0, b - r, h, fill=KARTE, outline="", tags="karte")
        self.create_rectangle(0, r, b, h - r, fill=KARTE, outline="", tags="karte")
        for x0, y0, x1, y1 in ((r, 0, b - r, 1), (r, h - 1, b - r, h),
                               (0, r, 1, h - r), (b - 1, r, b, h - r)):
            self.create_rectangle(x0, y0, x1, y1, fill=LINIE, outline="", tags="karte")
        for ecke_x, ecke_y, ort_x, ort_y in ((0, 0, 0, 0), (r, 0, b - r, 0),
                                             (0, r, 0, h - r), (r, r, b - r, h - r)):
            bild = rundbild(2 * r, 2 * r, HINTERGRUND, KARTE, r, rand=LINIE,
                            randbreite=FAKTOR, bereich=(ecke_x, ecke_y, ecke_x + r, ecke_y + r))
            self.create_image(ort_x, ort_y, image=bild, anchor="nw", tags="karte")
        self.tag_lower("karte")
        p = self._polster
        self.coords(self._fenster, p, p)
        self.itemconfigure(self._fenster, width=max(1, b - 2 * p), height=max(1, h - 2 * p))


def main():
    global FAKTOR
    try:  # scharfe Schrift auf hochauflösenden Bildschirmen
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    try:  # eigenes Programm in der Taskleiste (sonst zeigt Windows das Python-Symbol)
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Leerzeile.DatenschutzFilter")
    except (AttributeError, OSError):
        pass

    wurzel = tk.Tk()
    wurzel.title("Datenschutz-Filter")
    wurzel.configure(bg=HINTERGRUND)
    # Fenstersymbol: Katze mit Maske, in mehreren Größen für Titel- und Taskleiste
    try:
        symbole = [tk.PhotoImage(data=SYMBOL, format=f"svg -scaletoheight {g}")
                   for g in (16, 24, 32, 48, 64, 256)]
        wurzel.iconphoto(True, *symbole)
        wurzel._symbole = symbole  # Bilder festhalten
    except tk.TclError:
        pass
    FAKTOR = max(1.0, wurzel.winfo_fpixels("1i") / 96)

    breite = min(px(1280), wurzel.winfo_screenwidth() - px(60))
    hoehe = min(px(840), wurzel.winfo_screenheight() - px(100))
    wurzel.geometry(f"{breite}x{hoehe}+{px(30)}+{px(20)}")
    wurzel.minsize(px(960), px(620))

    SCHRIFT = ("Segoe UI", 10)
    SCHRIFT_FETT = ("Segoe UI Semibold", 10)
    SCHRIFT_KLEIN = ("Segoe UI", 9)
    TITEL = tkfont.Font(family="Georgia", size=24)
    UNTERZEILE = tkfont.Font(family="Segoe UI", size=10)
    AUSSEN = px(32)

    stil = ttk.Style()
    stil.theme_use("clam")
    stil.configure(".", background=HINTERGRUND, foreground=TEXT, font=SCHRIFT)
    stil.configure("Treeview", background=KARTE, fieldbackground=KARTE, foreground=TEXT,
                   rowheight=px(30), borderwidth=0, bordercolor=KARTE, lightcolor=KARTE,
                   darkcolor=KARTE, font=SCHRIFT)
    stil.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    stil.configure("Treeview.Heading", background=KARTE, foreground=LEISE, relief="flat",
                   borderwidth=0, bordercolor=KARTE, lightcolor=KARTE, darkcolor=KARTE,
                   font=SCHRIFT_KLEIN, padding=(px(4), px(4)))
    stil.map("Treeview.Heading", background=[("active", KARTE)])
    stil.map("Treeview", background=[("selected", MARKIERT)], foreground=[("selected", TEXT)])
    stil.configure("TCombobox", fieldbackground=KARTE, background=KARTE, foreground=TEXT,
                   arrowcolor=TEXT, bordercolor=LINIE, lightcolor=KARTE, darkcolor=KARTE,
                   padding=(px(8), px(5)), arrowsize=px(12))
    stil.map("TCombobox", fieldbackground=[("readonly", KARTE)],
             selectbackground=[("readonly", KARTE)], selectforeground=[("readonly", TEXT)],
             bordercolor=[("focus", TEXT)], background=[("active", KARTE)])
    wurzel.option_add("*TCombobox*Listbox.background", KARTE)
    wurzel.option_add("*TCombobox*Listbox.foreground", TEXT)
    wurzel.option_add("*TCombobox*Listbox.selectBackground", MARKIERT)
    wurzel.option_add("*TCombobox*Listbox.selectForeground", TEXT)
    wurzel.option_add("*TCombobox*Listbox.font", SCHRIFT)

    # ---------- Bausteine ----------
    def beschriftung(eltern, text, leise=False, fett=False, **kw):
        return tk.Label(eltern, text=text, bg=HINTERGRUND, fg=LEISE if leise else TEXT,
                        font=SCHRIFT_FETT if fett else (SCHRIFT_KLEIN if leise else SCHRIFT),
                        anchor="w", justify="left", **kw)

    def textfeld(eltern, nur_lesen=False):
        karte = Karte(eltern)
        feld = tk.Text(karte.inhalt, wrap="word", font=SCHRIFT, bg=KARTE, fg=TEXT,
                       relief="flat", bd=0, highlightthickness=0, padx=px(6), pady=px(4),
                       undo=True, insertbackground=TEXT, selectbackground=MARKIERT,
                       selectforeground=TEXT, height=6, spacing1=px(1), spacing3=px(1))
        feld.pack(fill="both", expand=True)
        if nur_lesen:
            feld.configure(state="disabled")
        return karte, feld

    def text_setzen(feld, inhalt):
        zustand = feld.cget("state")
        feld.configure(state="normal")
        feld.delete("1.0", "end")
        feld.insert("1.0", inhalt)
        feld.configure(state=zustand)

    def text_lesen(feld):
        return feld.get("1.0", "end-1c")

    # ---------- Zustand (nur im Arbeitsspeicher) ----------
    # quelle: der Text, zu dem die Funde gehören; vorgaenge: bereinigte Mails dieser Sitzung
    zustand = {"funde": [], "zuordnung": {}, "laeuft": False, "start": 0.0, "schilder": [],
               "quelle": None, "veraltet": False, "vorgaenge": [], "vorgang": None,
               "abbruch": None}
    ergebnisse = queue.Queue()
    kaertchen = Kaertchen(wurzel)

    # ---------- Kopf: Zeichen, Titel, Punktmuster, Modellwahl ----------
    kopf = tk.Canvas(wurzel, bg=HINTERGRUND, height=px(124), highlightthickness=0, bd=0)
    kopf.pack(fill="x")

    modellblock = tk.Frame(kopf, bg=HINTERGRUND)
    beschriftung(modellblock, "Modell", fett=True).pack(side="left", padx=(0, px(10)))
    modell_wahl = tk.StringVar()
    modell_box = ttk.Combobox(modellblock, textvariable=modell_wahl, state="readonly",
                              width=18, font=SCHRIFT)
    modell_box.pack(side="left")
    block_fenster = kopf.create_window(0, 0, window=modellblock, anchor="e")

    untertitel = ("Personendaten lokal durch Platzhalter ersetzen, "
                  "bevor ein Text in die Cloud geht.")

    def kopf_zeichnen(_ereignis=None):
        b = kopf.winfo_width()
        h = int(kopf.cget("height"))
        mitte = h // 2 + px(4)
        kopf.delete("deko")
        kopf.create_image(AUSSEN, mitte, image=rundbild(px(46), px(46), HINTERGRUND, TEXT, px(13)),
                          anchor="w", tags="deko")
        kopf.create_text(AUSSEN + px(23), mitte - px(1), text="[ ]", fill="#FFFFFF",
                         font=("Consolas", 13, "bold"), tags="deko")
        tx = AUSSEN + px(46) + px(18)
        kopf.create_text(tx, mitte - px(14), text="Datenschutz-Filter", font=TITEL,
                         fill=TEXT, anchor="w", tags="deko")
        kopf.create_text(tx, mitte + px(20), text=untertitel, font=UNTERZEILE, fill=LEISE,
                         anchor="w", tags="deko")
        kopf.coords(block_fenster, b - AUSSEN, mitte)
        if "bereit_fenster" in zustand:  # Startklar-Punkt unter der Modellwahl
            kopf.coords(zustand["bereit_fenster"], b - AUSSEN, mitte + px(28))
        # Punktmuster zwischen Titel und Modellwahl: Punkte unterschiedlich groß wie
        # eine ruhige Welle, weich ein- und ausgeblendet. Beim Rechnen wogt die Welle.
        links = tx + max(TITEL.measure("Datenschutz-Filter"), UNTERZEILE.measure(untertitel)) + px(48)
        rechts = b - AUSSEN - modellblock.winfo_reqwidth() - px(36)
        abstand = px(13)
        punkte.clear()
        if rechts - links > px(80):
            hg, pk = _rgb(HINTERGRUND), _rgb(PUNKT)
            for zeile, y in enumerate(range(px(14), h - px(6), abstand)):
                versatz = abstand // 2 if zeile % 2 else 0
                for x in range(links + versatz, rechts, abstand):
                    anteil = max(0.0, min(1.0, (x - links) / px(140), (rechts - x) / px(70)))
                    farbe = "#%02x%02x%02x" % tuple(int(k) for k in _mischen(hg, pk, anteil))
                    punkt = kopf.create_oval(x, y, x, y, fill=farbe, outline="", tags="deko")
                    punkte.append((punkt, x, y, anteil))
            welle_setzen(welle["phase"])
            # Kleine Notiz mitten im Muster: Text, in dem Angaben geschwärzt sind
            kb, kh = px(214), px(76)
            if rechts - links > kb + px(80):
                kx = int(links + (rechts - links) / 2 - kb / 2)
                ky = mitte - kh // 2
                kopf.create_image(kx, ky, image=rundbild(kb, kh, HINTERGRUND, KARTE, px(12),
                                                         rand=LINIE, randbreite=FAKTOR),
                                  anchor="nw", tags="deko")
                zeilen = (((40, False), (58, True), (34, False)),
                          ((26, False), (44, False), (70, True)),
                          ((36, True), (52, False), (28, False)))
                for i, teile in enumerate(zeilen):
                    sx, sy = kx + px(16), ky + px(16) + i * px(16)
                    for laenge, geschwaerzt in teile:
                        lb = px(laenge)
                        kopf.create_image(sx, sy, anchor="nw", tags="deko", image=rundbild(
                            lb, px(8), KARTE, TEXT if geschwaerzt else NOTIZ, px(4)))
                        sx += lb + px(6)
        kopf.tag_lower("deko")

    punkte = []
    welle = {"phase": 0.0}

    def welle_setzen(phase):
        """Punktgröße folgt einer weichen Welle; phase verschiebt sie."""
        welle["phase"] = phase
        rmax = 2.3 * FAKTOR
        for punkt, x, y, anteil in punkte:
            staerke = 0.5 + 0.5 * math.sin(x / (38 * FAKTOR) + y / (26 * FAKTOR) - phase)
            r = rmax * (0.35 + 0.65 * staerke) * (0.4 + 0.6 * anteil)
            kopf.coords(punkt, x - r, y - r, x + r, y + r)

    kopf.bind("<Configure>", kopf_zeichnen)

    # ---------- Reiter als Pillen-Umschalter ----------
    reiterzeile = tk.Frame(wurzel, bg=HINTERGRUND, padx=AUSSEN - px(4))
    reiterzeile.pack(fill="x", pady=(px(2), px(6)))

    # ---------- Statuszeile mit Schildchen ----------
    fuss = tk.Frame(wurzel, bg=HINTERGRUND, padx=AUSSEN, pady=px(12))
    fuss.pack(side="bottom", fill="x")
    schild_rahmen = tk.Frame(fuss, bg=HINTERGRUND)
    schild_rahmen.pack(side="left", fill="x", expand=True)
    # Die Schnecke kriecht, solange das Modell rechnet (langsam wie die CPU)
    schnecke_hoehe = px(48)
    schnecke = tk.Canvas(schild_rahmen, bg=HINTERGRUND, highlightthickness=0, bd=0,
                         width=int(schnecke_hoehe * 1.2) + px(8), height=schnecke_hoehe)
    schnecke_bild = figur("schnecke", schnecke_hoehe)
    if schnecke_bild:
        schnecke.create_image(px(4), schnecke_hoehe, image=schnecke_bild, anchor="sw",
                              tags="schnecke")
    status_text = tk.Label(schild_rahmen, text="Bereit.", bg=HINTERGRUND, fg=LEISE,
                           font=SCHRIFT_KLEIN, anchor="w")
    status_text.pack(side="left")

    def schnecke_zeigen(schritt):
        if not schnecke_bild:
            return
        if not schnecke.winfo_ismapped():
            schnecke.pack(side="left", padx=(0, px(6)), before=status_text)
        versatz = (0, px(1), px(2), px(1))[schritt % 4]
        schnecke.coords("schnecke", px(4) + versatz, schnecke_hoehe - (schritt % 2))

    def schnecke_verstecken():
        schnecke.pack_forget()
    schildchen = []
    tk.Label(fuss, text="Nur lokal · 127.0.0.1:11434 · nichts wird gespeichert",
             bg=HINTERGRUND, fg=LEISE, font=SCHRIFT_KLEIN).pack(side="right")

    def status(text, warnung=False):
        zustand["schilder"] = []
        for s in schildchen:
            s.destroy()
        schildchen.clear()
        status_text.configure(text=text, fg=WARNUNG if warnung else LEISE)
        status_text.pack(side="left")

    def schildchen_zeigen(eintraege):
        zustand["schilder"] = eintraege
        status_text.pack_forget()
        for s in schildchen:
            s.destroy()
        schildchen.clear()
        for text, dunkel in eintraege:
            s = Schildchen(schild_rahmen, text, dunkel)
            s.pack(side="left", padx=(0, px(6)))
            schildchen.append(s)

    # ---------- Seiten ----------
    flaeche = tk.Frame(wurzel, bg=HINTERGRUND, padx=AUSSEN)
    flaeche.pack(fill="both", expand=True)
    seite1 = tk.Frame(flaeche, bg=HINTERGRUND)
    seite2 = tk.Frame(flaeche, bg=HINTERGRUND)
    seite3 = tk.Frame(flaeche, bg=HINTERGRUND)

    reiterknoepfe = []

    def reiter_wechseln(nummer):
        for i, (seite, knopf) in enumerate(zip((seite1, seite2, seite3), reiterknoepfe)):
            if i == nummer:
                seite.pack(fill="both", expand=True, pady=(px(6), 0))
                knopf.art_setzen("reiter_an")
            else:
                seite.pack_forget()
                knopf.art_setzen("reiter")

    for nummer, titel in enumerate(("1  Bereinigen", "2  Zurückübersetzen", "3  Lebenslauf")):
        k = PillKnopf(reiterzeile, titel, lambda n=nummer: reiter_wechseln(n), art="reiter")
        k.pack(side="left", padx=(0, px(2)))
        reiterknoepfe.append(k)

    # Farbwelten: vier runde Farbknöpfe rechts neben den Reitern
    farbpunkte = []
    for name in reversed(list(FARBWELTEN)):
        punkt = FarbPunkt(reiterzeile, name, lambda n: farbwelt_wechseln(n), kaertchen)
        punkt.aktiv = name == FARBWELT
        punkt.zeichnen()
        punkt.pack(side="right", padx=(px(4), 0))
        farbpunkte.append(punkt)
    beschriftung(reiterzeile, "Farbwelt", leise=True).pack(side="right", padx=(0, px(6)))

    # ===== Seite 1: Bereinigen =====
    seite1.columnconfigure(0, weight=1, uniform="spalte")
    seite1.columnconfigure(1, weight=1, uniform="spalte")
    seite1.rowconfigure(1, weight=1)

    beschriftung(seite1, "Originaltext", fett=True).grid(row=0, column=0, sticky="w",
                                                         pady=(0, px(6)))
    karte_original, original = textfeld(seite1)
    karte_original.grid(row=1, column=0, sticky="nsew", padx=(0, px(18)))
    original.tag_configure("fund", background=MARKIERT)

    zeile_links = tk.Frame(seite1, bg=HINTERGRUND)
    zeile_links.grid(row=2, column=0, sticky="ew", pady=(px(12), 0), padx=(0, px(18)))
    knopf_bereinigen = PillKnopf(zeile_links, "Bereinigen",
                                 lambda: abbrechen() if zustand["laeuft"] else bereinigen(),
                                 art="haupt")
    knopf_bereinigen.pack(side="left", padx=(0, px(6)))
    beschriftung(zeile_links, "Strg + Enter  ·  Funde sind im Text hinterlegt",
                 leise=True).pack(side="left")

    rechte_spalte = tk.Frame(seite1, bg=HINTERGRUND)
    rechte_spalte.grid(row=0, column=1, rowspan=3, sticky="nsew")
    rechte_spalte.columnconfigure(0, weight=1)
    rechte_spalte.rowconfigure(1, weight=1)
    rechte_spalte.rowconfigure(4, weight=1)

    kopf_funde = tk.Frame(rechte_spalte, bg=HINTERGRUND)
    kopf_funde.grid(row=0, column=0, sticky="ew", pady=(0, px(6)))
    beschriftung(kopf_funde, "Funde", fett=True).pack(side="left")
    funde_info = beschriftung(kopf_funde, "  Klick auf ☑ wählt einen Fund ab", leise=True)
    funde_info.pack(side="left")

    karte_liste = Karte(rechte_spalte, polster=8)
    karte_liste.grid(row=1, column=0, sticky="nsew")
    liste = ttk.Treeview(karte_liste.inhalt, columns=("an", "art", "angabe", "platzhalter"),
                         show="headings", selectmode="browse", height=5)
    for spalte, titel, b, dehnen in (("an", "", 36, False), ("art", "ART", 120, False),
                                     ("angabe", "ANGABE", 220, True),
                                     ("platzhalter", "PLATZHALTER", 150, False)):
        liste.heading(spalte, text=titel, anchor="w")
        liste.column(spalte, width=px(b), stretch=dehnen, anchor="w")
    liste.pack(fill="both", expand=True)

    zeile_hand = tk.Frame(rechte_spalte, bg=HINTERGRUND)
    zeile_hand.grid(row=2, column=0, sticky="ew", pady=(px(8), 0))
    beschriftung(zeile_hand, "Fehlt etwas? Im Originaltext markieren, Art wählen:",
                 leise=True).pack(side="left")
    art_wahl = tk.StringVar(value=TYPEN["NAME"])
    ttk.Combobox(zeile_hand, textvariable=art_wahl, state="readonly", width=14,
                 values=list(TYPEN.values()), font=SCHRIFT).pack(side="left", padx=px(6))
    PillKnopf(zeile_hand, "Hinzufügen", lambda: von_hand_hinzufuegen(),
              klein=True).pack(side="left")

    beschriftung(rechte_spalte, "Bereinigter Text", fett=True).grid(
        row=3, column=0, sticky="w", pady=(px(14), px(6)))
    karte_sauber, sauber = textfeld(rechte_spalte, nur_lesen=True)
    karte_sauber.grid(row=4, column=0, sticky="nsew")

    zeile_kopieren = tk.Frame(rechte_spalte, bg=HINTERGRUND)
    zeile_kopieren.grid(row=5, column=0, sticky="ew", pady=(px(12), 0))
    knopf_kopieren_sauber = PillKnopf(zeile_kopieren, "Kopieren",
                                      lambda: kopieren(text_lesen(sauber)))
    knopf_kopieren_sauber.pack(side="left", padx=(0, px(6)))
    HINWEIS_SAUBER = "Vor dem Senden selbst lesen: Kleine Modelle übersehen Angaben."
    hinweis_sauber = beschriftung(zeile_kopieren, HINWEIS_SAUBER, leise=True)
    hinweis_sauber.pack(side="left")

    # ===== Seite 2: Zurückübersetzen =====
    seite2.columnconfigure(0, weight=1, uniform="spalte")
    seite2.columnconfigure(1, weight=1, uniform="spalte")
    seite2.rowconfigure(2, weight=1)

    # Zu welcher bereinigten Mail gehört die Antwort? (nur bis zum Schließen der App)
    zeile_vorgang = tk.Frame(seite2, bg=HINTERGRUND)
    zeile_vorgang.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, px(12)))
    beschriftung(zeile_vorgang, "Gehört zu", fett=True).pack(side="left", padx=(0, px(10)))
    vorgang_wahl = tk.StringVar(value="Noch keine Mail bereinigt")
    vorgang_box = ttk.Combobox(zeile_vorgang, textvariable=vorgang_wahl, state="readonly",
                               width=64, font=SCHRIFT)
    vorgang_box.pack(side="left")
    beschriftung(zeile_vorgang, "  Die App merkt sich die Mails nur, bis Sie sie schließen.",
                 leise=True).pack(side="left")

    beschriftung(seite2, "Antwort der Cloud-KI (mit Platzhaltern)", fett=True).grid(
        row=1, column=0, sticky="w", pady=(0, px(6)))
    karte_antwort, antwort = textfeld(seite2)
    karte_antwort.grid(row=2, column=0, sticky="nsew", padx=(0, px(18)))
    beschriftung(seite2, "Mit echten Angaben", fett=True).grid(
        row=1, column=1, sticky="w", pady=(0, px(6)))
    karte_echt, echt = textfeld(seite2, nur_lesen=True)
    karte_echt.grid(row=2, column=1, sticky="nsew")

    zeile2_links = tk.Frame(seite2, bg=HINTERGRUND)
    zeile2_links.grid(row=3, column=0, sticky="ew", pady=(px(12), 0))
    PillKnopf(zeile2_links, "Echte Angaben einsetzen", lambda: einsetzen(),
              art="haupt").pack(side="left", padx=(0, px(6)))
    knopf_entwurf = PillKnopf(zeile2_links, "Antwort lokal entwerfen",
                              lambda: abbrechen() if zustand["laeuft"] else entwerfen())
    knopf_entwurf.pack(side="left")

    # Platzhalter im bereinigten Text und eingesetzte Angaben hervorheben
    sauber.tag_configure("ph", background=HINTERGRUND)
    echt.tag_configure("ein", background=MARKIERT)
    # Von der KI erfundene Angaben: rot unterstrichen (nicht nur Farbe, auch Linie)
    echt.tag_configure("fremd", foreground=WARNUNG, underline=True)
    echt.tag_raise("fremd")

    def kaertchen_fuer(feld, tag, beschreiben):
        """Zeigt beim Darüberfahren ein Kärtchen mit der Bedeutung der Stelle."""
        def bewegen(ereignis):
            stelle = feld.index(f"@{ereignis.x},{ereignis.y}")
            bereich = feld.tag_prevrange(tag, f"{stelle}+1c")
            if not bereich or not feld.compare(stelle, "<", bereich[1]):
                kaertchen.verstecken()
                return
            text = beschreiben(feld.get(*bereich))
            if text and kaertchen.inhalt != text:
                kaertchen.zeigen(ereignis.x_root, ereignis.y_root, text)
        feld.tag_bind(tag, "<Enter>", bewegen)
        feld.tag_bind(tag, "<Motion>", bewegen)
        feld.tag_bind(tag, "<Leave>", kaertchen.verstecken)

    def platzhalter_erklaeren(wort):
        schluessel = wort.strip().upper().replace(" ", "")
        original = zustand["zuordnung"].get(schluessel)
        return f"{schluessel}  =  {original}" if original else None

    def eingesetzt_erklaeren(wort):
        for platzhalter, original in gewaehlte_zuordnung().items():
            if original == wort:
                return f"eingesetzt für {platzhalter}"
        return None

    kaertchen_fuer(sauber, "ph", platzhalter_erklaeren)
    kaertchen_fuer(echt, "ein", eingesetzt_erklaeren)
    zeile2_rechts = tk.Frame(seite2, bg=HINTERGRUND)
    zeile2_rechts.grid(row=3, column=1, sticky="ew", pady=(px(12), 0))
    PillKnopf(zeile2_rechts, "Kopieren", lambda: kopieren(text_lesen(echt))).pack(side="left")
    hinweis2 = beschriftung(zeile2_rechts, "", leise=True)
    hinweis2.pack(side="left", padx=px(10))

    # ===== Seite 3: Lebenslauf pseudonymisieren =====
    LV_ARTEN = {"Name (Kandidat/in)": ("NAME", "kandidat"), "Name (Referenz)": ("NAME", "referenz"),
                "Anschrift": ("ADRESSE", "kandidat"), "Telefon": ("TELEFON", None),
                "E-Mail": ("EMAIL", None), "Profil-Link": ("ONLINE", None),
                "Geburtsdatum": ("GEBURTSDATUM", "kandidat")}
    zustand["lv"] = {"text": None, "funde": [], "datei": None, "laeuft": False}
    word_da = word_vorhanden()

    seite3.columnconfigure(0, weight=1, uniform="spalte")
    seite3.columnconfigure(1, weight=1, uniform="spalte")
    seite3.rowconfigure(1, weight=1)

    kopf_lv = tk.Frame(seite3, bg=HINTERGRUND)
    kopf_lv.grid(row=0, column=0, sticky="ew", pady=(0, px(6)), padx=(0, px(18)))
    beschriftung(kopf_lv, "Lebenslauf", fett=True).pack(side="left")
    # Rechts: frühere Aufträge (nur bis zum Schließen der App) und Zurücksetzen
    PillKnopf(kopf_lv, "Zurücksetzen", lambda: lv_zuruecksetzen(), klein=True).pack(
        side="right", padx=(px(6), 0))
    lv_verlauf_wahl = tk.StringVar(value="Frühere Aufträge (noch keine)")
    lv_verlauf_box = ttk.Combobox(kopf_lv, textvariable=lv_verlauf_wahl, state="readonly",
                                  width=34, font=SCHRIFT)
    lv_verlauf_box.pack(side="right")
    lv_datei = beschriftung(kopf_lv, "", leise=True)
    lv_datei.pack(side="left", padx=(px(8), 0))
    LV_VERLAUF_MAX = 10
    zustand["lv_verlauf"] = []  # neueste zuerst; nur im Arbeitsspeicher
    karte_lv, lv_text = textfeld(seite3, nur_lesen=True)
    karte_lv.grid(row=1, column=0, sticky="nsew", padx=(0, px(18)))
    lv_text.tag_configure("fund", background=MARKIERT)

    zeile_lv = tk.Frame(seite3, bg=HINTERGRUND)
    zeile_lv.grid(row=2, column=0, sticky="ew", pady=(px(12), 0), padx=(0, px(18)))
    knopf_lv = PillKnopf(zeile_lv, "Lebenslauf öffnen", lambda: lv_oeffnen(), art="haupt")
    knopf_lv.pack(side="left", padx=(0, px(6)))
    beschriftung(zeile_lv, "PDF oder Word · das Original bleibt unverändert" if word_da else
                 "Für Lebensläufe wird Microsoft Word benötigt.",
                 leise=True).pack(side="left")
    if not word_da:
        knopf_lv.configure(state="disabled")

    rechte3 = tk.Frame(seite3, bg=HINTERGRUND)
    rechte3.grid(row=0, column=1, rowspan=3, sticky="nsew")
    rechte3.columnconfigure(0, weight=1)
    rechte3.rowconfigure(1, weight=1)
    rechte3.rowconfigure(4, weight=1)

    kopf_lv_funde = tk.Frame(rechte3, bg=HINTERGRUND)
    kopf_lv_funde.grid(row=0, column=0, sticky="ew", pady=(0, px(6)))
    beschriftung(kopf_lv_funde, "Angaben zur Person", fett=True).pack(side="left")
    lv_funde_info = beschriftung(kopf_lv_funde, "  Stationen und Ausbildung bleiben stehen",
                                 leise=True)
    lv_funde_info.pack(side="left")

    karte_lv_liste = Karte(rechte3, polster=8)
    karte_lv_liste.grid(row=1, column=0, sticky="nsew")
    lv_liste = ttk.Treeview(karte_lv_liste.inhalt, columns=("an", "art", "angabe", "ersatz"),
                            show="headings", selectmode="browse", height=5)
    for spalte, titel, b, dehnen in (("an", "", 36, False), ("art", "ART", 140, False),
                                     ("angabe", "ANGABE", 220, True),
                                     ("ersatz", "WIRD ZU", 170, False)):
        lv_liste.heading(spalte, text=titel, anchor="w")
        lv_liste.column(spalte, width=px(b), stretch=dehnen, anchor="w")
    lv_liste.pack(fill="both", expand=True)

    zeile_lv_hand = tk.Frame(rechte3, bg=HINTERGRUND)
    zeile_lv_hand.grid(row=2, column=0, sticky="ew", pady=(px(8), 0))
    beschriftung(zeile_lv_hand, "Fehlt etwas? Links markieren, Art wählen:",
                 leise=True).pack(side="left")
    lv_art_wahl = tk.StringVar(value="Name (Kandidat/in)")
    ttk.Combobox(zeile_lv_hand, textvariable=lv_art_wahl, state="readonly", width=17,
                 values=list(LV_ARTEN), font=SCHRIFT).pack(side="left", padx=px(6))
    PillKnopf(zeile_lv_hand, "Hinzufügen", lambda: lv_hinzufuegen(),
              klein=True).pack(side="left")

    beschriftung(rechte3, "Vorschau (pseudonymisiert)", fett=True).grid(
        row=3, column=0, sticky="w", pady=(px(14), px(6)))
    karte_lv_vorschau, lv_vorschau = textfeld(rechte3, nur_lesen=True)
    karte_lv_vorschau.grid(row=4, column=0, sticky="nsew")
    lv_vorschau.tag_configure("ersatz", background=MARKIERT)
    zeile_lv_speichern = tk.Frame(rechte3, bg=HINTERGRUND)
    zeile_lv_speichern.grid(row=5, column=0, sticky="ew", pady=(px(12), 0))
    knopf_lv_speichern = PillKnopf(zeile_lv_speichern, "Als Word und PDF speichern",
                                   lambda: lv_speichern(), art="haupt")
    knopf_lv_speichern.pack(side="left", padx=(0, px(6)))
    knopf_lv_speichern.configure(state="disabled")
    knopf_lv_ordner = PillKnopf(zeile_lv_speichern, "Ordner öffnen", lambda: lv_ordner_oeffnen(),
                                klein=True)
    LV_HINWEIS = "Vorher gegenlesen: Kleine Modelle übersehen Angaben."
    lv_hinweis = beschriftung(zeile_lv_speichern, LV_HINWEIS, leise=True)
    lv_hinweis.pack(side="left")

    # ---------- Abläufe ----------
    def modelle_aktualisieren():
        try:
            namen = modelle_laden()
        except OSError:
            modell_box.configure(values=[])
            modell_wahl.set("")
            status("Ollama antwortet nicht. Ein Klick auf ↻ startet es.", warnung=True)
            bereit_zeigen("aus")
            return
        modell_box.configure(values=namen)
        if modell_wahl.get() not in namen:
            modell_wahl.set(STANDARD_MODELL if STANDARD_MODELL in namen
                            else (namen[0] if namen else ""))
        if not namen:
            status("Keine lokalen Modelle gefunden. Bitte zuerst ein Modell laden.",
                   warnung=True)

    PillKnopf(modellblock, "↻", lambda: startklar(), klein=True).pack(
        side="left", padx=(px(6), 0))

    # ---------- Startklar: Punkt zeigt, ob Ollama läuft und das Modell geladen ist ----------
    BEREIT_FARBEN = {"aus": "#9A9A94", "startet": "#D9A520", "laedt": "#D9A520",
                     "bereit": "#3E8A54", "schlaeft": "#3E8A54", "fehlt": WARNUNG}
    BEREIT_TEXTE = {"aus": "Ollama aus", "startet": "Ollama startet …",
                    "laedt": "Modell lädt …", "bereit": "bereit",
                    "schlaeft": "Modell nicht geladen", "fehlt": "Ollama fehlt"}
    bereit_rahmen = tk.Frame(kopf, bg=HINTERGRUND, cursor="hand2")
    zustand["bereit_fenster"] = kopf.create_window(0, 0, window=bereit_rahmen, anchor="ne")
    punkt_groesse = px(12)
    bereit_punkt = tk.Canvas(bereit_rahmen, width=punkt_groesse + 2, height=punkt_groesse + 2,
                             bg=HINTERGRUND, highlightthickness=0, bd=0, cursor="hand2")
    bereit_punkt.pack(side="right", padx=(px(6), px(4)))  # Punkt bleibt rechts fest stehen
    bereit_text = tk.Label(bereit_rahmen, text="…", bg=HINTERGRUND, fg=LEISE,
                           font=SCHRIFT_KLEIN, cursor="hand2", anchor="w")
    bereit_text.pack(side="right")
    lama = ollama_symbol(px(18))  # kleines Ollama-Lama als Hinweis, worum es geht
    teile_bereit = [bereit_rahmen, bereit_punkt, bereit_text]
    if lama:
        lama_bild = tk.Label(bereit_rahmen, image=lama, bg=HINTERGRUND, bd=0, cursor="hand2")
        lama_bild.image = lama  # Bild festhalten
        lama_bild.pack(side="right", padx=(0, px(6)))
        teile_bereit.append(lama_bild)
    bereit_meldungen = queue.Queue()
    zustand["bereit"] = {"art": "", "beschaeftigt": 0}  # Zahl laufender Hintergrundaufgaben

    def bereit_zeigen(art):
        zustand["bereit"]["art"] = art
        farbe = BEREIT_FARBEN[art]
        bereit_punkt.delete("all")
        voll = art != "schlaeft"  # nicht geladen: nur ein Ring
        bereit_punkt.create_oval(1, 1, punkt_groesse, punkt_groesse, outline=farbe,
                                 width=max(1, round(2 * FAKTOR)), fill=farbe if voll else "")
        bereit_text.configure(text=BEREIT_TEXTE[art])

    def im_hintergrund(aufgabe):
        """Führt aufgabe() in einem eigenen Faden aus; Meldungen kommen über die Warteschlange."""
        zustand["bereit"]["beschaeftigt"] += 1

        def faden():
            try:
                aufgabe()
            except Exception as fehler:  # nie den Faden stumm sterben lassen
                bereit_meldungen.put(("fehler", str(fehler)))
            finally:
                bereit_meldungen.put(("fertig", None))
        threading.Thread(target=faden, daemon=True).start()

    def startklar():
        """Ollama starten, falls nötig, Modelle holen, Standardmodell vorladen."""
        if zustand["bereit"]["beschaeftigt"]:
            return

        def aufgabe():
            if not ollama_laeuft():
                bereit_meldungen.put(("art", "startet"))
            ergebnis = ollama_starten()
            if ergebnis == "fehlt":
                bereit_meldungen.put(("art", "fehlt"))
                bereit_meldungen.put(("status", "Ollama ist auf diesem Rechner nicht installiert."))
                return
            if ergebnis == "keine_antwort":
                bereit_meldungen.put(("art", "aus"))
                bereit_meldungen.put(("status", "Ollama ließ sich nicht starten. Bitte die "
                                                "Ollama-App im Startmenü öffnen."))
                return
            bereit_meldungen.put(("modelle", ergebnis))
        im_hintergrund(aufgabe)

    def vorladen(modell, trotzdem=False):
        if not modell or (zustand["bereit"]["beschaeftigt"] and not trotzdem):
            return

        def aufgabe():
            if modell_geladen(modell):
                bereit_meldungen.put(("art", "bereit"))
                return
            bereit_meldungen.put(("art", "laedt"))
            modell_vorladen(modell)
            bereit_meldungen.put(("art", "bereit"))
        im_hintergrund(aufgabe)

    def nachsehen():
        """Alle 10 Sekunden: läuft Ollama noch, ist das Modell noch geladen?"""
        if not zustand["bereit"]["beschaeftigt"]:
            modell = modell_wahl.get()

            def aufgabe():
                if not ollama_laeuft():
                    bereit_meldungen.put(("art", "aus"))
                elif modell:
                    bereit_meldungen.put(("art", "bereit" if modell_geladen(modell)
                                          else "schlaeft"))
            im_hintergrund(aufgabe)
        wurzel.after(10000, nachsehen)

    def meldungen_abholen():
        while True:
            try:
                art, wert = bereit_meldungen.get_nowait()
            except queue.Empty:
                break
            if art == "art":
                bereit_zeigen(wert)
            elif art == "status":
                status(wert, warnung=True)
            elif art == "fehler":
                bereit_zeigen("aus")
                status(f"Ollama: {wert}", warnung=True)
            elif art == "fertig":
                zustand["bereit"]["beschaeftigt"] = max(0, zustand["bereit"]["beschaeftigt"] - 1)
            elif art == "modelle":
                modelle_aktualisieren()
                if wert == "gestartet":
                    status("Ollama wurde gestartet.")
                if modell_wahl.get():
                    vorladen(modell_wahl.get(), trotzdem=True)
                else:
                    bereit_zeigen("schlaeft")
        wurzel.after(300, meldungen_abholen)

    for teil in teile_bereit:
        teil.bind("<Button-1>", lambda _e: startklar())
    modell_box.bind("<<ComboboxSelected>>",
                    lambda _e: (modell_box.selection_clear(), vorladen(modell_wahl.get())))

    def kopieren(inhalt):
        if not inhalt.strip():
            status("Es gibt noch nichts zu kopieren.", warnung=True)
            return
        try:
            zwischenablage_geschuetzt(wurzel.winfo_id(), inhalt)
            status("In die Zwischenablage kopiert (nicht im Windows-Verlauf).")
        except (OSError, AttributeError):
            wurzel.clipboard_clear()
            wurzel.clipboard_append(inhalt)
            status("Kopiert, aber ohne Schutz: Windows kann es im Verlauf (Win + V) "
                   "speichern.", warnung=True)

    def auswahl_kopieren(feld, ausschneiden=False):
        """Strg + C / Strg + X in den Textfeldern: ebenfalls geschützt kopieren."""
        try:
            erster, letzter = feld.index("sel.first"), feld.index("sel.last")
        except tk.TclError:
            return "break"
        if feld is sauber and zustand["veraltet"]:
            status("Der bereinigte Text ist veraltet. Bitte zuerst neu bereinigen.",
                   warnung=True)
            return "break"
        kopieren(feld.get(erster, letzter))
        if ausschneiden and feld.cget("state") == "normal":
            feld.delete(erster, letzter)
        return "break"

    for feld in (original, sauber, antwort, echt, lv_text, lv_vorschau):
        feld.bind("<<Copy>>", lambda _e, f=feld: auswahl_kopieren(f))
        feld.bind("<<Cut>>", lambda _e, f=feld: auswahl_kopieren(f, ausschneiden=True))

    # ---------- Veralteter bereinigter Text (Originaltext nach dem Bereinigen geändert) ----------
    def veraltet_pruefen(_ereignis=None):
        neu = zustand["quelle"] is not None and text_lesen(original) != zustand["quelle"]
        if neu == zustand["veraltet"]:
            return
        zustand["veraltet"] = neu
        sauber.configure(fg=LEISE if neu else TEXT)
        knopf_kopieren_sauber.configure(state="disabled" if neu else "normal")
        if neu:
            hinweis_sauber.configure(text="Originaltext geändert – bitte neu bereinigen.",
                                     fg=WARNUNG)
            original.tag_remove("fund", "1.0", "end")
        else:
            hinweis_sauber.configure(text=HINWEIS_SAUBER, fg=LEISE)
            markieren()

    original.bind("<<Modified>>", veraltet_pruefen, add="+")

    def veraltet_melden():
        """True (mit Hinweis), wenn erst neu bereinigt werden muss."""
        if zustand["veraltet"]:
            status("Der Originaltext wurde nach dem Bereinigen geändert. "
                   "Bitte zuerst neu bereinigen.", warnung=True)
            return True
        return False

    # ---------- Vorgänge: bereinigte Mails dieser Sitzung ----------
    def vorgaenge_anzeigen(auswaehlen=None):
        """Liste in Reiter 2 auffüllen, neueste zuerst."""
        neueste = list(reversed(zustand["vorgaenge"]))
        vorgang_box.configure(values=[v["titel"] for v in neueste])
        if auswaehlen in neueste:
            vorgang_box.current(neueste.index(auswaehlen))
        elif vorgang_box.current() < 0 and neueste:
            vorgang_box.current(0)

    def gewaehlter_vorgang():
        neueste = list(reversed(zustand["vorgaenge"]))
        nummer = vorgang_box.current()
        return neueste[nummer] if 0 <= nummer < len(neueste) else zustand["vorgang"]

    def gewaehlte_zuordnung():
        vorgang = gewaehlter_vorgang()
        return vorgang["zuordnung"] if vorgang else {}

    def vorgang_beginnen(text):
        """Neue Mail → neuer Vorgang; dieselbe Mail noch einmal → bisheriger Vorgang."""
        vorgang = zustand["vorgang"]
        if vorgang is None or vorgang["quelle"] != text:
            nummer = zustand["vorgaenge"][-1]["nr"] + 1 if zustand["vorgaenge"] else 1
            vorgang = {"nr": nummer, "zeit": time.strftime("%H:%M"), "quelle": text,
                       "zuordnung": {}, "titel": ""}
            zustand["vorgaenge"].append(vorgang)
            del zustand["vorgaenge"][:-10]  # höchstens die letzten 10
            zustand["vorgang"] = vorgang
        return vorgang

    def vorgang_aktualisieren(bereinigt):
        vorgang = zustand["vorgang"]
        if vorgang is None:
            return
        vorgang["zuordnung"] = dict(zustand["zuordnung"])
        # Titel aus dem bereinigten Text: enthält also nur Platzhalter, keine echten Angaben
        erste = next((z.strip() for z in bereinigt.splitlines() if z.strip()), "")
        if len(erste) > 60:
            erste = erste[:57] + " …"
        vorgang["titel"] = (f"Mail {vorgang['nr']} · {vorgang['zeit']} · {erste} · "
                            f"{len(vorgang['zuordnung'])} Platzhalter")
        vorgaenge_anzeigen()

    def vorgang_gewechselt(_ereignis=None):
        vorgang_box.selection_clear()
        if text_lesen(antwort).strip():
            einsetzen()

    vorgang_box.bind("<<ComboboxSelected>>", vorgang_gewechselt)

    # ---------- Abbrechen ----------
    def abbrechen():
        if zustand["laeuft"] and zustand["abbruch"]:
            zustand["abbruch"].abbrechen()
            status("Wird abgebrochen …")

    def markieren():
        original.tag_remove("fund", "1.0", "end")
        if zustand["veraltet"]:
            return
        inhalt = text_lesen(original)
        for fund in zustand["funde"]:
            if not fund.get("aktiv", True):
                continue
            muster = [re.escape(fund["text"])] + [_als_wort(a) for a in fund.get("aliase", [])]
            for treffer in re.finditer("|".join(muster), inhalt):
                original.tag_add("fund", f"1.0+{treffer.start()}c", f"1.0+{treffer.end()}c")

    def neu_berechnen():
        """Platzhalter, Liste, Markierung und bereinigten Text aktualisieren.

        Grundlage ist immer der Text, zu dem die Funde gehören – nie ein später
        geänderter Originaltext (sonst stünden dessen echte Angaben im Ergebnis).
        """
        inhalt = zustand["quelle"] if zustand["quelle"] is not None else text_lesen(original)
        personen_zusammenfassen(inhalt, zustand["funde"])
        zustand["zuordnung"] = zuordnung_bilden(inhalt, zustand["funde"])
        liste.delete(*liste.get_children())
        for nummer, fund in enumerate(zustand["funde"]):
            aktiv = fund.get("aktiv", True)
            angabe = fund["text"].replace("\n", " ")
            if fund.get("aliase"):
                angabe += "   (auch: " + ", ".join(fund["aliase"]) + ")"
            if fund.get("gehoert_zu"):
                angabe += f"   (gehört zu {fund['gehoert_zu']})"
            elif fund.get("quelle") == "Teilname":
                angabe += "   (Teil mehrerer Namen)"
            if fund.get("quelle") == "von Hand":
                angabe += "   (von Hand)"
            elif fund.get("quelle") == "Sicherheitsnetz":
                angabe += "   (Sicherheitsnetz)"
            liste.insert("", "end", iid=str(nummer), values=(
                "☑" if aktiv else "☐", TYPEN[fund["typ"]], angabe,
                fund["platzhalter"] or "–"))
        funde_hinweis.aktualisieren()
        bereinigt = ersetzen(inhalt, zustand["zuordnung"], zusatz_ersetzungen(zustand["funde"]))
        text_setzen(sauber, bereinigt)
        for treffer in PLATZHALTER_MUSTER.finditer(bereinigt):
            sauber.tag_add("ph", f"1.0+{treffer.start()}c", f"1.0+{treffer.end()}c")
        markieren()
        vorgang_aktualisieren(bereinigt)
        aktiv = sum(1 for f in zustand["funde"] if f.get("aktiv", True))
        funde_info.configure(text=f"  {aktiv} von {len(zustand['funde'])} aktiv · "
                                  "Klick auf ☑ wählt ab")

    def umschalten(ereignis):
        zeile = liste.identify_row(ereignis.y)
        spalte = liste.identify_column(ereignis.x)
        if zeile and spalte == "#1":
            if veraltet_melden():
                return
            fund = zustand["funde"][int(zeile)]
            fund["aktiv"] = not fund.get("aktiv", True)
            neu_berechnen()
            liste.selection_set(zeile)

    def umschalten_taste(_ereignis):
        auswahl = liste.selection()
        if auswahl and not veraltet_melden():
            fund = zustand["funde"][int(auswahl[0])]
            fund["aktiv"] = not fund.get("aktiv", True)
            neu_berechnen()
            liste.selection_set(auswahl[0])
        return "break"

    liste.bind("<Button-1>", umschalten)
    liste.bind("<space>", umschalten_taste)

    def von_hand_hinzufuegen():
        if veraltet_melden():
            return
        if zustand["quelle"] is None:  # noch nicht bereinigt: ganz von Hand arbeiten
            zustand["quelle"] = text_lesen(original)
            vorgang_beginnen(zustand["quelle"])
        try:
            wert = original.get("sel.first", "sel.last").strip()
        except tk.TclError:
            status("Bitte zuerst im Originaltext die fehlende Angabe markieren.",
                   warnung=True)
            return
        if len(wert) < 2:
            status("Die Markierung ist zu kurz.", warnung=True)
            return
        typ = next(k for k, v in TYPEN.items() if v == art_wahl.get())
        for fund in zustand["funde"]:
            if fund["text"] == wert:
                fund["aktiv"] = True
                fund["typ"] = typ
                break
        else:
            zustand["funde"].append({"text": wert, "typ": typ, "quelle": "von Hand",
                                     "aktiv": True})
        neu_berechnen()
        status(f"„{wert}“ als {art_wahl.get()} hinzugefügt.")

    def bereinigen():
        if zustand["laeuft"]:
            return
        inhalt = text_lesen(original)
        modell = modell_wahl.get()
        if not inhalt.strip():
            status("Bitte zuerst einen Text einfügen.", warnung=True)
            return
        if not modell:
            modelle_aktualisieren()
            modell = modell_wahl.get()
            if not modell:
                return
        zustand["laeuft"] = True
        zustand["start"] = time.perf_counter()
        zustand["abbruch"] = abbruch = Abbruch()
        zustand["abschnitt"] = None
        knopf_bereinigen.configure(text="Abbrechen")
        knopf_entwurf.configure(state="disabled")
        knopf_lv.configure(state="disabled")
        threading.Thread(target=arbeiten, args=(modell, inhalt, abbruch), daemon=True).start()
        uhr(modell)

    def arbeiten(modell, inhalt, abbruch):
        def fortschritt(nummer, anzahl):
            zustand["abschnitt"] = (nummer, anzahl)
        try:
            ergebnisse.put(("ok", modell, durchlauf(modell, inhalt, abbruch, fortschritt)))
        except AbgebrochenFehler:
            ergebnisse.put(("abgebrochen", modell, None))
        except urllib.error.URLError:
            ergebnisse.put(("fehler", modell, "Ollama antwortet nicht. "
                                              "Ein Klick auf ↻ startet es."))
        except (RuntimeError, OSError, ValueError) as fehler:
            ergebnisse.put(("fehler", modell, str(fehler)))

    def uhr(modell):
        try:
            art, modell, daten = ergebnisse.get_nowait()
        except queue.Empty:
            sekunden = time.perf_counter() - zustand["start"]
            if not zustand["abbruch"].abgebrochen:
                nummer, anzahl = zustand.get("abschnitt") or (1, 1)
                teil = f"Abschnitt {nummer} von {anzahl} · " if anzahl > 1 else ""
                status(f"{modell} rechnet … {teil}{zahl(sekunden)} s  (auf diesem Rechner "
                       "dauert es etwas)")
            schnecke_zeigen(int(sekunden * 4))
            welle_setzen(sekunden * 3)
            wurzel.after(250, lambda: uhr(modell))
            return
        schnecke_verstecken()
        welle_setzen(0.0)
        zustand["laeuft"] = False
        knopf_bereinigen.configure(state="normal", text="Bereinigen")
        knopf_entwurf.configure(state="normal")
        knopf_lv.configure(state="normal" if word_da else "disabled")
        if art == "abgebrochen" or zustand["abbruch"].abgebrochen:
            status("Abgebrochen. Es wurde nichts geändert.")
            return
        if art == "fehler":
            status(daten, warnung=True)
            return
        # Ab jetzt gehören die Funde zu genau diesem Text
        zustand["quelle"] = daten["text"]
        vorgang_beginnen(daten["text"])
        vorgaenge_anzeigen(auswaehlen=zustand["vorgang"])
        # Von Hand ergänzte Funde bleiben erhalten, wenn sie auch im neuen Text stehen
        von_hand = [f for f in zustand["funde"] if f.get("quelle") == "von Hand"
                    and f["text"] in daten["text"]]
        neue = daten["funde"]
        bekannte = {f["text"] for f in neue}
        alle = neue + [f for f in von_hand if f["text"] not in bekannte]
        # Liste in der Reihenfolge, in der die Angaben im Text stehen
        inhalt = daten["text"]
        alle.sort(key=lambda f: inhalt.find(f["text"]) % (len(inhalt) + 1))
        zustand["funde"] = alle
        neu_berechnen()
        veraltet_pruefen()  # wurde der Text während des Rechnens geändert?
        eintraege = mess_eintraege(modell, daten)
        eintraege.append((f"{len(neue)} Funde", False))
        if daten["abschnitte"] > 1:
            eintraege.append((f"{daten['abschnitte']} Abschnitte", False))
        if daten["netz_anzahl"]:
            eintraege.append((f"{daten['netz_anzahl']} davon Sicherheitsnetz", True))
        verworfen = daten["roh_anzahl"] - daten["modell_anzahl"]
        if verworfen > 0:
            eintraege.append((f"{verworfen} verworfen", False))
        schildchen_zeigen(eintraege)

    def mess_eintraege(modell, daten):
        """Schildchen für Dauer, Modell, CPU/GPU (Tipp des Dozenten: immer mitzeigen)."""
        eintraege = [(f"Dauer {zahl(daten['dauer'], 1)} s", False), (modell, False),
                     (daten["prozessor"], daten["prozessor"] == "100 % CPU")]
        if daten["cpu"]:
            eintraege.append((f"CPU Ø {zahl(daten['cpu'][0])} % · max "
                              f"{zahl(daten['cpu'][1])} %", False))
        if daten["gpu"]:
            eintraege.append((f"GPU Ø {zahl(daten['gpu'][0])} % · max "
                              f"{zahl(daten['gpu'][1])} %", False))
        return eintraege

    # ---------- Antwort lokal entwerfen (Text erscheint Stück für Stück) ----------
    entwurf_fertig = queue.Queue()

    def entwerfen():
        if zustand["laeuft"]:
            return
        vorlage = text_lesen(sauber)
        if not vorlage.strip() or not zustand["zuordnung"]:
            hinweis2.configure(text="Bitte zuerst in Reiter 1 einen Text bereinigen.",
                               fg=WARNUNG)
            return
        if zustand["veraltet"]:
            hinweis2.configure(text="Originaltext in Reiter 1 geändert – bitte zuerst "
                                    "neu bereinigen.", fg=WARNUNG)
            return
        modell = modell_wahl.get()
        if not modell:
            modelle_aktualisieren()
            modell = modell_wahl.get()
            if not modell:
                return
        zustand["laeuft"] = True
        zustand["start"] = time.perf_counter()
        zustand["abbruch"] = abbruch = Abbruch()
        vorgaenge_anzeigen(auswaehlen=zustand["vorgang"])  # Entwurf gehört zur aktuellen Mail
        text_setzen(antwort, "")
        text_setzen(echt, "")
        hinweis2.configure(text="", fg=LEISE)
        knopf_entwurf.configure(text="Abbrechen")
        knopf_bereinigen.configure(state="disabled")
        knopf_lv.configure(state="disabled")
        stuecke = queue.Queue()

        def schreiben():
            try:
                entwurf_fertig.put(("ok", entwurf_durchlauf(modell, vorlage, stuecke.put,
                                                            abbruch)))
            except AbgebrochenFehler:
                entwurf_fertig.put(("abgebrochen", None))
            except urllib.error.URLError:
                entwurf_fertig.put(("fehler", "Ollama antwortet nicht. "
                                              "Ein Klick auf ↻ startet es."))
            except (RuntimeError, OSError, ValueError) as fehler:
                entwurf_fertig.put(("fehler", str(fehler)))

        threading.Thread(target=schreiben, daemon=True).start()
        entwurf_uhr(modell, stuecke)

    def entwurf_uhr(modell, stuecke):
        while True:  # neue Textstücke anhängen
            try:
                antwort.insert("end", stuecke.get_nowait())
                antwort.see("end")
            except queue.Empty:
                break
        try:
            art, daten = entwurf_fertig.get_nowait()
        except queue.Empty:
            sekunden = time.perf_counter() - zustand["start"]
            if not zustand["abbruch"].abgebrochen:
                status(f"{modell} schreibt einen Entwurf … {zahl(sekunden)} s")
            schnecke_zeigen(int(sekunden * 4))
            welle_setzen(sekunden * 3)
            wurzel.after(150, lambda: entwurf_uhr(modell, stuecke))
            return
        while not stuecke.empty():
            antwort.insert("end", stuecke.get_nowait())
        schnecke_verstecken()
        welle_setzen(0.0)
        zustand["laeuft"] = False
        knopf_entwurf.configure(state="normal", text="Antwort lokal entwerfen")
        knopf_bereinigen.configure(state="normal")
        knopf_lv.configure(state="normal" if word_da else "disabled")
        if art == "abgebrochen" or zustand["abbruch"].abgebrochen:
            text_setzen(antwort, "")
            status("Entwurf abgebrochen.")
            return
        if art == "fehler":
            status(daten, warnung=True)
            return
        # Fettdruck-Sternchen (Markdown) mancher Modelle entfernen
        text_setzen(antwort, text_lesen(antwort).replace("**", "").strip())
        einsetzen()  # prüft auch auf erfundene Namen und fremde Angaben
        woerter = len(text_lesen(antwort).split())
        schildchen_zeigen(mess_eintraege(modell, daten) + [(f"Entwurf {woerter} Wörter", False)])

    # ---------- Farbwelt wechseln ----------
    def farbwelt_wechseln(name):
        if name == FARBWELT or name not in FARBWELTEN:
            return
        alt_bg, alt_leise = HINTERGRUND.lower(), LEISE.lower()
        farbwelt_setzen(name)
        ersatz = {alt_bg: HINTERGRUND, alt_leise: LEISE}

        def alle(widget):
            yield widget
            for kind in widget.winfo_children():
                yield from alle(kind)

        for widget in list(alle(wurzel)):
            if isinstance(widget, PillKnopf):
                if widget._bg.lower() == alt_bg:
                    widget._bg = HINTERGRUND
                tk.Canvas.configure(widget, bg=widget._bg)
                widget._zeichnen()
            elif isinstance(widget, Karte):
                widget.neu_zeichnen()
            elif isinstance(widget, FarbPunkt):
                widget.aktiv = widget.name == name
                widget.zeichnen()
            elif isinstance(widget, LeerHinweis):
                widget.faerben()
            elif not isinstance(widget, (ttk.Widget, tk.Toplevel)) or widget is wurzel:
                for option in ("bg", "fg"):
                    try:
                        wert = str(widget.cget(option)).lower()
                    except tk.TclError:
                        continue
                    if wert in ersatz:
                        widget.configure(**{option: ersatz[wert]})
        stil.configure(".", background=HINTERGRUND)
        sauber.tag_configure("ph", background=HINTERGRUND)
        kopf_zeichnen()
        if zustand["schilder"]:
            schildchen_zeigen(zustand["schilder"])

    def einsetzen():
        if not gewaehlte_zuordnung():
            hinweis2.configure(text="Bitte zuerst in Reiter 1 einen Text bereinigen.",
                               fg=WARNUNG)
            return
        vorgang = gewaehlter_vorgang()
        zuordnung = gewaehlte_zuordnung()
        _, anzahl, unbekannt = zurueckuebersetzen(text_lesen(antwort), zuordnung)
        ergebnis, stellen = zurueckuebersetzen_stellen(text_lesen(antwort), zuordnung)
        text_setzen(echt, ergebnis)
        for anfang, ende, _platzhalter in stellen:
            echt.tag_add("ein", f"1.0+{anfang}c", f"1.0+{ende}c")
        # Angaben, die nicht von der Person stammen (von der KI erfunden), markieren
        fremd = antwort_pruefen(text_lesen(antwort), zuordnung)
        for _art, text in fremd:
            anfang = "1.0"
            while True:
                anfang = echt.search(text, anfang, stopindex="end")
                if not anfang:
                    break
                ende = f"{anfang}+{len(text)}c"
                echt.tag_add("fremd", anfang, ende)
                anfang = ende
        mail = f" (Mail {vorgang['nr']})" if vorgang else ""
        if unbekannt:
            hinweis2.configure(text=f"{anzahl} ersetzt{mail} · unbekannt: {', '.join(unbekannt)}"
                                    " – passt die Antwort zur gewählten Mail?", fg=WARNUNG)
        elif fremd:
            liste_fremd = ", ".join(f"{art} {text}" for art, text in fremd[:3])
            if len(fremd) > 3:
                liste_fremd += f" und {len(fremd) - 3} weitere"
            hinweis2.configure(text=f"Achtung, nicht von Ihnen: {liste_fremd} – bitte prüfen",
                               fg=WARNUNG)
        else:
            hinweis2.configure(text=f"{anzahl} Platzhalter ersetzt{mail}", fg=LEISE)

    # ---------- Reiter 3: Lebenslauf ----------
    lv_meldungen = queue.Queue()

    def lv_art_anzeige(fund):
        if fund["typ"] == "NAME":
            if fund.get("quelle") == "Teilname":
                return "Name (Teil)"
            return "Name (Referenz)" if fund.get("rolle") == "referenz" else "Name (Kandidat/in)"
        return {"ONLINE": "Profil-Link", "ADRESSE": "Anschrift"}.get(fund["typ"], TYPEN[fund["typ"]])

    def lv_neu_berechnen():
        lv = zustand["lv"]
        text = lv["text"] or ""
        personen_zusammenfassen(text, lv["funde"])
        lebenslauf_ersatz_setzen(text, lv["funde"])
        lv_liste.delete(*lv_liste.get_children())
        for nummer, fund in enumerate(lv["funde"]):
            angabe = fund["text"].replace("\n", " ")
            if fund.get("aliase"):
                angabe += "   (auch: " + ", ".join(fund["aliase"]) + ")"
            if fund.get("gehoert_zu"):
                angabe += f"   (gehört zu {fund['gehoert_zu']})"
            if fund.get("quelle") in ("von Hand", "Sicherheitsnetz"):
                angabe += f"   ({fund['quelle']})"
            lv_liste.insert("", "end", iid=str(nummer), values=(
                "☑" if fund.get("aktiv", True) else "☐", lv_art_anzeige(fund), angabe,
                fund.get("ersatz") or "–"))
        neu, stellen = lebenslauf_ersetzen(text, lv["funde"])
        text_setzen(lv_vorschau, neu)
        for anfang, ende in stellen:
            lv_vorschau.tag_add("ersatz", f"1.0+{anfang}c", f"1.0+{ende}c")
        lv_text.tag_remove("fund", "1.0", "end")
        for fund in lv["funde"]:
            if not fund.get("aktiv", True):
                continue
            muster = "|".join(_als_wort(s) for s in [fund["text"], *fund.get("aliase", [])])
            for treffer in re.finditer(muster, text):
                lv_text.tag_add("fund", f"1.0+{treffer.start()}c", f"1.0+{treffer.end()}c")
        aktiv = sum(1 for f in lv["funde"] if f.get("aktiv", True))
        lv_funde_info.configure(text=f"  {aktiv} von {len(lv['funde'])} aktiv · Klick auf ☑ "
                                     "wählt ab · Stationen und Ausbildung bleiben stehen")

    def lv_umschalten(ereignis):
        zeile = lv_liste.identify_row(ereignis.y)
        if zeile and lv_liste.identify_column(ereignis.x) == "#1":
            fund = zustand["lv"]["funde"][int(zeile)]
            fund["aktiv"] = not fund.get("aktiv", True)
            lv_neu_berechnen()
            lv_liste.selection_set(zeile)

    def lv_umschalten_taste(_ereignis):
        auswahl = lv_liste.selection()
        if auswahl:
            fund = zustand["lv"]["funde"][int(auswahl[0])]
            fund["aktiv"] = not fund.get("aktiv", True)
            lv_neu_berechnen()
            lv_liste.selection_set(auswahl[0])
        return "break"

    lv_liste.bind("<Button-1>", lv_umschalten)
    lv_liste.bind("<space>", lv_umschalten_taste)

    def lv_hinzufuegen():
        if not zustand["lv"]["text"]:
            status("Bitte zuerst einen Lebenslauf öffnen.", warnung=True)
            return
        try:
            wert = lv_text.get("sel.first", "sel.last").strip()
        except tk.TclError:
            status("Bitte zuerst links im Lebenslauf die fehlende Angabe markieren.", warnung=True)
            return
        if len(wert) < 2:
            status("Die Markierung ist zu kurz.", warnung=True)
            return
        typ, rolle = LV_ARTEN[lv_art_wahl.get()]
        for fund in zustand["lv"]["funde"]:
            if fund["text"] == wert:
                fund.update(aktiv=True, typ=typ)
                if rolle:
                    fund["rolle"] = rolle
                break
        else:
            neu = {"text": wert, "typ": typ, "quelle": "von Hand", "aktiv": True}
            if rolle:
                neu["rolle"] = rolle
            zustand["lv"]["funde"].append(neu)
        lv_neu_berechnen()
        status(f"„{wert}“ als {lv_art_wahl.get()} hinzugefügt.")

    def lv_oeffnen():
        if zustand["laeuft"]:
            if zustand["lv"]["laeuft"]:
                abbrechen()
            return
        from tkinter import filedialog
        pfad = filedialog.askopenfilename(
            parent=wurzel, title="Lebenslauf öffnen",
            filetypes=[("Lebensläufe", "*.pdf *.docx *.doc *.rtf *.odt"), ("Alle Dateien", "*.*")])
        if not pfad:
            return
        modell = modell_wahl.get()
        if not modell:
            modelle_aktualisieren()
            modell = modell_wahl.get()
            if not modell:
                return
        zustand["laeuft"] = zustand["lv"]["laeuft"] = True
        zustand["start"] = time.perf_counter()
        zustand["abbruch"] = abbruch = Abbruch()
        zustand["abschnitt"] = None
        zustand["lv"]["phase"] = "word"
        knopf_lv.configure(state="disabled", text="Word liest …")
        knopf_bereinigen.configure(state="disabled")
        knopf_entwurf.configure(state="disabled")
        knopf_lv_speichern.configure(state="disabled")
        knopf_lv_ordner.pack_forget()
        lv_hinweis.configure(text=LV_HINWEIS, fg=LEISE)
        zustand["lv"].update(datei=pfad, funde=[], gespeichert=None, auftrag=None)
        lv_verlauf_anzeigen()
        lv_datei.configure(text=os.path.basename(pfad))

        def arbeiten():
            def fortschritt(nummer, anzahl):
                zustand["abschnitt"] = (nummer, anzahl)
            try:
                text = lebenslauf_lesen(pfad)
                lv_meldungen.put(("text", text))
                lv_meldungen.put(("ok", lebenslauf_durchlauf(modell, text, abbruch, fortschritt)))
            except AbgebrochenFehler:
                lv_meldungen.put(("abgebrochen", None))
            except urllib.error.URLError:
                lv_meldungen.put(("fehler", "Ollama antwortet nicht. Ein Klick auf ↻ startet es."))
            except (RuntimeError, OSError, ValueError) as fehler:
                lv_meldungen.put(("fehler", str(fehler)))

        threading.Thread(target=arbeiten, daemon=True).start()
        lv_uhr(modell)

    def lv_fertig():
        schnecke_verstecken()
        welle_setzen(0.0)
        zustand["laeuft"] = zustand["lv"]["laeuft"] = False
        knopf_lv.configure(state="normal", text="Lebenslauf öffnen")
        knopf_bereinigen.configure(state="normal")
        knopf_entwurf.configure(state="normal")
        knopf_lv_speichern.configure(state="normal" if zustand["lv"]["funde"] else "disabled")

    # ---------- Reiter 3: speichern als Word und PDF, danach Gegenprüfung ----------
    lv_speicher_meldungen = queue.Queue()

    def lv_speichern():
        lv = zustand["lv"]
        if zustand["laeuft"] or not lv["text"] or not lv.get("datei"):
            return
        if not any(f.get("aktiv", True) for f in lv["funde"]):
            status("Es ist keine Angabe ausgewählt – es gäbe nichts zu ersetzen.", warnung=True)
            return
        if not os.path.exists(lv["datei"]):
            status(f"Die Originaldatei „{os.path.basename(lv['datei'])}“ ist nicht mehr da "
                   "(verschoben oder gelöscht). Bitte neu öffnen.", warnung=True)
            return
        from tkinter import filedialog, messagebox
        ziel = filedialog.asksaveasfilename(
            parent=wurzel, title="Pseudonymisierten Lebenslauf speichern",
            initialdir=os.path.dirname(lv["datei"]),
            initialfile="Lebenslauf_Kandidat_pseudonymisiert.docx", defaultextension=".docx",
            filetypes=[("Word-Dokument", "*.docx")])
        if not ziel:
            return
        if not ziel.lower().endswith(".docx"):
            ziel += ".docx"
        werte = lebenslauf_werte(lv["funde"])
        namensteile = {w for f in lv["funde"] if f["typ"] == "NAME" and f.get("aktiv", True)
                       for w in re.findall(r"\w{3,}", f["text"])}
        dateiname = os.path.basename(ziel).lower()
        im_namen = [w for w in sorted(namensteile | set(werte), key=len, reverse=True)
                    if w.lower() in dateiname]
        if im_namen and not messagebox.askyesno(
                "Dateiname prüfen", f"Der Dateiname enthält „{im_namen[0]}“ und verrät damit "
                                    "die Person. Trotzdem so speichern?", parent=wurzel):
            return
        ziel_pdf = os.path.splitext(ziel)[0] + ".pdf"
        if os.path.exists(ziel_pdf) and not messagebox.askyesno(
                "PDF ersetzen?", f"„{os.path.basename(ziel_pdf)}“ gibt es schon. Ersetzen?",
                parent=wurzel):
            return
        paare = lebenslauf_ersetzungen(lv["text"], lv["funde"])
        zustand["laeuft"] = True
        zustand["start"] = time.perf_counter()
        zustand["lv"]["phase"] = "speichern"
        for knopf in (knopf_lv, knopf_lv_speichern, knopf_bereinigen, knopf_entwurf):
            knopf.configure(state="disabled")
        knopf_lv_ordner.pack_forget()
        lv_hinweis.configure(text=LV_HINWEIS, fg=LEISE)

        def arbeiten():
            try:
                docx, pdf, links = lebenslauf_speichern(lv["datei"], paare, ziel)
                lv_speicher_meldungen.put(("gespeichert", None))
                pruefung = lebenslauf_gegenpruefen(docx, pdf, werte)
                lv_speicher_meldungen.put(("fertig", (docx, pdf, links, pruefung)))
            except (RuntimeError, OSError, ValueError) as fehler:
                lv_speicher_meldungen.put(("fehler", str(fehler)))

        threading.Thread(target=arbeiten, daemon=True).start()
        lv_speicher_uhr()

    def lv_speicher_uhr():
        try:
            art, wert = lv_speicher_meldungen.get_nowait()
        except queue.Empty:
            sekunden = time.perf_counter() - zustand["start"]
            if zustand["lv"]["phase"] == "speichern":
                status(f"Word ersetzt die Angaben und speichert … {zahl(sekunden)} s")
            else:
                status(f"Gegenprüfung: neue Dateien werden gelesen … {zahl(sekunden)} s")
            schnecke_zeigen(int(sekunden * 4))
            welle_setzen(sekunden * 3)
            wurzel.after(250, lv_speicher_uhr)
            return
        if art == "gespeichert":
            zustand["lv"]["phase"] = "pruefen"
            wurzel.after(50, lv_speicher_uhr)
            return
        lv_fertig()
        if art == "fehler":
            status(wert, warnung=True)
            return
        docx, pdf, links, pruefung = wert
        zustand["lv"]["gespeichert"] = docx
        if zustand["lv"].get("auftrag"):
            zustand["lv"]["auftrag"]["gespeichert"] = docx
            lv_verlauf_anzeigen()
        knopf_lv_ordner.pack(side="left", padx=(0, px(6)), before=lv_hinweis)
        reste = {datei: liste for datei, liste in pruefung.items() if liste}
        if reste:
            beschreibung = "; ".join(f"{datei}: {', '.join(liste[:3])}" for datei, liste in reste.items())
            status(f"Gespeichert, aber die Gegenprüfung findet noch: {beschreibung} – "
                   "bitte die Dateien prüfen.", warnung=True)
            lv_hinweis.configure(text="Achtung: Gegenprüfung nicht bestanden.", fg=WARNUNG)
            return
        eintraege = [(f"{os.path.splitext(os.path.basename(docx))[0]} · Word + PDF", False),
                     ("Gegenprüfung: keine Angabe mehr enthalten", True)]
        if links:
            eintraege.append((f"{links} Links entfernt", False))
        eintraege.append(("Dateieigenschaften geleert", False))
        schildchen_zeigen(eintraege)
        lv_hinweis.configure(text=f"Gespeichert im Ordner „{os.path.basename(os.path.dirname(docx))}“",
                             fg=LEISE)

    def lv_ordner_oeffnen():
        datei = zustand["lv"].get("gespeichert")
        if datei and os.path.exists(datei):
            subprocess.Popen(["explorer", "/select,", os.path.normpath(datei)])

    # ---------- Reiter 3: frühere Aufträge (nur im Arbeitsspeicher) und Zurücksetzen ----------
    def lv_verlauf_titel(auftrag):
        stand = "gespeichert" if auftrag.get("gespeichert") else "nicht gespeichert"
        return f"{auftrag['zeit']} · {auftrag['name']} · {stand}"

    def lv_verlauf_anzeigen():
        verlauf = zustand["lv_verlauf"]
        lv_verlauf_box.configure(values=[lv_verlauf_titel(a) for a in verlauf])
        aktuell = zustand["lv"].get("auftrag")
        if aktuell in verlauf:
            lv_verlauf_wahl.set(lv_verlauf_titel(aktuell))
        else:
            lv_verlauf_wahl.set(f"Frühere Aufträge ({len(verlauf)})" if verlauf
                                else "Frühere Aufträge (noch keine)")

    def lv_auftrag_merken():
        """Neuer Auftrag in den Verlauf. Die Fundliste wird geteilt: spätere Häkchen,
        Ergänzungen und das Speichern landen automatisch auch im Verlauf."""
        lv = zustand["lv"]
        auftrag = {"zeit": time.strftime("%H:%M"), "name": os.path.basename(lv["datei"]),
                   "datei": lv["datei"], "text": lv["text"], "funde": lv["funde"],
                   "gespeichert": None}
        zustand["lv_verlauf"].insert(0, auftrag)
        del zustand["lv_verlauf"][LV_VERLAUF_MAX:]
        lv["auftrag"] = auftrag
        lv_verlauf_anzeigen()

    def lv_auftrag_oeffnen(_ereignis=None):
        lv_verlauf_box.selection_clear()
        nummer = lv_verlauf_box.current()
        if zustand["laeuft"]:
            status("Bitte warten, bis die App fertig ist (oder abbrechen).", warnung=True)
            lv_verlauf_anzeigen()
            return
        if not 0 <= nummer < len(zustand["lv_verlauf"]):
            return
        auftrag = zustand["lv_verlauf"][nummer]
        zustand["lv"].update(text=auftrag["text"], funde=auftrag["funde"], datei=auftrag["datei"],
                             gespeichert=auftrag["gespeichert"], auftrag=auftrag)
        text_setzen(lv_text, auftrag["text"])
        lv_datei.configure(text=auftrag["name"])
        lv_neu_berechnen()
        knopf_lv_speichern.configure(state="normal")
        if auftrag["gespeichert"] and os.path.exists(auftrag["gespeichert"]):
            knopf_lv_ordner.pack(side="left", padx=(0, px(6)), before=lv_hinweis)
            lv_hinweis.configure(text="Gespeichert im Ordner „"
                                      f"{os.path.basename(os.path.dirname(auftrag['gespeichert']))}“",
                                 fg=LEISE)
        else:
            knopf_lv_ordner.pack_forget()
            lv_hinweis.configure(text=LV_HINWEIS, fg=LEISE)
        lv_verlauf_anzeigen()
        status(f"Auftrag von {auftrag['zeit']} wieder geöffnet: {auftrag['name']}")

    lv_verlauf_box.bind("<<ComboboxSelected>>", lv_auftrag_oeffnen)

    def lv_zuruecksetzen():
        if zustand["laeuft"]:
            status("Bitte warten, bis die App fertig ist (oder abbrechen).", warnung=True)
            return
        zustand["lv"].update(text=None, funde=[], datei=None, gespeichert=None, auftrag=None)
        text_setzen(lv_text, "")
        text_setzen(lv_vorschau, "")
        lv_liste.delete(*lv_liste.get_children())
        lv_datei.configure(text="")
        lv_funde_info.configure(text="  Stationen und Ausbildung bleiben stehen")
        knopf_lv_speichern.configure(state="disabled")
        knopf_lv_ordner.pack_forget()
        lv_hinweis.configure(text=LV_HINWEIS, fg=LEISE)
        lv_verlauf_anzeigen()
        status("Reiter zurückgesetzt. Frühere Aufträge bleiben in der Auswahl oben, "
               "bis Sie die App schließen.")

    def lv_uhr(modell):
        try:
            art, wert = lv_meldungen.get_nowait()
        except queue.Empty:
            sekunden = time.perf_counter() - zustand["start"]
            if zustand["lv"]["phase"] == "word":
                status(f"Word liest den Lebenslauf … {zahl(sekunden)} s")
            elif not zustand["abbruch"].abgebrochen:
                nummer, anzahl = zustand.get("abschnitt") or (1, 1)
                teil = f"Abschnitt {nummer} von {anzahl} · " if anzahl > 1 else ""
                status(f"{modell} sucht die Angaben zur Person … {teil}{zahl(sekunden)} s")
            schnecke_zeigen(int(sekunden * 4))
            welle_setzen(sekunden * 3)
            wurzel.after(250, lambda: lv_uhr(modell))
            return
        if art == "text":  # Word ist fertig, jetzt rechnet das Modell
            zustand["lv"].update(text=wert, funde=[], phase="modell")
            text_setzen(lv_text, wert)
            text_setzen(lv_vorschau, "")
            lv_liste.delete(*lv_liste.get_children())
            knopf_lv.configure(state="normal", text="Abbrechen")
            wurzel.after(50, lambda: lv_uhr(modell))
            return
        lv_fertig()
        if art == "abgebrochen" or zustand["abbruch"].abgebrochen:
            status("Abgebrochen. Der Lebenslauf ist gelesen, aber noch nicht geprüft.")
            return
        if art == "fehler":
            status(wert, warnung=True)
            return
        zustand["lv"]["funde"] = sorted(
            wert["funde"], key=lambda f: wert["text"].find(f["text"]) % (len(wert["text"]) + 1))
        lv_neu_berechnen()
        lv_auftrag_merken()
        knopf_lv_speichern.configure(state="normal" if zustand["lv"]["funde"] else "disabled")
        eintraege = mess_eintraege(modell, wert)
        eintraege.append((f"{len(wert['funde'])} Angaben", False))
        if wert["netz_anzahl"]:
            eintraege.append((f"{wert['netz_anzahl']} davon Sicherheitsnetz", True))
        if wert["abschnitte"] > 1:
            eintraege.append((f"{wert['abschnitte']} Abschnitte", False))
        schildchen_zeigen(eintraege)

    original.bind("<Control-Return>", lambda _e: (bereinigen(), "break")[1])
    antwort.bind("<Control-Return>", lambda _e: (einsetzen(), "break")[1])

    # Figuren in den leeren Textfeldern (verschwinden, sobald Text drinsteht)
    LeerHinweis(original, "katze", "Fügen Sie hier eine Mail ein. Namen und Kontaktdaten "
                                   "werden auf Ihrem Rechner unkenntlich gemacht.")
    LeerHinweis(sauber, "eule", "Hier erscheint der bereinigte Text. "
                                "Lesen Sie ihn vor dem Senden gegen.")
    funde_hinweis = LeerHinweis(liste, "hund", "Hier erscheinen die gefundenen Angaben. "
                                               "Klicken Sie dazu auf „Bereinigen“.",
                                hoehe_figur=78, rely=0.55)
    LeerHinweis(echt, "taube", "Hier kommt die Antwort mit den echten Angaben zurück.")
    LeerHinweis(lv_text, "fuchs", "Öffnen Sie einen Lebenslauf (PDF oder Word). "
                                  "Name, Anschrift, Telefon, Geburtsdatum und Kontakte werden "
                                  "ersetzt, Stationen und Ausbildung bleiben stehen.")
    LeerHinweis(lv_vorschau, "pinguin", "Hier erscheint der pseudonymisierte Lebenslauf. "
                                        "Lesen Sie ihn vor dem Weitergeben gegen.")
    LeerHinweis(antwort, "eichhoernchen", "Fügen Sie hier die Antwort der Cloud-KI "
                                          "mit den Platzhaltern ein – oder lassen Sie "
                                          "das lokale Modell einen Entwurf schreiben.")

    reiter_wechseln(0)
    bereit_zeigen("aus")
    startklar()  # Ollama bei Bedarf starten, Modelle holen, Standardmodell vorladen
    wurzel.after(300, meldungen_abholen)
    wurzel.after(10000, nachsehen)
    original.focus_set()
    wurzel.mainloop()


if __name__ == "__main__":
    main()
