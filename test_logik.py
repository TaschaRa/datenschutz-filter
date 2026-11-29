"""Tests für Ersetzen und Zurückübersetzen (ohne Modell).

Start:  python test_logik.py
"""

import http.server
import threading
import time
import unittest
import urllib.error

import datenschutz_filter
from datenschutz_filter import (Abbruch, AbgebrochenFehler, abschnitte_bilden, antwort_pruefen,
                                antwort_umwandeln, erfundene_namen,
                                funde_pruefen, ersetzen, im_text_finden,
                                docx_inhalt, lebenslauf_ersatz_setzen, lebenslauf_ersetzen,
                                lebenslauf_ersetzungen, reste_finden,
                                lebenslauf_filtern, lebenslauf_netz, word_text_saeubern,
                                personen_zusammenfassen, sicherheitsnetz, wert_saeubern,
                                zuordnung_bilden, zurueckuebersetzen,
                                zurueckuebersetzen_stellen, zusatz_ersetzungen)

TEXT = ("Hallo, ich bin Jana Wiesner, erreichbar unter jana.wiesner@example.com. "
        "Mein Mann Tobias Wiesner holt das Paket ab.\nViele Grüße\nJana Wiesner")


class TestFundePruefen(unittest.TestCase):
    def test_erfundene_funde_werden_verworfen(self):
        roh = [{"text": "Jana Wiesner", "typ": "NAME"},
               {"text": "Max Mustermann", "typ": "NAME"}]
        funde = funde_pruefen(TEXT, roh)
        self.assertEqual([f["text"] for f in funde], ["Jana Wiesner"])

    def test_doppelte_und_leere_funde(self):
        roh = [{"text": "Jana Wiesner", "typ": "NAME"},
               {"text": "Jana Wiesner", "typ": "NAME"},
               {"text": " ", "typ": "NAME"}, "kein dict"]
        self.assertEqual(len(funde_pruefen(TEXT, roh)), 1)

    def test_unbekannte_art_wird_kennnummer(self):
        funde = funde_pruefen(TEXT, [{"text": "Tobias Wiesner", "typ": "PERSON"}])
        self.assertEqual(funde[0]["typ"], "KENNNUMMER")

    def test_abweichende_leerzeichen(self):
        text = "Anschrift: Birkenallee 14,\n10115 Berlin"
        self.assertEqual(im_text_finden(text, "Birkenallee 14, 10115 Berlin"),
                         "Birkenallee 14,\n10115 Berlin")


class TestModellantwort(unittest.TestCase):
    def test_felder_werden_zu_funden(self):
        funde = antwort_umwandeln({"namen": ["Jana Wiesner"], "emails": [],
                                   "online_kennungen": "@jana", "unsinn": ["x"]})
        self.assertEqual(funde, [{"text": "Jana Wiesner", "typ": "NAME"},
                                 {"text": "@jana", "typ": "ONLINE"}])

    def test_kaputte_antwort(self):
        self.assertEqual(antwort_umwandeln(["kein", "dict"]), [])

    def test_vorsatz_und_punkt_werden_entfernt(self):
        text = "Meine IBAN: DE12 3456. Ende."
        self.assertEqual(wert_saeubern(text, "IBAN: DE12 3456."), "DE12 3456")
        self.assertEqual(wert_saeubern(text, "DE12 3456."), "DE12 3456")


class TestErsetzen(unittest.TestCase):
    def setUp(self):
        self.funde = funde_pruefen(TEXT, [
            {"text": "Tobias Wiesner", "typ": "NAME"},
            {"text": "Jana Wiesner", "typ": "NAME"},
            {"text": "jana.wiesner@example.com", "typ": "EMAIL"},
        ])

    def test_platzhalter_in_reihenfolge_und_gleiche_angabe_gleicher_platzhalter(self):
        zuordnung = zuordnung_bilden(TEXT, self.funde)
        self.assertEqual(zuordnung["[NAME_1]"], "Jana Wiesner")
        self.assertEqual(zuordnung["[NAME_2]"], "Tobias Wiesner")
        sauber = ersetzen(TEXT, zuordnung)
        self.assertEqual(sauber.count("[NAME_1]"), 2)
        self.assertIn("[EMAIL_1]", sauber)
        self.assertNotIn("Wiesner", sauber)
        self.assertNotIn("example.com", sauber)

    def test_abgewaehlter_fund_bleibt_stehen(self):
        self.funde[0]["aktiv"] = False  # Tobias Wiesner
        zuordnung = zuordnung_bilden(TEXT, self.funde)
        sauber = ersetzen(TEXT, zuordnung)
        self.assertIn("Tobias Wiesner", sauber)
        self.assertNotIn("[NAME_2]", sauber)
        self.assertEqual(self.funde[0]["platzhalter"], "")

    def test_hin_und_zurueck_ergibt_original(self):
        zuordnung = zuordnung_bilden(TEXT, self.funde)
        zurueck, anzahl, unbekannt = zurueckuebersetzen(ersetzen(TEXT, zuordnung), zuordnung)
        self.assertEqual(zurueck, TEXT)
        self.assertEqual(anzahl, 4)
        self.assertEqual(unbekannt, [])

    def test_ohne_funde_bleibt_text_gleich(self):
        self.assertEqual(ersetzen(TEXT, {}), TEXT)


class TestZurueckuebersetzen(unittest.TestCase):
    ZUORDNUNG = {"[NAME_1]": "Jana Wiesner", "[EMAIL_1]": "jana.wiesner@example.com"}

    def test_unbekannte_platzhalter_werden_gemeldet(self):
        text, anzahl, unbekannt = zurueckuebersetzen(
            "Liebe [NAME_1], Ihr Mann [NAME_7] ...", self.ZUORDNUNG)
        self.assertEqual(text, "Liebe Jana Wiesner, Ihr Mann [NAME_7] ...")
        self.assertEqual(anzahl, 1)
        self.assertEqual(unbekannt, ["[NAME_7]"])

    def test_kleinschreibung_und_leerzeichen_der_cloud_ki(self):
        text, anzahl, _ = zurueckuebersetzen("Mail an [ email_1 ]", self.ZUORDNUNG)
        self.assertEqual(text, "Mail an jana.wiesner@example.com")
        self.assertEqual(anzahl, 1)


class TestGleichePerson(unittest.TestCase):
    TEXT = ("Hallo, hier schreibt Jana Wiesner. Mein Mann Tobias Wiesner holt das Paket. "
            "Bitte an Frau Wiesner liefern. Danke, Jana (jana.wiesner@example.com)")

    def bereinigen(self, funde):
        personen_zusammenfassen(self.TEXT, funde)
        zuordnung = zuordnung_bilden(self.TEXT, funde)
        return ersetzen(self.TEXT, zuordnung, zusatz_ersetzungen(funde)), zuordnung

    def test_vorname_allein_bekommt_platzhalter_der_person(self):
        funde = funde_pruefen(self.TEXT, [{"text": "Jana Wiesner", "typ": "NAME"},
                                          {"text": "Tobias Wiesner", "typ": "NAME"},
                                          {"text": "jana.wiesner@example.com", "typ": "EMAIL"}])
        sauber, zuordnung = self.bereinigen(funde)
        self.assertEqual(zuordnung["[NAME_1]"], "Jana Wiesner")
        self.assertIn("Danke, [NAME_1] ([EMAIL_1])", sauber)
        self.assertEqual(funde[0]["aliase"], ["Jana"])

    def test_gemeinsamer_nachname_wird_eigener_platzhalter(self):
        funde = funde_pruefen(self.TEXT, [{"text": "Jana Wiesner", "typ": "NAME"},
                                          {"text": "Tobias Wiesner", "typ": "NAME"}])
        sauber, zuordnung = self.bereinigen(funde)
        self.assertNotIn("Wiesner", sauber.replace("jana.wiesner", ""))
        self.assertIn("Frau [NAME_3]", sauber)
        self.assertEqual(zuordnung["[NAME_3]"], "Wiesner")

    def test_einzeln_gemeldeter_vorname_gehoert_zur_person(self):
        funde = funde_pruefen(self.TEXT, [{"text": "Jana Wiesner", "typ": "NAME"},
                                          {"text": "Jana", "typ": "NAME"}])
        sauber, zuordnung = self.bereinigen(funde)
        self.assertEqual(funde[1]["gehoert_zu"], "Jana Wiesner")
        self.assertEqual(funde[1]["platzhalter"], "[NAME_1]")
        self.assertNotIn("[NAME_2]", zuordnung)
        self.assertIn("Danke, [NAME_1]", sauber)

    def test_abgewaehlte_person_laesst_vorname_stehen(self):
        funde = funde_pruefen(self.TEXT, [{"text": "Jana Wiesner", "typ": "NAME"}])
        funde[0]["aktiv"] = False
        sauber, _ = self.bereinigen(funde)
        self.assertIn("Danke, Jana", sauber)

    def test_erfundene_namen_im_entwurf(self):
        self.assertEqual(erfundene_namen("Guten Tag Frau Müller, Herr [NAME_1] und Frau [NAME_2]"),
                         ["Frau Müller"])
        self.assertEqual(erfundene_namen("Guten Tag [NAME_1], Ihr Kundenservice"), [])

    def test_zurueck_mit_stellen(self):
        zuordnung = {"[NAME_1]": "Jana Wiesner", "[EMAIL_1]": "j@example.com"}
        text, stellen = zurueckuebersetzen_stellen("Hallo [NAME_1], Mail an [email_1]. [NAME_9]",
                                                   zuordnung)
        self.assertEqual(text, "Hallo Jana Wiesner, Mail an j@example.com. [NAME_9]")
        self.assertEqual([text[a:b] for a, b, _ in stellen], ["Jana Wiesner", "j@example.com"])
        self.assertEqual([p for _, _, p in stellen], ["[NAME_1]", "[EMAIL_1]"])


class TestSicherheitsnetz(unittest.TestCase):
    TEXT = ("Mail: jana.wiesner@example.com, IBAN DE12 3456 7890 1234 5678 90, "
            "Instagram @jana_schreibt, IP 192.0.2.44. Bestellung 100234 am 20.11.2026.")

    def test_findet_feste_formate_ohne_modell(self):
        funde = sicherheitsnetz(self.TEXT, [])
        self.assertEqual({(f["typ"], f["text"]) for f in funde}, {
            ("EMAIL", "jana.wiesner@example.com"), ("BANK", "DE12 3456 7890 1234 5678 90"),
            ("ONLINE", "@jana_schreibt"), ("ONLINE", "192.0.2.44")})
        self.assertTrue(all(f["quelle"] == "Sicherheitsnetz" for f in funde))

    def test_keine_doppelten_und_kein_at_aus_der_mail(self):
        vom_modell = [{"text": "jana.wiesner@example.com", "typ": "EMAIL", "quelle": "Modell"}]
        funde = sicherheitsnetz(self.TEXT, vom_modell)
        self.assertEqual(sum(f["typ"] == "EMAIL" for f in funde), 1)
        self.assertNotIn("@example.com", [f["text"] for f in funde])

    def test_teilfund_wird_erweitert(self):
        funde = sicherheitsnetz("Instagram: @jana_x.", [{"text": "jana_x", "typ": "ONLINE"}])
        self.assertEqual([f["text"] for f in funde], ["@jana_x"])

    def test_keine_fehlalarme(self):
        text = "Version 1.2.3.4.5, Datum 03.07.1988, Preis 34,90 €, Code AB12 CDEF GHIJ KLMN"
        self.assertEqual(sicherheitsnetz(text, []), [])


class TestAbbrechen(unittest.TestCase):
    """Abbrechen trennt die Verbindung sofort (hier gegen einen langsamen Test-Server)."""

    def setUp(self):
        class Langsam(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                time.sleep(5)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Langsam)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.alte_url = datenschutz_filter.OLLAMA_URL
        datenschutz_filter.OLLAMA_URL = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        datenschutz_filter.OLLAMA_URL = self.alte_url
        self.server.shutdown()
        self.server.server_close()

    def test_abbrechen_beendet_anfrage_sofort(self):
        abbruch = Abbruch()
        threading.Timer(0.3, abbruch.abbrechen).start()
        start = time.perf_counter()
        with self.assertRaises(AbgebrochenFehler):
            datenschutz_filter._anfrage("/api/chat", {"x": 1}, timeout=30, abbruch=abbruch)
        self.assertLess(time.perf_counter() - start, 2)

    def test_ollama_aus_meldet_url_fehler(self):
        datenschutz_filter.OLLAMA_URL = "http://127.0.0.1:1"
        with self.assertRaises(urllib.error.URLError):
            datenschutz_filter._anfrage("/api/tags", timeout=2)


class TestAntwortPruefen(unittest.TestCase):
    def test_findet_fremde_angaben(self):
        antwort = ("Guten Tag [NAME_2], Frau Müller meldet sich unter 0800 123 4567 oder "
                   "service@shop.example. Ihre IBAN [BANK_1] ist hinterlegt.")
        self.assertEqual(antwort_pruefen(antwort, {"[NAME_2]": "Jana Wiesner"}), [
            ("Name", "Frau Müller"), ("Telefon", "0800 123 4567"),
            ("E-Mail", "service@shop.example")])

    def test_keine_fehlalarme(self):
        antwort = ("Guten Tag [NAME_1], Ihre Bestellung 100234 vom 20.11.2026 über 34,90 € "
                   "ist unterwegs. Frau [NAME_1] kann das Paket annehmen. Ihr Kundenservice")
        self.assertEqual(antwort_pruefen(antwort, {"[NAME_1]": "Jana Wiesner"}), [])


class TestAbschnitte(unittest.TestCase):
    def test_kurzer_text_bleibt_ganz(self):
        self.assertEqual(abschnitte_bilden("Hallo\nWelt", 100), ["Hallo\nWelt"])

    def test_langer_text_wird_geteilt_und_nichts_fehlt(self):
        zeilen = [f"Zeile {i}: Text mit etwas Inhalt.\n" for i in range(200)]
        text = "".join(zeilen)
        abschnitte = abschnitte_bilden(text, 500)
        self.assertGreater(len(abschnitte), 1)
        self.assertTrue(all(len(a) <= 500 for a in abschnitte))
        for zeile in zeilen:  # jede Zeile steckt in mindestens einem Abschnitt
            self.assertTrue(any(zeile in a for a in abschnitte), zeile)
        for vorne, hinten in zip(abschnitte, abschnitte[1:]):  # Überlappung an der Grenze
            self.assertTrue(hinten.startswith(vorne.splitlines(keepends=True)[-1]))

    def test_sehr_lange_zeile_wird_geteilt(self):
        text = "Wort " * 400  # 2000 Zeichen ohne Zeilenumbruch
        abschnitte = abschnitte_bilden(text, 300)
        self.assertTrue(all(len(a) <= 300 for a in abschnitte))
        self.assertEqual(text.split(), " ".join(abschnitte).split()[:len(text.split())])

    def test_funde_aus_allen_abschnitten(self):
        gefragt = []

        def falsches_modell(modell, abschnitt, abbruch=None):
            gefragt.append(abschnitt)
            return [{"text": "Jana Wiesner" if "Jana" in abschnitt else "Tobias Wiesner",
                     "typ": "NAME"}]
        alt = datenschutz_filter._abschnitt_pruefen
        datenschutz_filter._abschnitt_pruefen = falsches_modell
        try:
            text = "Jana Wiesner schreibt.\n" + "Füllzeile ohne Angaben.\n" * 400 + "Tobias Wiesner\n"
            schritte = []
            funde = datenschutz_filter.personendaten_finden(
                "x", text, fortschritt=lambda n, a: schritte.append((n, a)))
        finally:
            datenschutz_filter._abschnitt_pruefen = alt
        self.assertGreater(len(gefragt), 1)
        self.assertEqual(schritte[-1][0], schritte[-1][1])
        self.assertIn("Jana Wiesner", [f["text"] for f in funde])
        self.assertIn("Tobias Wiesner", [f["text"] for f in funde])


class TestLebenslauf(unittest.TestCase):
    TEXT = ("Lebenslauf – Miriam Achterberg\nMiriam Achterberg\nKastanienallee 21, 50667 Köln\n"
            "Telefon: 030 23125 461\nXing: www.xing.com/profile/Miriam_Achterberg\n"
            "Geboren am 14.05.1987 in Bonn\n2006 – 2011: Studium BWL, Universität zu Köln\n"
            "Referenzen\nDr. Henrik Vogt, Nordlicht Logistik GmbH, Tel. 030 23125 462\n"
            "Sabine Lenz, Bergmann AG\nKöln, 20.11.2026\nMiriam")

    def funde(self):
        roh = [{"text": "Miriam Achterberg", "typ": "NAME", "rolle": "kandidat"},
               {"text": "Kastanienallee 21, 50667 Köln", "typ": "ADRESSE", "rolle": "kandidat"},
               {"text": "Köln", "typ": "ADRESSE", "rolle": "kandidat"},  # nur ein Ort: verwerfen
               {"text": "030 23125 461", "typ": "TELEFON", "rolle": "kandidat"},
               {"text": "Henrik Vogt", "typ": "NAME", "rolle": "referenz"},
               {"text": "Sabine Lenz", "typ": "NAME", "rolle": "referenz"},
               {"text": "030 23125 462", "typ": "TELEFON", "rolle": "referenz"}]
        funde = lebenslauf_netz(self.TEXT, lebenslauf_filtern(funde_pruefen(self.TEXT, roh)))
        personen_zusammenfassen(self.TEXT, funde)
        return lebenslauf_ersatz_setzen(self.TEXT, funde)

    def test_rolle_bleibt_erhalten(self):
        funde = funde_pruefen(self.TEXT, [{"text": "Sabine Lenz", "typ": "NAME", "rolle": "referenz"}])
        self.assertEqual(funde[0]["rolle"], "referenz")

    def test_ort_allein_wird_verworfen(self):
        self.assertNotIn("Köln", [f["text"] for f in self.funde()])

    def test_netz_findet_link_und_geburtsdatum(self):
        texte = {f["text"]: f["typ"] for f in self.funde()}
        self.assertEqual(texte["www.xing.com/profile/Miriam_Achterberg"], "ONLINE")
        self.assertEqual(texte["14.05.1987"], "GEBURTSDATUM")

    def test_sprechender_ersatz(self):
        ersatz = {f["text"]: f["ersatz"] for f in self.funde()}
        self.assertEqual(ersatz["Miriam Achterberg"], "Kandidat/in")
        self.assertEqual(ersatz["Henrik Vogt"], "Referenz 1")
        self.assertEqual(ersatz["Sabine Lenz"], "Referenz 2")
        self.assertEqual(ersatz["14.05.1987"], "Jahrgang 1987")
        self.assertEqual(ersatz["Kastanienallee 21, 50667 Köln"], "Anschrift auf Anfrage")

    def test_ergebnis_ohne_personendaten_mit_stationen(self):
        neu, stellen = lebenslauf_ersetzen(self.TEXT, self.funde())
        for weg in ("Miriam", "Achterberg", "Kastanienallee", "030 23125", "xing", "14.05.1987",
                    "Henrik", "Vogt", "Sabine", "Lenz"):
            self.assertNotIn(weg, neu)
        for bleibt in ("Universität zu Köln", "Nordlicht Logistik GmbH", "Bergmann AG",
                       "Köln, 20.11.2026", "2006 – 2011"):
            self.assertIn(bleibt, neu)
        self.assertIn("Jahrgang 1987 in Bonn", neu)
        self.assertIn("Lebenslauf – Kandidat/in", neu)
        self.assertTrue(neu.endswith("Kandidat/in"))  # Vorname allein in der Unterschrift
        self.assertTrue(all(neu[a:b] for a, b in stellen))

    def test_ersetzungen_fuer_word_wie_vorschau(self):
        paare = dict(lebenslauf_ersetzungen(self.TEXT, self.funde()))
        self.assertEqual(paare["Geboren am 14.05.1987"], "Jahrgang 1987")
        self.assertEqual(paare["Miriam Achterberg"], "Kandidat/in")
        self.assertEqual(paare["Miriam"], "Kandidat/in")  # Vorname allein in der Unterschrift
        laengen = [len(alt) for alt in paare]
        self.assertEqual(laengen, sorted(laengen, reverse=True))  # längste zuerst

    def test_anschrift_in_zwei_teilen_nur_einmal_ersetzt(self):
        text = "Anschrift:\nMöwenstraße 8\n28195 Bremen\nStudium, Hochschule Bremen"
        funde = [{"text": "Möwenstraße 8", "typ": "ADRESSE", "aktiv": True},
                 {"text": "28195 Bremen", "typ": "ADRESSE", "aktiv": True}]
        lebenslauf_ersatz_setzen(text, funde)
        neu, _ = lebenslauf_ersetzen(text, funde)
        self.assertEqual(neu, "Anschrift:\nAnschrift auf Anfrage\nStudium, Hochschule Bremen")
        paare = dict(lebenslauf_ersetzungen(text, funde))
        self.assertEqual(paare, {"Möwenstraße 8": "Anschrift auf Anfrage", "28195 Bremen": ""})

    def test_mehrzeilige_angabe_wird_fuer_word_zerlegt(self):
        text = "Lindenweg 7\n04109 Leipzig"
        funde = [{"text": text, "typ": "ADRESSE", "aktiv": True}]
        lebenslauf_ersatz_setzen(text, funde)
        self.assertEqual(lebenslauf_ersetzungen(text, funde),
                         [("04109 Leipzig", ""), ("Lindenweg 7", "Anschrift auf Anfrage")])

    def test_gegenpruefung_findet_reste_auch_in_link_zielen(self):
        import tempfile, zipfile, os
        pfad = os.path.join(tempfile.mkdtemp(), "probe.docx")
        with zipfile.ZipFile(pfad, "w") as archiv:
            archiv.writestr("word/document.xml", "<w:p><w:r><w:t>Kandi</w:t></w:r><w:r><w:t>dat/in"
                            "</w:t></w:r></w:p><w:p><w:t>Mir</w:t><w:t>iam</w:t></w:p>")
            archiv.writestr("word/_rels/document.xml.rels",
                            '<Relationship Target="mailto:miriam.achterberg@example.com"/>')
        inhalt = docx_inhalt(pfad)
        self.assertIn("Kandidat/in", inhalt)
        self.assertEqual(reste_finden(inhalt, ["miriam.achterberg@example.com", "Miriam", "Lenz"]),
                         ["miriam.achterberg@example.com", "Miriam"])

    def test_name_in_grossbuchstaben_wird_mit_ersetzt(self):
        text = "MIRIAM ACHTERBERG\nControllerin\nKontakt: Miriam Achterberg\nGruß, MIRIAM"
        funde = [{"text": "Miriam Achterberg", "typ": "NAME", "rolle": "kandidat", "aktiv": True}]
        personen_zusammenfassen(text, funde)
        lebenslauf_ersatz_setzen(text, funde)
        neu, _ = lebenslauf_ersetzen(text, funde)
        self.assertEqual(neu, "Kandidat/in\nControllerin\nKontakt: Kandidat/in\nGruß, Kandidat/in")
        self.assertIn(("MIRIAM ACHTERBERG", "Kandidat/in"), lebenslauf_ersetzungen(text, funde))

    def test_word_text_saeubern(self):
        roh = "Zelle 1\r\x07Zelle 2\r\x07\r\x07Zeile\x0bUmbruch\x0cSeite\x1eWort\xa0Ende"
        self.assertEqual(word_text_saeubern(roh), "Zelle 1\nZelle 2\n\nZeile\nUmbruch\nSeite-Wort Ende")


class TestStartklar(unittest.TestCase):
    """Ollama starten, ohne wirklich etwas zu starten (Funktionen werden ersetzt)."""

    def setUp(self):
        self.alt = (datenschutz_filter.ollama_laeuft, datenschutz_filter.ollama_pfade,
                    datenschutz_filter.os.startfile, datenschutz_filter._warten_bis_bereit)

    def tearDown(self):
        (datenschutz_filter.ollama_laeuft, datenschutz_filter.ollama_pfade,
         datenschutz_filter.os.startfile, datenschutz_filter._warten_bis_bereit) = self.alt

    def test_laeuft_schon(self):
        datenschutz_filter.ollama_laeuft = lambda: True
        self.assertEqual(datenschutz_filter.ollama_starten(), "lief")

    def test_nicht_installiert(self):
        datenschutz_filter.ollama_laeuft = lambda: False
        datenschutz_filter.ollama_pfade = lambda: (r"C:\gibt\es\nicht.exe", r"C:\auch\nicht.exe")
        self.assertEqual(datenschutz_filter.ollama_starten(), "fehlt")

    def test_startet_die_app(self):
        gestartet = []
        datenschutz_filter.ollama_laeuft = lambda: False
        datenschutz_filter.ollama_pfade = lambda: (__file__, r"C:\auch\nicht.exe")
        datenschutz_filter.os.startfile = gestartet.append
        datenschutz_filter._warten_bis_bereit = lambda _s: True
        self.assertEqual(datenschutz_filter.ollama_starten(), "gestartet")
        self.assertEqual(gestartet, [__file__])


if __name__ == "__main__":
    unittest.main(verbosity=2)
