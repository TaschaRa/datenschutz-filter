"""Eigene Figuren für den Datenschutz-Filter (Strichzeichnungen als SVG).

Alle Figuren sind für diese App selbst gezeichnet. Schwarze Konturen,
weiße Flächen, Hintergrund durchsichtig.
"""

_STRICH = 'stroke="#141414" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"'


def _svg(inhalt, breite=120, hoehe=100):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {breite} {hoehe}" '
            f'width="{breite}" height="{hoehe}">{inhalt}</svg>')


# Fenstersymbol (Titelleiste und Taskleiste): Katzenkopf mit Augenmaske auf Salbei
SYMBOL = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">'
    '<circle cx="32" cy="32" r="30" fill="#DCE6DA"/>'
    '<g stroke="#141414" stroke-width="2.5" stroke-linejoin="round" fill="#fff">'
    '<path d="M15 27 L17 9 L29 20 Z"/><path d="M49 27 L47 9 L35 20 Z"/>'
    '<circle cx="32" cy="34" r="18"/>'
    '<rect x="12" y="25" width="40" height="11" rx="5.5" fill="#141414"/></g>'
    '<ellipse cx="24" cy="30.5" rx="3.6" ry="2.6" fill="#fff"/>'
    '<ellipse cx="40" cy="30.5" rx="3.6" ry="2.6" fill="#fff"/>'
    '<path d="M30 41 H34 L32 43.5 Z" fill="#141414"/></svg>'
)

FIGUREN = {
    # Eule mit Brille, liest einen Brief gegen
    "eule": _svg(f'''
<g fill="#fff" {_STRICH}>
  <path d="M38 36 L34 19 L49 28"/>
  <path d="M82 36 L86 19 L71 28"/>
  <ellipse cx="60" cy="56" rx="26" ry="30"/>
  <path d="M40 60 Q34 72 42 80" fill="none"/>
  <path d="M80 60 Q86 72 78 80" fill="none"/>
  <circle cx="50" cy="44" r="9"/>
  <circle cx="70" cy="44" r="9"/>
  <path d="M59 44 H61" fill="none"/>
  <path d="M57 52 L60 57 L63 52 Z" fill="#141414"/>
  <path d="M52 86 V93 M48 93 H56 M68 86 V93 M64 93 H72" fill="none"/>
  <rect x="42" y="63" width="36" height="22" rx="3"/>
  <path d="M42 65 L60 76 L78 65" fill="none"/>
</g>
<circle cx="51" cy="45" r="3" fill="#141414"/>
<circle cx="71" cy="45" r="3" fill="#141414"/>'''),

    # Katze mit Augenmaske: macht Namen unkenntlich
    "katze": _svg(f'''
<g fill="#fff" {_STRICH}>
  <path d="M78 84 Q98 84 96 66" fill="none"/>
  <path d="M42 66 Q38 94 52 94 H68 Q82 94 78 66"/>
  <path d="M38 40 L42 20 L56 32 Z"/>
  <path d="M82 40 L78 20 L64 32 Z"/>
  <circle cx="60" cy="48" r="24"/>
  <rect x="33" y="38" width="54" height="14" rx="7" fill="#141414"/>
  <path d="M58 57 H62 L60 60 Z" fill="#141414"/>
  <path d="M56 63 Q60 66 64 63" fill="none"/>
  <path d="M36 58 L24 56 M36 62 L24 65 M84 58 L96 56 M84 62 L96 65" fill="none"/>
</g>
<ellipse cx="49" cy="45" rx="5" ry="3.5" fill="#fff"/>
<ellipse cx="71" cy="45" rx="5" ry="3.5" fill="#fff"/>'''),

    # Schnecke mit Briefumschlag als Haus: langsam wie die CPU
    "schnecke": _svg(f'''
<g fill="#fff" {_STRICH}>
  <path d="M16 86 H90 Q100 86 100 76 V58" fill="none"/>
  <path d="M100 58 L95 41 M100 58 L107 42" fill="none"/>
  <rect x="28" y="44" width="54" height="38" rx="4"/>
  <path d="M28 46 L55 64 L82 46" fill="none"/>
  <path d="M97 68 Q101 71 105 68" fill="none"/>
</g>
<circle cx="95" cy="40" r="3" fill="#141414"/>
<circle cx="107" cy="41" r="3" fill="#141414"/>'''),

    # Spürhund mit Lupe: sucht die Personendaten (leere Fundliste)
    "hund": _svg(f'''
<g fill="#fff" {_STRICH}>
  <path d="M38 84 Q22 80 25 64" fill="none"/>
  <path d="M38 92 Q30 60 50 52 L68 52 Q82 60 78 92 Z"/>
  <path d="M48 92 H58 M62 92 H72" fill="none"/>
  <path d="M72 36 Q92 34 92 44 Q92 51 74 51"/>
  <ellipse cx="58" cy="38" rx="18" ry="16"/>
  <path d="M46 26 Q33 31 38 51 Q47 48 49 34 Z" fill="#141414"/>
  <path d="M74 64 L87 73" fill="none"/>
  <path d="M89 79 L80 88" stroke-width="5" fill="none"/>
  <circle cx="97" cy="70" r="11"/>
  <path d="M92 66 Q95 62 99 63" fill="none" stroke-width="1.8"/>
</g>
<circle cx="65" cy="34" r="2.6" fill="#141414"/>
<circle cx="91" cy="43" r="3.2" fill="#141414"/>''', 120, 100),

    # Brieftaube bringt den Brief mit den echten Angaben zurück
    "taube": _svg(f'''
<g fill="#fff" {_STRICH}>
  <path d="M28 58 L11 51 L15 62 L11 71 L30 65"/>
  <path d="M28 58 Q40 40 66 44 Q84 46 92 38 Q100 33 105 40 Q101 47 96 49 Q90 64 66 68 Q44 72 28 58 Z"/>
  <path d="M50 50 Q58 22 80 18 Q76 40 66 51 Z"/>
  <path d="M60 46 Q66 36 74 31" fill="none" stroke-width="1.8"/>
  <path d="M105 40 L113 42 L105 45 Z" fill="#141414"/>
  <path d="M108 44 V52" fill="none" stroke-width="1.8"/>
  <rect x="97" y="52" width="24" height="16" rx="2"/>
  <path d="M97 54 L109 61 L121 54" fill="none"/>
  <path d="M62 68 L60 78 M74 66 L74 76" fill="none"/>
</g>
<circle cx="98" cy="40" r="2.3" fill="#141414"/>''', 130, 100),

    # Fuchs mit Aktenmappe: bringt den Lebenslauf (Reiter 3, leerer Lebenslauf)
    "fuchs": _svg(f'''
<g fill="#fff" {_STRICH}>
  <path d="M70 88 Q102 92 104 64 Q105 50 94 46 Q99 66 78 76"/>
  <path d="M94 46 Q105 50 104 61 Q99 52 94 46 Z" fill="#141414"/>
  <path d="M44 92 Q38 64 52 54 H68 Q82 64 76 92 Z"/>
  <path d="M50 92 H58 M62 92 H70" fill="none"/>
  <path d="M44 30 L41 9 L57 22 Z"/>
  <path d="M76 30 L79 9 L63 22 Z"/>
  <path d="M45.5 24 L44 14.5 L51 21 Z" fill="#141414" stroke-width="1"/>
  <path d="M74.5 24 L76 14.5 L69 21 Z" fill="#141414" stroke-width="1"/>
  <path d="M39 30 Q40 19 60 19 Q80 19 81 30 Q80 44 60 55 Q40 44 39 30 Z"/>
  <path d="M46 38 Q60 47 74 38" fill="none" stroke-width="1.8"/>
  <path d="M57 50 H63 L60 53 Z" fill="#141414"/>
  <path d="M55 66 V61 H67 V66" fill="none"/>
  <rect x="45" y="66" width="32" height="21" rx="3"/>
  <path d="M45 74 H77" fill="none"/>
  <path d="M59 72 H63 V76 H59 Z" fill="#141414" stroke-width="1"/>
</g>
<circle cx="52" cy="33" r="2.6" fill="#141414"/>
<circle cx="68" cy="33" r="2.6" fill="#141414"/>'''),

    # Pinguin mit geschwärztem Namensschild: der pseudonymisierte Lebenslauf (Vorschau)
    "pinguin": _svg(f'''
<g {_STRICH}>
  <path d="M36 56 Q24 66 31 80 Q38 72 40 62 Z" fill="#141414"/>
  <path d="M84 56 Q96 66 89 80 Q82 72 80 62 Z" fill="#141414"/>
  <ellipse cx="60" cy="57" rx="25" ry="34" fill="#141414"/>
  <ellipse cx="60" cy="64" rx="17" ry="25" fill="#fff"/>
  <path d="M46 37 Q60 26 74 37 Q75 48 60 51 Q45 48 46 37 Z" fill="#fff"/>
  <path d="M56 43 H64 L60 48 Z" fill="#141414"/>
  <path d="M48 91 Q52 95 57 91 M63 91 Q68 95 72 91" fill="none"/>
  <path d="M53 51 L50 62 M67 51 L70 62" fill="none" stroke-width="1.8"/>
  <rect x="43" y="62" width="34" height="19" rx="3" fill="#fff"/>
  <rect x="48" y="68" width="24" height="7" rx="3.5" fill="#141414" stroke="none"/>
</g>
<circle cx="54" cy="39" r="2.4" fill="#141414"/>
<circle cx="66" cy="39" r="2.4" fill="#141414"/>'''),

    # Eichhörnchen versteckt einen Brief
    "eichhoernchen": _svg(f'''
<g {_STRICH}>
  <path d="M42 82 Q8 74 16 42 Q22 18 46 28 Q30 40 40 58 Q46 70 42 82 Z" fill="#141414"/>
  <ellipse cx="60" cy="66" rx="16" ry="20" fill="#fff"/>
  <path d="M62 31 L64 20 L71 30" fill="#fff"/>
  <circle cx="67" cy="40" r="12" fill="#fff"/>
  <path d="M52 86 H58 M64 86 H70" fill="none"/>
  <rect x="60" y="58" width="26" height="17" rx="3" fill="#fff"/>
  <path d="M60 60 L73 68 L86 60" fill="none"/>
</g>
<circle cx="71" cy="38" r="2.4" fill="#141414"/>
<circle cx="78.5" cy="42" r="1.8" fill="#141414"/>'''),
}
