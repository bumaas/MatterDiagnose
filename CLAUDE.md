# MatterDiagnose — Projekt-Hinweise

Symcon-Modul, das die häufigsten Stolpersteine bei der Einbindung von Matter-Geräten prüft
(`IPSModuleStrict`, `declare(strict_types=1)`). Entstanden 01.09.2026 aus einer konkreten
Fehlersuche: Ein IKEA-Sensor ließ sich am nuc nicht koppeln, weil Windows die IPv6-Route ins
Thread-Netz nicht übernahm — die Diagnose sollte solche Ketten künftig in einem Klick zeigen.

## Struktur

`MatterDiagnose/module.php` ist nur Kleber: erheben, an die Bibliotheken übergeben, Befunde in
Texte übersetzen, Formular und Statusvariablen füllen. **Keine Logik, die man testen wollte,
gehört hierher.** Der testbare Kern liegt in `MatterDiagnose/libs/`, jede Klasse ohne
IPS-Aufrufe:

- `MdnsCodec` — mDNS-Nachrichten kodieren/dekodieren (RFC 6762/1035, Teilmenge)
- `MdnsBrowser` — der einzige Socket-Anteil; verschickt Queries, sammelt Antworten
- `MatterDiscovery` — verdichtet die Antworten zum Lagebild (Border Router, Geräte)
- `ThreadNetwork` — wertet die `_meshcop`-TXT-Records aus (Netzgesundheit)
- `RouteTable`, `OsAdapter` — Routingtabelle lesen und bewerten, Systemkommandos
- `SymconInventory` — was Symcon über seine Matter-Geräte weiß
- `DiagnosisEngine` — die Bewertung: aus Erhebungsdaten werden Befunde
- `ChangeTracker` — Vergleich zweier Läufe (macht aus der Momentaufnahme eine Überwachung)
- `RunBudget` — Zeitbudget des Laufs mit Reserve für den Erreichbarkeitstest (build 46)
- `DeviceInventory` — ein Eintrag je physischem Gerät (Host): Anbindung, Betriebsart,
  Annonce-Quelle, eine Spalte je System (`fabricColumns`: Symcon zuerst, fremde als A, B, …
  nach Gerätezahl). Die Spaltenzahl kennt erst der Lauf, deshalb baut `GetConfigurationForm()`
  das Formular aus `form.json` plus dem Attribut `Devices` — so überlebt die Liste das
  Schließen des Formulars. Fremde Systeme benennt der Anwender über `FabricNames`
  (Kennung → Name), die Auswahlliste dazu kommt aus denselben Spalten. Die Namen setzt
  `DeviceInventory::withNames` ein, im Lauf und noch einmal in `GetConfigurationForm()`
  auf die gespeicherten Spalten; bis build 96 galt ein neuer Name erst nach dem nächsten
  Lauf (Burkhard 23.10.2026, Test in `ModuleTest`).
- `DeviceIdentity` — Hersteller/Modell hinter einer Nummer (build 41): andere Dienste desselben
  Geräts (`_shelly`, `_hue`, `_googlecast`, `_hap`, `_esphomelib`; eigene mDNS-Runde
  `BUDGET_IDENTITY`, Zuordnung über Adresse, Host oder MAC im Hostnamen) und `libs/oui.php`
  (IEEE-Auszug, 4.800 Präfixe, neu mit `tests/gen_oui.php <oui.csv>`). Thread-Kennungen sind
  zufällig — dort gibt es nichts zu holen.
- `FindingSummary` — die Befunde eines Laufs als kurzer Klartext (build 75): eine Zeile je
  Befund mit Handlungsbedarf samt Geräten und Abhilfe, Gutbefunde als Zahl. Speist die
  Variable `Findings`, `MATD_RunSelfTest` und `MATD_RunDiagnosis`.
- `ForeignText` — fremder Text aus dem Netz (mDNS-Instanznamen, TXT, Reverse-Namen) ohne
  Steuer-/Formatzeichen, höchstens 40 Zeichen (build 75, MCP-Regel 17). Angewandt in
  `DeviceIdentity::describe`, `DeviceInventory::reverseLabel` und beim Border-Router-Namen in
  `MatterDiscovery::collect`; seit build 78 auch auf die Textfelder aus `_meshcop`
  (`ThreadNetwork::parseMeshcop`: `nn`, `vn`, `mn` …), den Hersteller in `routerLabel`, den
  Hostnamen als Gerätenamen (`DeviceInventory::build`) und die Hostnamen koppelbereiter Geräte
  (`DiagnosisEngine::commissionableLabel`). Bereinigt wird an der Verwendungsstelle, nicht beim
  Dekodieren: Die TXT-Werte enthalten auch Binärfelder (`xp`, `sb`, `omr`).

## MCP-Tauglichkeit (0.9 build 75)

Eine KI liest über den MCP-Server kein README, nur Formular, Variablen, Log und Funktionen
(Regeln: `~\.claude\skills\symcon-modul-repo\mcp-tauglichkeit.md`). Deshalb:
`MATD_RunSelfTest(): string` gibt den letzten Lauf wieder (ohne Lauf, ohne Wirkung — sofort),
`MATD_RunDiagnosis(bool $pingDevices): string` startet einen (10–30 s; am nuc 22 s ohne Ping,
knapp unter dem 30-s-Timeout von `symcon_rpc.php`; unter macOS mit Ping bis 28 s Budget). Seit build 77 läuft je Instanz nur ein
Lauf (Semaphore `MatterDiagnose.<ID>` in `diagnose()`); ein zweiter wartet nicht, sondern
meldet „läuft bereits“ (`RunLockTest`). Die private Laufmethode heißt `diagnose()`,
weil PHP-Methodennamen nicht nach Groß-/Kleinschreibung unterscheiden — `runDiagnosis` hätte mit
`RunDiagnosis` kollidiert. Drei unsichtbare Labels in `form.json` (`visible: false`) erklären
Funktionen, Dauer und Variablen. `RequestAction` nennt bei unbekanntem Ident die gültigen.
`symcon-mcp-check`: 0 Fehler, 0 Warnungen. **Blindtest 05.10.2026 an 0.9 #75** (Skill
`symcon-blindtest`, Protokoll `E:\Desktop\Smart Home\Eigenes\nuc\checks\2026-10-05_matterdiagnose-blindtest-*.md`):
alle elf Aufgaben, 28 Aufrufe, kein Fehlversuch. Seine Befunde in build 76: Hinweis ordnet
`Diagnosis`/`Monitor` ausdrücklich `RunDiagnosis(true/false)` zu, der Knopf nennt den Ping, die
Legende zählt „im Netz sichtbar“, Geräte tragen die Symcon-Instanz (`#30402`).

`README.md` / `README.en.md` sind die Anwenderdoku nach Punkt 10 der Referenz-Checkliste;
`docs/bericht.png` ist der Beispielbericht darin (anonymisiert).

## Grundprinzip: Befunde statt Messwerte

Ein Befund ist `{severity, id, params}` — `ok | notice | blocker`, stabile ID, Parameter. Die
Anzeigetexte stehen als Katalog in `module.php` (`$catalog`), die Übersetzungen in
`locale.json`.

**Jeder Befund muss zu einer Handlung führen und in Anwendersprache stehen.** Was keine
Handlung nach sich zieht, wird nicht gemeldet. Wo ein Befehl nötig ist, steht er fertig zum
Kopieren im Feld „Auszuführende Befehle"; **ausgeführt wird nie etwas**, die Diagnose ist rein
lesend.

**Zurückgezogene Befunde** führt `DiagnosisEngineTest` als `$retiredFindings`, kein Szenario
darf sie je wieder liefern: `own_controller_missing`, `own_controller_ok` und
`port5353_competition` (paresy, 02.09.2026: Symcon ist als Controller reiner Konsument und
annonciert sich nicht; den mDNS-Port hält Bonjour bzw. Avahi, ohne die Symcon nicht startet)
sowie `foreign_fabrics` (die Zahl fremder Systeme führt zu keiner Handlung).

## Prüfen

`C:\php\php C:\Users\Burkhard\.claude\tools\modul_build.php T:\modules\MatterDiagnose` prüft
library.json, PHP-Syntax, JSON-Gültigkeit, Tests, `check_locale.php`, Stil und Git-Stand in
einem Durchgang. Beim Entwickeln einzeln:

```bash
C:/php/php tests/run_tests.php           # alle Unit-Tests, je Datei ein Prozess (Stand 11.11.2026: 2242 Prüfungen)
C:/php/php tests/DiagnosisEngineTest.php # eine Testdatei allein — so ruft die CI jede auf
C:/php/php tests/check_locale.php        # Übersetzungs-Vollständigkeit
C:/php/php tests/check_presentations.php # Darstellungsparameter
```

Eigener Testrahmen, kein PHPUnit. Jede `*Test.php` bindet `tests/harness.php` ein und ist damit
ein eigenständiges Programm (Schlusszeile „N Prüfungen, M Fehler", Exit 0/1 — das liest
`rotgruen.php`); jede Warnung oder Notice bricht ab. `tests/run_tests.php` startet jede in einem
eigenen Prozess und summiert die Schlusszeilen, die CI ruft sie einzeln per Glob auf — eine neue
`*Test.php` läuft also ohne Workflow-Änderung mit. Bis build 78 lud `run_tests.php` alle in einen
Prozess; Variablen und Stub-Zustand wanderten dann von Test zu Test, ein Test konnte dort grün
und in der CI rot sein. Die Harness hängt `module.php` an den offiziellen Kernel-Stub
(`symcon/SymconStubs`, Submodul `tests/stubs`, gepinnt auf `bf2950f`; nie
`submodule update --remote`). **`ModuleTest`** prüft dort Create, ApplyChanges, Formular und
Aktionen ohne Netz; der Diagnoselauf selbst bleibt den Bibliothekstests. Overrides in der Harness
brauchen die Signaturen aus `ModuleStrictStubs.php`, nicht aus `ModuleStubs.php`
(`SetTimerInterval` liefert dort `bool`, ohne `$start`). Drei Tests halten die Struktur zusammen:

- **`FindingCatalogTest`** — Befund-IDs der `DiagnosisEngine` und Katalogeinträge in
  `module.php` müssen deckungsgleich sein; sonst fiele ein neuer Befund erst im Formular auf
  (als nackte ID), ein entfernter bliebe als Leiche liegen.
- **`ReadmeCoverageTest`** — beide READMEs müssen jeden Befund abdecken, dafür trägt jede
  Befundgruppe einen `<!-- findings: id1 id2 … -->`-Kommentar. Doku-Aktualität ist damit CI.
- **`FormActionsTest`** — Formular-Buttons müssen `IPS_RequestAction($id, '<Ident>', …)` rufen;
  die globale `RequestAction()` nimmt (VariablenID, Wert) und stürzt mit „Wrong parameter
  count" ab. Ein RPC-Test der Modulmethode deckt Formular-Klicks **nicht** ab.

**Fixtures sind echte Mitschnitte** (`tests/fixtures/mdns/*.bin`, `os/*.txt`, Szenario-JSONs;
frische holt `tests/capture_fixtures.php` aus dem LAN). Keine Förmlichkeit: Eine erfundene
Routen-Fixture (`Manuell 256` statt `Standard`) hielt hier einen Parserfehler bei grünem Test
verborgen (globale `CLAUDE.md`, „Eine erfundene Fixture …").

Bibliothek auf der Produktivanlage per `MC_ReloadModule` mit Ordnername `MatterDiagnose` neu
einlesen (siehe globale `CLAUDE.md`).

## Ablauf eines Laufs

`BUDGET_TOTAL` 24 s: 4 s die erste mDNS-Runde (`BUDGET_MDNS`), je 2 s die Nachfragen (ein
Versuch je Runde — unbeantwortete AAAA-Fragen an IPv4-Hosts sind normal), dazu Direktabfragen,
Identität und Reverse-Runde; der Rest bleibt dem Erreichbarkeitstest. Dessen Versuchszahl
leitet `OsAdapter::pingAttempts` aus der Restzeit ab, plattformabhängig: Windows kostet
n·Timeout + (n−1)·1 s Pause (gemessen 18.09.2026: 13,9 s für `ping -6 -n 5 -w 2000` auf ein
schlafendes Thread-Gerät), Linux (n−1)·1 s + Timeout. Mit dem alten Modell (n·Timeout) lief der
nuc 28 s statt 22 s.

`MonitorInterval` (Minuten, Vorgabe 60, 0 = aus) wiederholt die Prüfung im Hintergrund; im
Wächterlauf wird **nicht** gepingt, damit schlafende Batteriegeräte in Ruhe bleiben. Die
Variable `Changes` wird nur beschrieben, wenn sich gegenüber dem Vorlauf wirklich etwas
geändert hat — sie ist der Anknüpfungspunkt für eine Benachrichtigung (Rezept in der README).

Die Momentaufnahme (`ChangeTracker`, `VERSION` 2 seit build 31) führt Befunde je Gegenstand
(`<id>@<subject>`, etwa Präfix oder Route), damit eine zweite veraltete Route nicht im ersten
Eintrag verschwindet. Ein stummer Lauf (`mdns_silent`) übernimmt per `carryOver` den Vorlauf —
sonst meldet ein Aussetzer alles als behoben und der nächste alles als neu. Dasselbe im Kleinen
seit build 64: Ein `thread_prefix_untested` übernimmt die Erreichbarkeitsaussage des Vorlaufs
für dieses Präfix (Wächterlauf ohne Ping, dann Handlauf ohne Ping-Ergebnis gab am nuc „Neuer
Befund" und eine Minute später „Behoben"; ein roter `thread_prefix_unreachable` wäre so als
behoben erschienen).
Seit build 73 bleibt `device_fabrics_full` (`STICKY_FINDINGS`) per `carrySticky` in der
Momentaufnahme stehen, wenn er aus einem Lauf fehlt: Die Systemzahl ist eine Untergrenze aus
den Annoncen, am nuc kam und ging der Hinweis dreimal in zwei Wochen (18.09.–02.10.2026),
ohne dass ein System entfernt wurde. Kein „Behoben", kein zweites „Neuer Befund"; Burkhard:
„es ist ja keine Warnung, der ich nachgehen muss". Der Bericht zeigt den aktuellen Lauf.
Kopplungsfenster-Befunde werden gar nicht verglichen; eine neue `VERSION` verwirft den alten
Stand, der erste Lauf danach meldet nichts.

**Debug-Fenster (build 36):** `SendDebug` je Lauf — mDNS-Antworten je Quelle, Border Router und
Geräte mit Adressen und Schlafangabe, offene Nachfragen, Direktabfragen je Router,
Routentabelle roh und geparst, Bewertung, Pings, Symcon-Geräte mit Abo, seit build 47 die
gemessene Dauer je Abschnitt, seit build 91 die Werte der _meshcop-Felder `nn vn tv xp pt at sb` je
Border Router (`ThreadNetwork::debugFields`, Binärfelder als Hex; Boui t/144417/59: `dns-sd`
zeigt nicht druckbare Bytes nur als „?“, für `thread_dataset_mismatch` fehlten so die Werte). Bei einer Forumsrückfrage ist das der Auszug, um den man bittet;
Loerdys Dump (66 KB) hat in einem Durchgang zwei Fehldiagnosen aufgedeckt.

## Regeln aus Lehrgeld

Die Regeln zu einzelnen Themen stehen in `.claude/rules/`. Claude Code lädt sie bei Arbeit an den
passenden Dateien; andere Assistenten lesen die passende Datei bitte vor einer Änderung:

- `mdns.md` — mDNS abfragen, Nachfragen, Direktabfragen, nur namentlich gefundene Geräte
- `thread-routen.md` — Thread-Präfixe, Routen, Systembefehle je Plattform (Windows, Linux, macOS)
- `geraete.md` — Geräte, Controller und Bridges erkennen und benennen
- `anzeige.md` — Befundtexte zu vermissten Geräten, Änderungsliste

**Kein Urteil ohne vollständige Beweislage:** Einer falschen Löschempfehlung für eine Route wurde
gefolgt, die Route war richtig (Einzelheiten in `thread-routen.md`).

### Befund-Disziplin

- **Ein Befund ohne nötige Handlung ist keiner — auch nicht als Blocker** (build 52, Ralf
  `t/144417/22`): Kein IPv6, aber zwei einwandfrei laufende WLAN-Geräte; der rote `no_ipv6`
  verlangte eine wirkungslose Reparatur. `DiagnosisEngine::threadInvolved` entscheidet: Border
  Router, Thread-Präfix oder ein Gerät nur mit IPv6 → Blocker `no_ipv6`, sonst der Hinweis
  `no_ipv6_no_thread` („Ihre Geräte brauchen keine").
- **Eine unbelegte Folge gehört nicht als Tatsache in einen Befund** (build 46): Der Text
  behauptete, nach einem Neustart von Symcon komme die Verbindung nicht wieder zustande —
  Loerdys Neustart der SymBox widerlegte das, die stumme GRILLPLATS lieferte weiter Werte.
  Seitdem „kann scheitern", mit dem Feldtest als Gegenbeispiel im Text.
- **`CM=0` ist kein Kopplungsfenster** (build 20): Shelly annonciert `_matterc._udp` nach jedem
  Boot minutenlang mit geschlossenem Fenster. Nur `CM >= 1` zählt.
- **Ein gekoppeltes Gerät mit `CM=0` ist kein Hinweis wert** (build 86, Loerdy PN
  t/144583/15): Sein Shelly Plug S Gen3 (Id 5) lief in Symcon und annoncierte zusätzlich
  `_matterc` mit `CM=0`. `no_commissionable_closed_only` nannte ihn und riet „vermutlich
  anderes System, Werksreset nötig“. Seither fallen Geräte heraus, deren Host oder Adresse
  (ohne Link-Local) auch in einer `_matter._tcp`-Ansage steht, gleich in welchem System, und
  der Text nennt nur, was das geschlossene Fenster belegt. Szenarien
  `commissionable_closed_paired`/`_mixed`, Texttest `ClosedWindowTextTest`.

### Zeitbudget und Erreichbarkeitstest

- **Erst messen, dann zuschreiben** (build 46/47): Aus einer 6-Sekunden-Lücke im Debug wurde
  die falsche Erklärung „der Matter-Konfigurator braucht bei 21 Geräten 6 s". Gemessen
  (18.09.2026, `IPS_GetConfigurationForm` dreimal je Instanz): **nuc 1,06 s bei 5 Geräten,
  Testbox 1,02 s bei 7** — feste Wartezeit, wächst nicht mit der Gerätezahl (C++-Gegenprobe
  fehlt, Neustadt hat keine Matter-Instanz). In der Lücke steckte die mDNS-Abgleichsrunde
  (`missesSomethingKnown`), die nur bei fehlenden Geräten läuft. Abhilfe: `BUDGET_PING_RESERVE`
  (7 s) vor jedem optionalen Schritt, Abgleichsrunde kürzen statt streichen, `readInventory()`
  (teuer, einmal) von `matchInventory()` getrennt. **Eine Zeitlücke benennt keine Ursache.**
- **Die Reserve gehört dem Ping, nicht dem, was davor noch passiert** (build 80, Burkhard
  05.10.2026: „diese Meldung bekomme ich immer"): Am nuc kam jeder Handlauf bei 17,4 von 24 s
  am Prüfpunkt an (die erste Nachfragerunde darf an die Reserve), las dann noch 1 s Routen
  (drei `netsh`-Aufrufe), und für zwei Ping-Versuche blieben 5,5 s — zu wenig
  (`pingAttempts` verlangt mindestens zwei). **Gepingt wurde nie**; der Hinweis sagte nur
  „übersprungen (Zeitbudget) oder nicht eindeutig". Seither liest der Lauf Routen und
  IPv6-Einstellungen gleich zu Beginn (dieselbe Routentabelle wie für die Schnittstelle), und
  `thread_prefix_untested` ist nach Ursache geteilt: `_budget`, `_no_device`, `_quick`
  (Wächter, Routen unlesbar), das Basis-ID heißt nur noch „Ping-Ausgabe nicht lesbar". Ein
  Befundtext nennt genau eine Ursache (`UntestedReasonTest`); im Debug steht ein
  übersprungener Ping mit der Restzeit.
  In der Momentaufnahme stehen alle Varianten unter `thread_prefix_untested@<präfix>` — ein
  Wechsel der Ursache ist kein neuer Befund (build 81, Code-Review).
- **Anbrechen ist nicht aufzehren** (build 81, Burkhard 05.10.2026: die Meldung kam trotz
  build 80 wieder): Am nuc kam der Lauf nach der Nachfrage an zwei vermissten Shellys bei
  17,3 von 24 s am Ping an — 0,7 s über den 6 s, die `pingAttempts` für zwei Versuche
  verlangt. Die erste Nachfragerunde prüfte nur 0,5 s gegen die Restzeit, gleich wie viele
  Adressen sie fragt. Seither kostet sie `BUDGET_DIRECT` je Adresse, und
  `RunBudget::judgementAllowed` lässt dem Ping `OsAdapter::pingMinimumSeconds` plus
  `BUDGET_PING_SLACK` (0,5 s). Lieber ohne Gegenprobe als ohne Ping.
- **`phaseAllowed` gilt nicht für Schritte nach dem Ping** (build 52): Die Reverse-Runde lief
  nie, weil der Guard 1,5 s plus 7 s Reserve verlangte — die Reserve gehört aber dem Ping, und
  der ist da schon gelaufen. Danach zählt `remaining()`.
- **Der Ping fragt Netzgeräte zuerst** (build 38): Er traf den schlafenden KLIPPBOK (0 von 4)
  und meldete „kein Gerät antwortete"; `MatterDiscovery::pingCandidates` ordnet Schlafende ans
  Ende.
