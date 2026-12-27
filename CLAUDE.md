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
C:/php/php tests/run_tests.php           # alle Unit-Tests, je Datei ein Prozess (Stand 27.12.2026: 2391 Prüfungen)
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
zeigt nicht druckbare Bytes nur als „?“, für `thread_dataset_mismatch` fehlten so die Werte),
seit build 108 dazu `omr` als Präfix mit Länge. Bei einer Forumsrückfrage ist das der Auszug, um den man bittet;
Loerdys Dump (66 KB) hat in einem Durchgang zwei Fehldiagnosen aufgedeckt.

## Regeln aus Lehrgeld

### mDNS abfragen

- **Socket-Fallen** (01.09.2026, ausführlich im Kopf von `MdnsBrowser`): Ein „verbundener"
  UDP-Socket verwirft fremde Absender, `stream_socket_recvfrom` ignoriert `stream_set_timeout`
  (deshalb `stream_select`), und ohne Bindung an die LAN-IP geht der Multicast ins VPN.
- **Nachfragen brauchen ein Gedächtnis** (build 23): Hosts ohne IPv6 antworten nie auf AAAA und
  verdrängten so die SRV-Nachfragen (19 von 29 Instanzen unaufgelöst);
  `MatterDiscovery::followUpQuestions($survey, $limit, $asked)` ordnet nach Bedeutung.
- **Namen und TXT-Schlüssel sind case-insensitiv** (build 23) — Gerät und Advertising-Proxy
  schreiben denselben Instanznamen nicht zwingend gleich.
- **Eigene Antworten zählen nicht** (build 31): Bonjour/Avahi antworten per Loopback,
  `MatterDiscovery::foreignResponses` sortiert sie vor jedem Urteil über „mDNS funktioniert"
  aus; Symcons Linux-Dummy-Annonce ist kein Gerät.
- **Identitätsdienste in eigener Runde** (build 41), sonst zählten `_shelly`/`_hue`-Antworten
  als „mDNS funktioniert" und die Probe für „Multicast blockiert oder kein Matter" entfiele.
  Ihr SRV-Host weicht oft ab (`ShellyPlugSG3-E4B063E529D0.local` gegen `E4B063E529D0.local`).
- **Eine fehlende Antwort ist kein Urteil** (build 63): Die Identitätsrunde ist eine Frage mit
  1 s Wartezeit; in einer von zehn Runden fehlten am nuc drei von fünf Shellys. Zwei Shellys
  ohne Matter-Ansage pendelten so stündlich zwischen `own_devices_announce_missing` und
  `own_devices_unsubscribed`. Seither merkt sich die Momentaufnahme die IPv4 des Belegs
  (`aliveAt`), und `DeviceIdentity::recheckTargets` fragt vor dem roten Urteil direkt dort
  nach (vor dem Ping, `BUDGET_DIRECT`, Antwort nach ~265 ms).
- **WLAN-Geräte haben Lücken von 1–2 s** (build 66): Ein einzelner Nachfrageversuch reichte
  nicht, der Dimmer war um 13:43 wieder rot. Gemessen am nuc (25.09.2026, 270 s, alle 3 s):
  Dimmer 6/90, Plug 2/90 ohne Antwort, beide etwa alle 30 s gleichzeitig; der Apple TV am LAN
  0/90. `DeviceIdentity::recheckRounds` fragt deshalb bis zu `RECHECK_ROUNDS` (3) Mal mit
  `RECHECK_PAUSE` (2,5 s) dazwischen, jede Runde nur die noch stummen Ziele.
  **Die eigentliche Ursache war aber das Budget:** Das Debug (per `IPS_EnableDebugFile`)
  zeigte „kein Budget" — die Nachfrage kam bei 16,7 s, `phaseAllowed` erlaubt mit 7 s
  Ping-Reserve nur bis 16,5 s. Sie lief seit build 63 nie, auch im Wächterlauf nicht, der gar
  nicht pingt. Seither `RunBudget::forRun` (Wächterlauf ohne Reserve) und
  `judgementAllowed` (erste Nachfragerunde darf an die Reserve, weitere nicht).
  **Debug eines Laufs ohne offenes Fenster:** `IPS_EnableDebugFile(15117)`, Lauf auslösen,
  `IPS_DisableDebugFile(15117)`, dann `T:\logs\debug_15117.log`.
- **Fragen wie Avahi, über IPv4 und IPv6** (build 67, Alexandro `t/144417/46–47`): Sein
  Apple TV beantwortete weder Legacy-Fragen vom freien Port noch IPv4-Multicast von 5353 —
  nur IPv6-Multicast an `ff02::fb`. `MdnsBrowser` fragt deshalb ohne Ziel von Port 5353
  (`SO_REUSEADDR` neben Bonjour/Avahi, am nuc und an der Testbox erprobt) über beide
  Familien, ohne QU-Bit; der alte Weg bleibt Rückfall und für Direktabfragen. Der Socket
  hört den ganzen Link mit: `MdnsResponses::relevant` behält nur Antworten auf unsere
  Fragen, `preferIpv4` ersetzt IPv6-Absender durch die IPv4 desselben Hosts (A/AAAA der
  Antworten), weil `source` Schlüssel für Direktabfragen und Router-Zuordnung ist.
  Schnittstelle: `OsAdapter::defaultRouteInterface` (Windows Index, Linux Name).
  Nebenwirkung am nuc: Über IPv6 kam eine fünfte Ansage der DIRIGERA dazu, und
  `device_fabrics_full` schlug an — zu Unrecht, siehe „Ein Knoten ist Host plus Port"
  (build 70). Fixtures `tests/fixtures/mdns/dualstack/`.
- **Große Apple-Installationen brauchen mehr Fragen je Runde** (build 83, Alexandro PN
  t/144583/7): Sein Apple TV sagte 150 Knoten an, rund 144 ohne SRV. Jede Nachfrage wurde
  beantwortet (drei Records je Frage), aber 3 × 20 Fragen ließen 84 Ansagen ohne Host, aus
  35 Geräten wurden 18. Seither `MatterDiscovery::FOLLOW_UP_QUESTIONS` (60) je Runde,
  verteilt per `MdnsCodec::encodeQueries` auf Pakete bis `MAX_QUERY_BYTES` (1232, keine
  Fragmentierung). Test `FollowUpCapacityTest` mit den 150 Ansagen aus seinem Dump
  (`tests/fixtures/debug/alexandro_2026-10-06.json`).
- **Ein Border Router kann sich verschweigen** (build 95, Boui t/144417/69–73, Dump per PN
  t/144641): Sein SLZB-MR5U (OpenThread) beantwortete die gemeinsame Frage nach `_meshcop`,
  `_matter` und `_matterc` in jedem Lauf, aber nur mit den 17 `_matter`-Ansagen seiner fünf
  Thread-Geräte. Die eigene `_meshcop`-Ansage fehlte, der Bericht meldete „Nur ein Thread
  Border Router“; `dns-sd -B _meshcop._udp` auf dem Mac sah ihn sofort. Warum, ist offen
  (am 13.10. wurde er noch erkannt). `MatterDiscovery::hiddenBorderRouters` nennt IPv4-Quellen,
  die Geräte ohne LAN-Adresse ansagen und nicht als Border Router bekannt sind; das Modul
  fragt sie unicast nach `_meshcop`, fehlt TXT oder Host, gleich danach nach SRV und TXT.
  Gegenprobe am nuc 15.10.2026: Der HomePod beantwortet die direkte Frage mit vollem TXT,
  die DIRIGERA gar nicht. Ob der SLZB antwortet, ist unbelegt. Fixture
  `debug/boui_survey_2026-10-15.txt`, Test `HiddenBorderRouterTest` (vor dem Fix 7 rote
  Prüfungen, danach 13 grün).
- **Direktabfrage je Border Router** (build 37): `MdnsBrowser::query(…, $target)` schickt die
  `_matter._tcp`-PTR-Anfrage unicast an die IPv4 des Routers — ein Proxy darf auf Multicast per
  Multicast antworten, was am eigenen Port nie ankommt. Apple TV und DIRIGERA antworten (23
  bzw. 3 Instanzen), Aqara-Hubs und HomePod nie; daher `BUDGET_DIRECT` 0,5 s, Abbruch 0,25 s
  nach der ersten Antwort.
- **Was nur die namentliche Nachfrage findet, findet Symcon nicht** (build 98, CrushedBonez,
  Discord #matter 09./10.11.2026, Dumps per DM): Sein Konfigurator führte alle 12
  Thread-Geräte als „Nicht gefunden“, der Bericht meldete „Alle gekoppelten Geräte melden
  sich (12)“. Auf die Suche nach `_matter._tcp` kamen nur die Echos und die DIRIGERA selbst
  (9 Ansagen); die 12 Knoten der Symcon-Fabric brachte erst die namentliche Nachfrage, alle
  von einer Quelle (`fe80::82f1:…`). `avahi-browse` und `ZC_QueryServiceType` auf der SymBox
  zeigten sie nicht. Nach dem Tausch eines Border Routers sagte die DIRIGERA alle 12 in der
  ersten Runde an, das Abo stand wieder auf OK. `SymconInventory::foundByName` merkt sich,
  wer erst durch die Nachfrage sichtbar wurde (Node-ID → Quelle), das Gerät trägt es als
  `foundByName`, und die Engine meldet `own_devices_found_by_name`, wenn das Abo dazu nicht
  auf OK steht. Vorher übersprang sie sichtbare Geräte, ohne die Abo-Spalte anzusehen. Meine
  erste Vermutung (Unicast-Direktabfrage über die VLAN-Grenze) war falsch: Die
  Direktabfragen brachten bei ihm 0 Antworten. Fixtures
  `debug/crushedbonez_rot_2026-11-10.txt` und `_gruen_`, Test `FoundByNameTest` (vor dem Fix
  14 rote Prüfungen, danach 40 grün).
  **Build 99 nach dem Code-Review vom 10.11.2026:** Die Frage entscheidet seither zwischen
  Hinweis und Rot, hing aber an `phaseAllowed` (volle Ping-Reserve), entfiel ohne Debug-Zeile
  und fragte höchstens 20 Namen. Wer nicht gefragt wurde, stand rot da, mit dem Satz „auch
  nicht auf die namentliche Nachfrage“; derselbe Zustand hätte im Handlauf Rot und im
  Wächterlauf den Hinweis ergeben. Jetzt `judgementAllowed` wie bei der Identitätsnachfrage
  (unter Linux bis 19,5 statt 16 s, unter Windows bis 16,5 s), 60 Namen
  (`instanceNamesForMissing`), und das Gerät trägt `nameAsked`
  (`SymconInventory::nodesAskedByName`). Ohne Frage meldet die Engine den Hinweis
  `own_devices_unasked` statt `own_devices_unsubscribed`. Ohne mDNS oder ohne bekannte
  Fabric gilt ein Gerät als gefragt, dort ließe sich nichts nachholen. Offen: Ein Wechsel
  zwischen `_unasked`, `_found_by_name` und `_unsubscribed` steht in `Changes` als neuer
  Befund. Test `NameQueryBudgetTest` (vor dem Fix 15 rote Prüfungen, danach 42 grün).
  **Build 100, Befund 2 desselben Reviews:** `own_devices_found_by_name` kam bei jedem Abo,
  das nicht mit „OK“ beginnt, also auch bei „Verbinde...“ (nach einem Neustart von Symcon
  für Minuten) und „Unbekannt“ (Knoten ohne Instanz). `SymconInventory::subscriptionState`
  ordnet die Spalte ein (`ok`, `pending`, `none`, `failed`), der Befund kommt nur bei
  `failed`. Die Zweige für unsichtbare Geräte werten weiter jedes Abo ungleich OK. Test
  `FoundByNameTest` (vor dem Fix 13 rote Prüfungen, danach 55 grün).
  **Build 101, Befunde 3 und 5:** Frische Daten nehmen den Hinweis nicht zurück (Absicht,
  im Test festgehalten: bei CrushedBonez liefen die Werte weiter), und er bleibt ein Hinweis.
  Burkhard 10.11.2026: Kommt Symcon mit etwas nicht zurecht, das die Matter-Spezifikation
  zulässt, wird das höchstens ein Hinweis. Nachgelesen dazu: RFC 6763 kennt Dienste nur als
  PTR+SRV+TXT, RFC 6762 enthält aber keine Antwortpflicht auf die PTR-Frage und schreibt
  Schweigen im Einzelfall vor (§6 Sekundenregel, §7.1 Known-Answer Suppression); der
  Advertising-Proxy-Entwurf (Fassung 06, §2.1.2) setzt die Suche nach dem Diensttyp voraus,
  ohne MUSS. Matter Core §4.3 war nicht einsehbar. Die Abhilfe sagt deshalb „in diesem
  Lauf“ und rät erst zum Prüfen, wenn es über mehrere Läufe so bleibt. Vor dem Fix 4 rote
  Prüfungen, danach 62 grün.
  **Build 102, Befund 4:** `foundByName` schlüsselte nach Node-ID, die Geräteliste ist aber
  die Verkettung aller Controller. Jedes Gerät trägt jetzt `fabric` (aus `matchDevices`),
  Schlüssel ist `SymconInventory::deviceKey` (`<Fabric>-<Knoten>`, ohne Fabric nur der
  Knoten). Die übrigen Zuordnungen in `module.php` (Schlafangabe, Host und Lebenszeichen
  aus dem Vorlauf, `announcedElsewhere`) laufen weiter über die Node-ID allein. Test
  `TwoControllersByNameTest` am Mitschnitt vom nuc, in dem die Knoten 6, 11 und 12 in den
  Fabrics von nuc und Testbox stehen (vor dem Fix 22 rote Prüfungen, danach 76 grün).
  **Build 103, Befunde 6 und 7:** `%sources%` war die nackte Adresse.
  `DiagnosisEngine::sourceLabel` setzt den Namen des Border Routers davor, wenn die Quelle
  seine Ansage-Adresse oder eine seiner Adressen ist, sonst den Hersteller aus der MAC in
  der Adresse. Im rohen Dump von CrushedBonez stand die antwortende Adresse
  (`fe80::82f1:b2ff:fe…`, Espressif) **nicht** unter den Border Routern; dort gab es nur
  `esp-ot-br-2` mit anderer MAC. Geantwortet hat also ein zweites Espressif-Gerät, das sich
  selbst nicht als Border Router ansagte, und `hiddenBorderRouters` (build 95) fand es
  nicht, weil es nur IPv4-Quellen nimmt. Dazu zählt `own_devices_visible_data` die nur
  namentlich gefundenen Geräte nicht mehr als „melden sich“. Vor dem Fix 8 rote Prüfungen,
  danach 72 grün.
  **Build 104, Text von `own_devices_unasked`** (Burkhard 10.11.2026): Der Titel sagt, was
  geschah („nach dem Namen wurde nicht gefragt“ statt „steht noch aus“), der Text nennt
  die Zeit als Grund, die Abhilfe ist wörtlich die von `thread_prefix_untested_budget`
  (kein Verweis auf einen „Lauf ohne Erreichbarkeitstest“, für den das Formular keinen
  Knopf hat). Damit die Zeit der einzige Grund ist, fragt `instanceNamesForMissing` ohne
  Obergrenze; die 60 aus build 99 waren ohne Messung gesetzt. Vor dem Fix 6 rote
  Prüfungen, danach 49 grün.
  **Build 106, der offene Punkt aus build 99** (Burkhard 11.11.2026: „sind die Meldungen
  nicht etwas verwirrend?“): Am nuc standen GRILLPLATS (Id 11, „nicht mehr erreichbar“) und
  der Shelly Plug (Id 7, „im Netz, aber Symcon findet sie nicht“) nach dem Wächterlauf um
  16:13 für eine Stunde in `own_devices_unasked`. `Changes` schrieb einen neuen Befund und
  zweimal „Behoben“, um 17:13 dasselbe umgekehrt. `ChangeTracker::carryUnasked` lässt ein
  nicht gefragtes Gerät in dem `own_devices_*`-Befund stehen, in dem der Vorlauf es führte;
  hatten alle ein Urteil, entfällt der Hinweis in der Momentaufnahme. Ist ein Gerät ohne
  Urteil dabei, bleibt er mit ganzer Geräteliste und wird gemeldet (der Titel trägt die
  Zahl, eine Teilliste passte nicht dazu). Der Hinweis selbst gilt nie als „Behoben“. Test
  `UnaskedCarryOverTest` mit Titeln und Gerätenamen der beiden archivierten Meldungen (vor
  dem Fix 17 rote Prüfungen, danach 25 grün).
  **Warum die Frage um 16:13 ausfiel, ist offen.** Gemessen am nuc am selben Abend: Die
  Frage kommt bei rund 15,7 von 24 s an (Abgleichsrunde fertig bei 14,7 s, dann zwei
  Direktabfragen). Der Wächterlauf darf bis 23 s fragen, der Handlauf mit Ping nur bis
  16,5 s (24 s minus 1 s Frage minus 6,5 s Ping-Mindestzeit), dort sind es also nur 0,8 s
  Luft. Der Lauf von 16:13 war aber der Wächterlauf, und im selben Lauf blieb auch der Ping
  an den Shelly ohne Ergebnis. Zwei Erklärungen bleiben: Der Lauf war bis dahin 7 s
  langsamer als sonst, oder `MdnsBrowser::query` warf (dann bleibt `$gefragt` leer, und der
  Befund nennt die Zeit zu Unrecht als Grund). Ein Debug lief nicht. Seither schreibt das
  Modul beide Fälle ins Meldungslog („Nachfrage beim Namen ausgefallen“ bzw.
  „fehlgeschlagen“); nach dem nächsten Vorfall dort nachsehen.

- **Sichtbar heißt nicht verbunden** (build 111, Slummi t/142087/1235, Dump per PN t/145357):
  Sein Shelly Power Strip Gen4 sagte sich vollständig für Symcon an, das Abo stand seit
  Tagen auf „Verbinde...“, und der Bericht erwähnte ihn nicht. Bei sichtbaren Geräten zählte
  die Abo-Spalte nur mit `foundByName`, und `pending` galt immer als Übergang. Ein Lauf allein
  kann beides nicht trennen, deshalb führt die Momentaufnahme `noConnection`
  (`SymconInventory::deviceKey` => seit wann) und `own_devices_no_connection` kommt als Hinweis
  ab 15 Minuten (`NO_CONNECTION_SECONDS`). Die Zählung beginnt neu, wenn Symcon neu startet
  (`IPS_GetKernelStartTime`), und endet mit einem Abo auf OK oder frischen Werten. Schlafende
  Geräte und solche ohne Schlafangabe bleiben außen vor. Das Feld ist neu, `VERSION` blieb 2:
  Ein alter Stand ohne das Feld heißt nur „noch nichts gemerkt“. Warum die Verbindung hängt,
  ist offen (Debug des Matter Controllers erbeten). Fixture `debug/slummi_2026-12-27.txt`,
  Test `NoConnectionTest` (vor dem Fix 23 rote Prüfungen, danach 33 grün).
  **Build 112 nach dem Code-Review vom 27.12.2026:** Nach einem Neustart von Symcon oder einer
  Ansage-Lücke fehlte der Hinweis einen Lauf lang, und `Changes` schrieb „Behoben“, obwohl das
  Abo weiter hing. `ChangeTracker::carryNoConnection` hält ihn, solange das Gerät in
  `noConnectionDevices` steht. Eine laufende Zählung übersteht eine Lücke, ein Vorlauf älter
  als ein Tag (`NO_CONNECTION_MAX_GAP`, bei seltenerem Wächter zwei Intervalle) stellt sie auf
  jetzt. Nur auf Nachfrage gefundene Geräte mit „Verbinde...“ zählen mit. Der Satz „Symcon
  kann die Geräte also finden“ ist weg: Slummis Controller-Debug vom selben Tag zeigt
  `Error::NotFound`, nach einem Klick auf das Info-Symbol stand das Abo in derselben Sekunde.
  Offen: Bei „Nicht gefunden“ kennt das Modul nur eine Instanz des Knotens, frische Werte an
  weiteren Endpunkten sieht es dann nicht (kein Mitschnitt). **Ein neuer Befund mit Zeitlogik
  braucht einen Test über mehrere Läufe durch `diff()`.** Vor dem Fix 11 rote Prüfungen,
  danach 47 grün.

### Thread-Netz und Routen

- **macOS mit eigenen Befehlen** (build 89, reblade PN t/144609, Mac mini): `PLATFORM_MACOS`
  (`Darwin`), Routen über `netstat -rn -f inet6` (`RouteTable::parseNetstat`: Zone `%en1`
  abschneiden, `link#N` = on-link, Zeilen ohne Präfixlänge sind Host-Einträge, gelernt =
  ohne Flag `S`), mDNS bleibt beim IPv4-Weg ohne Schnittstelle (`defaultRouteInterface` liefert
  `null`; für IPv6-Multicast vom Mac fehlt ein Mitschnitt, und mit Schnittstelle träte auch
  der IPv4-Socket über sie bei),
  `ping6 -c 1 <adresse>` und für IPv4 `ping -c n -W <ms>`, Befehle `route add/delete
  -inet6 <präfix> <gateway>` (Zone `%en1` nur an einem `fe80:`-Gateway, von reblade
  bestätigt, t/144609/15). Grundlage ist Apples Quelltext `network_cmds`
  (`git clone https://github.com/apple-oss-distributions/network_cmds`, Tags je Version):
  **`ping6` hat kein Zeitlimit**, `-W` und `-t` sind Node-Information-Abfragen, und `ping`
  kann nur IPv4. Ohne Antwort wartet `ping6` eine Sekunde nach dem letzten Paket fest
  `MAXWAIT` = 10 s, also n + 10 s; kommen alle Antworten, endet es sofort. Dafür wächst das
  Budget des Handlaufs unter macOS (`RunBudget::forRun`: Reserve und Gesamtbudget um das,
  was die Ping-Mindestzeit über die 7 s Reserve hinaus braucht; Windows und Linux
  unverändert), und ein Paket reicht (`minimumPingAttempts`).
  **Build 94 nach dem Code-Review vom 15.10.2026:** Das Budget wächst höchstens bis
  `BUDGET_CEILING` (28 s), den Rest zahlt die Erhebung (15,5 statt 17 s); mit 29,5 s plus
  Bericht, Variablen und Formular ging ein Lauf über die zugesagten 30 s. `pingAttempts`
  schickt unter macOS genau ein Paket (fünf kosteten auf ein totes Ziel 15 statt 11 s). Das
  Debug nennt `RunBudget::total()`/`reserve()` statt der Konstanten (stand unter macOS auf
  24 s und 7 s, im Lauf ohne Ping auf 7 s Reserve statt 0). Die Debug-Zeile „Border Router“
  baut `ThreadNetwork::debugTxt`: Schlüssel ohne Wert vorn, Felder mit Wert in Klammern,
  freier Text mit Leerzeichen oder Klammern in Hochkommas (der Fixture-Parser in
  `ActiveTimestampTest` versteht beides). Vor dem Fix 9 + 6 rote Prüfungen
  (`MacosCommandsTest`, `MeshcopDebugTest`), danach 81 + 16 grün. `S` heißt laut
  `netstat(1)` „Manually added“, und `route add` setzt es selbst. Ein schlafendes
  Thread-Gerät antwortete erst nach rund 5 s auf alle drei Pakete zugleich.
  **Lehrgeld `-X` (build 90):** Build 89 schickte `ping6 -X <s>`, weil im Quelltext ein Zweig
  `case 'X'` mit `alarm()` steht. Das `X` fehlt aber in der Optionsliste von `getopt_long`,
  in jeder Version seit 2010; reblades `ping6` meldete „invalid option -- X“ (t/144609/14),
  in der Beta lief unter macOS kein einziger Ping. **Eine Option gilt erst als belegt, wenn
  sie in der Optionsliste steht, nicht schon, wenn es einen `case` dafür gibt.**
  `MacosCommandsTest` prüft jetzt jede Option des Befehls gegen die Hilfe aus reblades
  Ausgabe (`ping6_option_x_macos_reblade.txt`, ohne Prompt-Zeilen); vor dem Fix 18 rote
  Prüfungen, danach 74 grün.
  **Der Code-Review vor dem Commit (11.10.2026) fand vier Fehler der ersten Fassung**, alle in
  `MacosCommandsTest` festgehalten (vor dem Fix 7 rote Prüfungen, danach alle grün):
  `-X` war zuerst wie unter Linux `(n−1)+T`, also 3 bzw. 4 s, kürzer als die Antwort nach
  4,95 s (das `-X` selbst war, wie sich in build 90 zeigte, ohnehin wirkungslos). Die Zone hing an jedem Gateway, auch an
  der ULA, die `prefixGateways` ohne Link-Local nimmt. `route delete` nannte kein Gateway
  und hätte die erste Route zum Präfix gelöscht. Und `interfaceForAddresses` lieferte für
  ein reines Link-Local die erste Schnittstelle mit `fe80::/64`, am Mac `en6` (iBridge); bei
  mehreren ist das Ergebnis jetzt `null`. Fixtures
  `route_macos_netstat_reblade.txt`, `ping6_macos_reblade.txt`, `ping6_lost_macos_reblade.txt`
  (Rohtext der PN über `/posts/<id>.json`, die Forumsanzeige macht aus `---` und `-->`
  Typografie), Test `MacosCommandsTest`. Der erste Ping ging ins Leere, weil der
  Anschluss über Nacht ein neues Präfix bekommen hatte; die Testadresse stammte vom Vortag.
- **Systembefehle nur unter Windows, Linux und macOS, und nur mit `shell_exec`** (build 87,
  Store-Review 07.10.2026, Stable 1.0 #85 abgelehnt, Auflagen im `remark` von Release 18921):
  Alles außer Windows galt als Linux. Auf macOS (Symcon bietet es an) fehlen `ip` und `/proc`,
  und BSD-`ping -W` zählt Millisekunden, aus 2 s Geduld wären 2 ms geworden und jedes
  Thread-Gerät „nicht erreichbar“. `shell_exec` war nie geprüft; gesperrt wurde unter Windows
  aus der leeren Ausgabe „keine Routen“, also der rote Befund, den build 59 für Linux
  abgestellt hatte. `commandMissing` kannte die cmd.exe-Wortlaute nicht. Seither
  `OsAdapter::platform` dreiwertig (`PLATFORM_OTHER`), `execute()` liefert ohne Shell `null`,
  `RouteTable::fromSystem` ist auch unter Windows dreiwertig, und `systemCommandsUnavailable`
  (`platform` vor `shell`) schaltet in `diagnoseLocked` Routen, Ping und `pingAlive` ab. Die
  Engine meldet dann einen Hinweis `os_unsupported` bzw. `shell_disabled` (nur bei
  Thread-Beteiligung) und lässt die Präfix-Befunde weg, sonst stünde dort „Routentabelle nicht
  lesbar“. Eigene Befehle für macOS kamen erst mit echten Mitschnitten (build 89). Fixtures
  `cmd_missing_windows_de.txt` (Mitschnitt `cmd /c ipxyz`) und `_en.txt` (Wortlaut aus
  `System32\en-US\cmd.exe.mui`), Test `SystemCommandsTest` (mit einem Unterprozess
  `php -d disable_functions=shell_exec`).
  **Der Code-Review vor dem Commit fand in der ersten Fassung vier Regressionen**, alle im
  selben Test festgehalten (vor dem Fix 32 rote Prüfungen gegen den Zwischenstand, 58 gegen
  build 86, danach 98 grün): (a) Der persistente Routenspeicher von Windows ist leer, wenn
  keine Route dauerhaft gesetzt ist; über `fromSystem` wurde daraus „unbekannt“, und
  `thread_route_not_persistent` (build 22) wäre nie mehr erschienen. Der Speicher geht seither
  über `RouteTable::persistentRoutes` (leer = keine, `null` nur ohne Shell oder netsh).
  (b) Das Zeitbudget entstand vor der Plattformprüfung und reservierte den Ping auch dort,
  wo nie gepingt wird, der Fehler aus build 66 für den Handlauf; `forRun` bekommt jetzt
  `!$quick && $osChecks === null`. (c) Ohne Systembefehle fehlten alle `thread_prefix_*`- und
  `thread_route_*`-Befunde im Lauf, der `ChangeTracker` hätte sie als „Behoben“ gemeldet;
  `carryUnmeasured` übernimmt sie aus dem Vorlauf, solange `os_unsupported` oder
  `shell_disabled` im Lauf steht. (d) Eine netsh-Meldung, die kein fehlendes Programm ist
  (`netsh_error_windows_de.txt`, Mitschnitt `netsh interface ipv6 show routex`), ergab unter
  Windows `[]` und damit „keine Route“; `fromSystem` liefert für Windows `null`, wenn der
  Parser aus nicht leerer Ausgabe keine Route liest (eine echte Tabelle hat immer `::1/128`).
  Dazu drei Vereinfachungen: `shellAvailable` ist nur noch `function_exists('shell_exec')`
  (PHP 8 entfernt gesperrte Funktionen), die Engine liest `systemCommands` statt eines
  zweiten Signals in `pingReason` und kein `PHP_OS_FAMILY` mehr (`osName` liefert das Modul,
  `OsAdapter::osLabel` gibt für „Unknown“ `null`, das Modul setzt dann den übersetzten
  Platzhalter „diesem Betriebssystem“ ein).

- **OpenThread schreibt den Active Timestamp roh** (build 92, Boui t/144417/59–64, Dump per
  PN t/144641): SLZB-MR5U `at=0000000066E89C30` neben HomePod mini `at=000066E89C300000`,
  ein Netz, das einwandfrei lief, und trotzdem `thread_dataset_mismatch`. Apple folgt der
  Spezifikation (Sekunden in den oberen 48 Bit, darunter Ticks und U-Bit), OpenThread lässt
  die Verschiebung weg. `ThreadNetwork::mergeShiftedTimestamps` wertet genau X == Y<<16 als
  gleich, keine Regel nach führenden Nullbytes (die hielte 1 und 256 für gleich). Die Bytes
  kamen erst mit dem Debug aus build 91, `dns-sd` zeigt nicht druckbare als „?“. Fixture
  `debug/boui_border_router_2026-10-13.txt`, Test `ActiveTimestampTest` (vor dem Fix 3 rote
  Prüfungen, danach 12 grün).
  Build 93 nach dem Code-Review vom 15.10.2026: Verglichen werden nur die Sekunden (obere
  48 Bit gegen die rohe Form), Ticks und U-Bit kann die rohe Form nicht tragen. Und jeder
  Wert hat höchstens einen Partner, denn bei heutigen Sekunden beginnt auch die
  Spezifikationsform mit `0000`; vorher fielen X, X<<16 und X<<32 zu einem Stand zusammen.
  Zwei Spezifikationsformen vergleichen weiter exakt. Vor dem Fix 4 rote Prüfungen, danach
  17 grün.
- **Ein Bereich, den kein Border Router anbietet, ist kein Thread-Netz ohne Weg** (build 108,
  reblade t/144417/82–87, Dump in #84, SymBox): Neun Aqara-Hubs bilden ein Thread-Netz, 46
  Thread-Geräte liegen in `fd1a:51a9:56c3:1::`, alle vom Camera Hub G5 Pro `.191` angesagt.
  Eine einzige Steckdose (Aqara Wall Outlet H2 UK, Id 100) stand beim G5 Pro `.171` mit einer
  Adresse aus `fd5a:c1ae:6f8:1::`. Die SymBox hatte für `fd1a…` neun Routen gelernt, auch vom
  `.171`, für `fd5a…` keine. Der Bericht meldete rot `thread_prefix_unreachable` mit
  Routenbefehl über den `.171`; der Ping (0 von 5) kostete 6 s, das eigentliche Netz blieb
  `thread_prefix_untested_budget`. Die Steckdose ließ sich aus Symcon schalten.
  `RouteTable::notOffered` urteilt: keine Route zum /64, aber vom vorgeschlagenen Gateway eine
  gelernte Route zu einem anderen /64 oder enger. Dann kommen dessen Routenansagen an, und
  der Bereich ist nicht darunter. Das Modul pingt ihn nicht, die Engine meldet nichts dazu
  (`unoffered`), im Debug steht eine Zeile „Präfix …“. Ohne gelernte Route über dieses Gateway
  (Windows, Routen von Hand) bleibt der rote Befund. Einen Ersatzbefund gibt es nicht, weil
  eine belegte Abhilfe fehlt (Burkhard 05.12.2026); ein Hinweis am Gerät kommt erst, wenn
  jemand einen Ausfall in dieser Lage meldet. Offen ist, über welche Adresse Symcon die
  Steckdose erreicht und ob der Eintrag am Hub oder an der Steckdose hängt. Ein Neustart des
  Hubs als Versuch wurde verworfen (Ergebnis mehrdeutig, und der Zustand wäre weg).
  Seit demselben Build steht `omr` lesbar im Debug (`omr=fd89:6b7:bc55::/64`); bei reblade
  ließ sich nur aus dem fehlenden Netznamen am Präfix schließen, dass kein Hub `fd5a…` als
  OMR nennt. Ein Urteil über `omr` (alle Border Router nennen ihr OMR, keiner diesen Bereich)
  griffe auch unter Windows, dafür fehlt ein Mitschnitt mit den TXT-Bytes. Test
  `UnofferedPrefixTest`, Fixture `debug/reblade_2026-12-05.txt` (mit `MeshcopDebugTest` vor
  dem Fix 16 rote Prüfungen, danach 54 grün).
  **Build 110 nach dem Code-Review vom 12.12.2026:** Build 108 urteilte über das Gateway
  für den Routenbefehl, und das ist bei unbekannter Quelle nur der erste Border Router der
  Liste. Bei Boui sagt der SLZB Geräte an, bekannt ist nur der HomePod; mit einer gelernten
  Route über ihn in ein anderes Netz wäre ein unerreichbares Thread-Netz aus dem Bericht
  gefallen (Mitschnitt echt, Routentabelle angenommen). `prefixGateways` nennt jetzt unter
  `announcers` jede ansagende Quelle, und `RouteTable::notOfferedByAny` urteilt nur, wenn
  alle bekannt sind und keine den Bereich anbietet. Die erste Quelle allein genügt nicht,
  dann hinge das Ergebnis an der Reihenfolge der Ansagen. Ein Bereich, den irgendein Border
  Router als `omr` nennt, gilt immer als angeboten. Offen: Fällt ein Gerät wie reblades
  Steckdose wirklich aus, während der Hub es weiter ansagt, meldet es kein Befund (es gilt
  als sichtbar). Vor dem Fix 10 rote Prüfungen, danach 55 grün.
- **Zwei Border Router, eine Route mit zwei Next Hops** (build 88, Alexandro PN
  t/144583/17): Sagen Apple TV und Aqara Hub M3 dasselbe Präfix an, schreibt `ip -6 route`
  die Route als Multipath. Die Kopfzeile hat kein `dev`, Gateway und Schnittstelle stehen in
  eingerückten `nexthop`-Zeilen. `RouteTable::parse` verwarf sie, der Wächterlauf meldete
  `thread_prefix_unreachable` samt Routenbefehl, obwohl der Ping im selben Lauf 5/5 bekam.
  Seither wird jeder Next Hop eine eigene Route mit `proto`/`expires` der Kopfzeile. Fixture
  `route_linux_multipath_alexandro.txt` (aus seinem Debug), Test `MultipathRouteTest`.
- **ULA ≠ Thread** (build 37, Loerdy `t/144417/9`): Ein gespiegeltes Fremdsegment
  (`fdb2:3abb:80f6:2::/64`, Shellys mit IPv4) galt als Thread-Netz und brachte eine
  Routenempfehlung hervor. Thread-Geräte haben nie eine IPv4
  (`MatterDiscovery::threadCandidateAddresses`); „nicht on-link" beweist nichts, nur der Weg
  über einen Border Router.
- **Die IPv4 muss nicht in derselben Ansage stehen** (build 82, Loerdy PN t/144583/5): Sein
  Shelly Plug S Gen3 kam über einen Spiegel nur mit IPv6 an, galt als Thread-Gerät, und das
  IoT-Segment `fdb2:3abb:80f6:2::` stand wieder als Thread-Netz da. `MatterDiscovery::lanAddresses`
  sammelt jede Adresse, die in einer Ansage oder Identität neben einer IPv4 steht; `onLan`
  prüft dagegen (Thread-Kandidaten, Proxy-Präfixe, Anbindung in `DeviceInventory`).
  Test `LanByIdentityTest`. Seit build 83 zählen auch die `_meshcop`-Ansagen der Border
  Router: Alexandros Apple TV sagte sich zusätzlich als Matter-Knoten an
  (`56FCC2ECE403.local:54890`), mit seinen Adressen, aber ohne IPv4. Er stand als
  Thread-Gerät da, und beide LAN-Präfixe standen unter „Belegte Thread-Präfixe“. Test
  `BorderRouterNodeTest`.
- **Ein Thread-Präfix muss kein ULA sein** (build 45, Rainer `t/144417/12`): Aus dem
  delegierten `2a02:…:a900::/56` nimmt sich der Aqara Hub M3 ein globales OMR — das Thread-Netz
  war unsichtbar. `DiagnosisEngine::threadPrefixes` zählt globale Präfixe **nur mit Beleg**:
  OMR aus der Router-Annonce oder Geräte ohne IPv4, die ein Border Router stellvertretend
  annonciert (`MatterDiscovery::proxiedPrefixes`). Fixture `route_linux_erpe_gua.txt`.
- **Kein Urteil ohne vollständige Beweislage** (build 21/24/31): Der Apple TV antwortet mit 29
  Records ohne AAAA; das Modul hielt ihn für aufgelöst und erklärte die Route für falsch —
  **der Löschempfehlung wurde gefolgt**, die Route war richtig. Seither: keine Link-Local →
  kein „unbekanntes Gateway", und `RouteTable::assess` bekommt `null` statt der Präfixliste,
  solange `MatterDiscovery::prefixEvidenceComplete` die genutzten Präfixe nicht belegt.
- **Die Herkunft einer Route** verrät unter Windows nur die Lebensdauer (build 22, global
  „Tooling: Windows-IPv6-Routen") — gelernte Routen sind kein Persistenz-Befund. Linux:
  `proto ra` oder `expires`; BusyBox kennt kein `proto` und schreibt nur `expires 0sec`
  (`route_linux_symbox_busybox.txt`), deshalb entfällt dort `thread_route_learned` (build 31).
- **Windows-Ping zählt „Zielnetz nicht erreichbar" nicht als Antwort** (17.09.2026,
  `ping_unreachable_de.txt`) — ein Review-Verdacht, der am echten Mitschnitt nicht hielt.
- **Im Container fehlen `ip` und `ping`** (build 59, reblade `t/142087/1140`, Docker auf
  Synology): „sh: 1: ip: not found" wurde als leere Routentabelle gelesen, im Wächterlauf
  wurde daraus ein roter `thread_prefix_unreachable`. Seither erkennt
  `OsAdapter::commandMissing` die Meldung, `RouteTable::fromSystem` weicht auf
  `/proc/net/ipv6_route` aus und liefert `null` (unbekannt) statt `[]`; fehlt `ping`, meldet
  `thread_prefix_untested_no_ping` den wahren Grund. Fixture-Paar
  `route_linux_proc_testbox.txt`/`route_linux_ip_testbox.txt` stammt aus demselben Lauf.
- **Fehlt `accept_ra_rt_info_max_plen` überall, lernt der Kernel keine Routen** — die
  Einstellung und die Auswertung der Route Information hängen beide an
  `CONFIG_IPV6_ROUTE_INFO` (Kernel-Quelltext, 21.09.2026). `null` in `readIpv6Conf` heißt
  „unlesbar", erst `ipv6ConfOptionMissing` sagt „gibt es nicht";
  `sysctl_route_info_unsupported` nennt dann den Routenbefehl von Hand.

### Geräte erkennen und benennen

- **Eigene Geräte heißen wie im Objektbaum** (build 109, eXxeL12 t/144417/88): Der
  Konfigurator nennt die Knotenzeile nach dem Produkt, am nuc gab es so zwei MYGGBETT.
  `SymconInventory::withObjectName` setzt den Namen der `nameInstance` ein, das Produkt steht
  über `model` beim Hersteller (`DeviceInventory::vendorLabel` ohne doppeltes „Shelly“).
  Zwei Bauformen: am nuc eine Geräteinstanz je Gerät (Endpunkt 0), an der Testbox nur
  Endpunkt-Instanzen. Dort gilt Endpunkt 1, und weil er ab Werk „Kontakt Sensor“ heißt und
  der Konfigurator keinen Vorgabenamen liefert (`create.name` folgt dem Objektnamen), hängt
  in den Befunden das Produkt dahinter. Höhere Endpunkte zählen nie: Bei einer Bridge liegen
  dort die gebrückten Geräte. Der Name kann sich seither zwischen zwei Läufen ändern, also
  nie über ihn vergleichen; `ChangeTracker::sameDevices` nimmt die Node-ID, solange sie
  eindeutig ist. Den Platz fürs Modell gab die Spalte „Border Router“, die jetzt in
  „Anbindung“ steht („Thread über Wohnzimmer (Apple)“), Summe der festen Breiten
  unverändert 820 px. Test `ObjectNameTest`, Fixture `symcon/object_names.json`.
- **SII allein sagt nichts über Batterie** (build 39): Die GRILLPLATS am Strom galt als
  Batteriegerät (SII 2000; KLIPPBOK 15800, MYGGBETT 17000, Shellys nur `T=0`).
  `MatterDiscovery::sleepyFromTxt`: `ICD` oder SII ≥ 5000 ms → Batterie, TXT ohne → Netz, kein
  TXT → unbekannt (dann Nachfrage, `SymconInventory::instancesWithoutSleepInfo`). Bei eigenen
  Geräten hat Symcons „(ICD)" das letzte Wort (`sleepyFromSubscription`, build 45).
- **Batterie ist nicht Schlaf** (build 107, bgersmann t/144417/78): Das Aqara-Türschloss U200
  Lite schläft nie und stand deshalb als „Netz“ da, obwohl Symcon den Batteriestand führt. Die
  Spalte „Betrieb“ zeigt seither Batterie, sobald ein Thread-Gerät Batteriewerte in Symcon hat
  (`_battery` in `DeviceInventory::build`); im LAN nicht, denn die DIRIGERA trägt die Werte
  ihrer gebrückten Geräte. `sleepy` (Befunde, 🔋) bleibt der Schlafzustand. Zugleich zwei
  Lesefehler behoben: Gesamtgeräte stellen den Idents die Endpunktnummer voran
  (`E5_PowerSource_Bat…`), und beim BILRESA lagen die Werte am Gesamtgerät, gelesen wurden nur
  die Tasten-Instanzen (`SymconInventory::batteryInstances`). Test `BatteryPowerTest`.
- **Eine Ansage ohne Host ist kein Gerät** (build 82, Loerdy PN t/144583/2): In einem Lauf
  blieben 35 Ansagen hinter seinem Apple TV ohne SRV. Ohne Host fehlt der Schlüssel, der die
  Ansagen eines Geräts zusammenführt; jede stand als Zeile „?“ da, aus 23 Geräten wurden 58.
  Seither bekommt eine Ansage ohne Host nur eine Zeile, wenn Symcon sie beim Namen kennt, und
  `operational_found_unresolved` nennt ihre Zahl. Test `UnresolvedAnnouncementTest`. Warum die
  Nachfragen in jenem Lauf leer blieben, ist offen (der Dump stammt vom folgenden Lauf).
- **Controller-Datensätze sind keine Geräte** (build 40): Der Datensatz der Testbox
  (`…-FFFFFFEFFFFFFFFF`) wurde mitgezählt. Ebenso waren „37 Matter-Geräte" 37 Ansagen von 13
  Geräten in 6 Fabrics — `operational_found` zählt Hosts, Ansagen und Systeme getrennt
  (build 38). Welches fremde System welches ist, verraten Reverse-Namen und `FabricNames`.
- **Ein Knoten ist Host plus Port, und Controller sind keine Geräte** (build 70, 26.09.2026):
  Symcon zeigte für die DIRIGERA „Verbundene Systeme (4 von 10)", das Modul fünf. Die fünfte
  Ansage (`39E99BD14DFBBCD1-…`, nur über IPv6, `dualstack/nuc_01.bin`) ist ein zweiter
  Knoten desselben Hosts auf Port 5541 mit eigenem TXT — der Controller der IKEA-Fabric neben
  der Bridge auf 5540. Ebenso stand `haos-pi4` als Gerät da: Node-ID 0x1B669 = 112233 ist die
  Standard-Controller-ID des Matter-SDK, der Matter-Server von Home Assistant sagt sich damit
  in seiner Fabric an. `SymconInventory::nodeKey` gruppiert nach Host und Port;
  `MatterDiscovery::markControllers` setzt `controller` (`sdk_default`, `second_node`) nur mit
  Beleg — der Echo Dot läuft als einziger Knoten auf 5541 und bleibt ein Gerät. Controller
  stehen in der Liste mit Zusatz, zählen aber weder als Gerät noch als Fabric-Platz.
  Test `ControllerNodeTest` am Mitschnitt.
  Seit build 85 gilt auch eine gemeinsame Adresse (ohne Link-Local) als „derselbe Host“:
  Alexandros Aqara Hub M3 sagt sich als Gerät an (`54EF44803311.local:5540`) und als
  Controller des Aqara-Systems unter anderem Namen (`54EF448033110000.local:5552`, nur in
  dessen Fabric, dort auch FP300 und weitere Aqara-Knoten). Test `AqaraControllerTest`.
  Rainers Dump vom 06.10.2026 (t/144583/10) zeigt dasselbe Muster (`54EF44A5F007.local:5540`
  und `54EF44A5F0070000.local:5552`). Der Knoten, den build 48 als „gebrücktes Gerät des Hubs“
  gedeutet hatte, war also der Controller; Matter bildet gebrückte Geräte als Endpunkte der
  Bridge ab, nicht als eigene Knoten. `markBridged` bleibt, greift aber für Controller nicht.
- **Wer selbst antwortet, ist kein Thread-Gerät** (build 69, Alexandro `t/144417/53`): Seine
  Govee-Stehlampe H16B0 (Matter über WLAN, nur IPv6) stand als „Thread", weil
  `DeviceInventory` nur „IPv4 vorhanden → LAN" kannte. Seither macht `via = self` (Quelle
  in den eigenen Adressen) das Gerät zum LAN/WLAN-Gerät. Test `DeviceLinkTest` mit den
  Einträgen aus seinem Debug-Auszug.
- **Ein Hub bringt gebrückte Geräte unter seiner eigenen Adresse mit** (build 48, Aqara Hub M3,
  `t/144417/16`): Das FP300 annonciert sich als eigener Knoten mit eigenem Hostnamen, aber mit
  der IPv6 des Hubs. `DeviceInventory::markBridged` gruppiert nach Adresse; Träger ist, wessen
  MAC im eigenen Hostnamen steht (`DeviceIdentity::macFromAddress`: EUI-64 ohne FF:FE, Bit 1
  zurückgedreht) oder wer als einziger der Gruppe in Symcon gekoppelt ist. **Ohne Beleg bleibt
  die Gruppe unberührt.**
- **Die MAC steht auch in der Adresse** (build 50): `3D59C51D251F` verwarf `ouiVendor` als
  lokal verwaltet, doch die Adresse `fd86:…:de54:d7ff:fe14:dd72` trug die echte
  (`DC:54:D7` = Amazon).
  `DeviceIdentity::ouiFromAddresses` liest jede EUI-64-Adresse; Privacy-Adressen,
  Thread-Kennungen und IPv4 liefern nichts. Hostname vor Adresse, Identitätsdienst vor beidem.
- **Den Klarnamen kennt der Router** (build 51/52): Ohne A-Record kennt das Modul nur IPv6, und
  darauf nennt die FRITZ!Box bloß den mDNS-Namen — `module.php::reverseFor` geht deshalb IPv6 →
  Name → dessen IPv4 (`OsAdapter::resolveIpv4`) → Klarname; so wurde `3D59C51D251F` zu
  `EchoDot-Kueche.fritz.box`. `OsAdapter::reverseName` fragt,
  `DeviceInventory::applyReverseNames` benennt nur Geräte ohne Symcon-Eintrag.
  **`gethostbyaddr` kennt keinen Zeitschalter**: Abbruch der ganzen Runde nach der ersten
  Antwort über `REVERSE_SLOW` (0,4 s), höchstens `REVERSE_MAX` (8) Abfragen.
- **Ein System wird überall gleich geschrieben** (build 49): `DeviceInventory::columnTitle`
  („Apple Home (A)") und `columnChoice` („A: 35FA… (9)") sind die einzigen beiden
  Schreibweisen — in der Bibliothek und damit prüfbar, der Kleber bildet keine eigenen.
  Dasselbe gilt für Geräte: „Name (Id 7, #30402, …)" baut allein `DiagnosisEngine::nodeLabel`
  (build 79, vorher an drei Stellen), Engine und `module.php::deviceLabel` hängen nur Zusätze an.
- **Die Kopfzeile sagt, was der Lauf tat, nicht wer ihn startete** (build 79): „Wächterlauf“
  stand auch über einem `MATD_RunDiagnosis(false)` von Hand. Jetzt „mit/ohne
  Erreichbarkeitstest“; das Datumsformat ist ein übersetzter Text (`Y-m-d H:i` → `d.m.Y H:i`),
  damit die englische Fassung nicht deutsch datiert (`LabelFormatTest`).
- **„Meldet sich für andere, nicht für Symcon" braucht ein Gedächtnis** (build 43, Loerdys
  GRILLPLATS): Ohne eigene Annonce ist der Host unbekannt, die Node-ID ist je Fabric eine
  andere. `matchDevices` merkt den Host, `ChangeTracker` legt ihn in die Momentaufnahme,
  `SymconInventory::silentForSymcon` sucht ihn im nächsten Lauf unter fremden Fabrics
  (`own_devices_silent_for_symcon`). Ein nie sichtbares Gerät bleibt unzuordenbar.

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

### Anzeige

- **Die Instanz vermisster Geräte steht eine Zeile tiefer** (build 76/77, Blindtest
  05.10.2026): Steht das Abo auf „Nicht gefunden“, fehlen der Knotenzeile `instanceID` und
  `create`. Befunde nannten deshalb weder Instanz noch „zuletzt Daten vor …“ — genau bei den
  vermissten Geräten. Der Konfigurator hängt die Instanz aber als **Unterzeile ohne `Id`** an
  (Name = Objektpfad, `7_0` mit `#30402`); `devicesFromConfiguratorForm` übernimmt sie als
  Instanz des Knotens, nicht als Endpunktnamen. Build 76 scannte stattdessen alle Instanzen am
  Controller (`withInstanceIds`) — das lief am nuc in **jedem** Lauf, weil die DIRIGERA als
  Bridge nie eine `instanceID` hat, und hätte einer Bridge die Instanz eines gebrückten
  Endpunkts gegeben (Code-Review 05.10.2026). Fixture
  `symcon/not_found_without_instance_nuc.json`. Die Kurzform der Momentaufnahme
  (`plainLabel`, „Name (Id 7)“) bleibt ohne Instanz, sonst griffe `withoutCoveredDevices` nicht.
- **Ein Anzeigename ist kein Schlüssel** (build 77): Seit build 75 kürzt `ForeignText` den
  Border-Router-Namen auf 40 Zeichen. Als Schlüssel der Momentaufnahme hätte das lange Namen
  nach dem Update als verschwunden und neu gemeldet und zwei mit gleichem Anfang verschmolzen.
  Der Router trägt deshalb `key` (bereinigt, ungekürzt, `MatterDiscovery::borderRouterKeys`);
  gekürzt wird erst die Änderungsmeldung. Test `BorderRouterKeyTest`.

- **Ein vermisstes Gerät muss unverwechselbar sein** (build 71): Am nuc gab es zwei Shelly
  Plug S Gen3; der Befund nannte nur „(Id 7)", und neu gestartet wurde der falsche
  (`E4B063E529D0`, SymBox) statt `D0CF13CA7430`. Das stumme Gerät fehlt in jeder mDNS-Liste,
  also bleibt dort gerade das andere übrig. Seither hängt `DeviceIdentity::locationLabel`
  die IPv4 des letzten Lebenszeichens und die MAC aus dem Matter-Hostnamen an (nicht bei
  Thread-Kennungen und lokal verwalteten). Die Beschriftung entsteht deshalb erst, nachdem
  Host und Adresse des Vorlaufs eingetragen sind.

- **Lebenszeichen ohne Ansage, Abhilfe ohne Vermutung** (build 84, nuc 06.10.2026): Beide
  Shellys standen als „nicht mehr erreichbar“ mit „Strom und Reichweite prüfen“. Der Dimmer
  lieferte aber minütlich seinen Energiezähler, der Plug antwortete auf Ping (Symcon konnte
  ihn trotzdem nicht schalten, Velux-Wächter #47496). Seither: frische Daten
  (`SymconInventory::freshData`, 15 min) → kein Befund, nur Gutbefund
  `own_devices_visible_data`; nur Ping (`module.php::pingAlive`, ein Versuch vor der
  mDNS-Nachfrage) → roter `own_devices_unsubscribed_ping` ohne Strom/Reichweite. Burkhard:
  „einmal neu starten“ ist spekulativ. Die Abhilfe bei fehlender Ansage nennt nur Belegtes
  („kann nur das Gerät beheben, dem Hersteller melden“), keinen Neustart, keinen „bekannten
  Fehler“ (`LifeSignTest` prüft die Texte). Hintergrund zum Shelly-Ausfall: Sitzung
  `6556c495` (Projekt Smart Home/Eigenes), Ticket #322097.
- **Ein Ereignis, eine Zeile** (build 72): Seit build 62 nennen neue und behobene
  `own_devices_*`-Befunde ihre Geräte — damit stand die Rückkehr eines Geräts doppelt in
  `Changes` („ist wieder zu sehen" und „Behoben: … — Shelly Plug S Gen3 (Id 7)").
  `ChangeTracker::withoutCoveredDevices` streicht die Gerätezeile, wenn ein Befundwechsel
  desselben Laufs das Gerät beim Namen nennt; nur gezählte Geräte behalten ihre Zeile.

- **Der Text muss aus sich heraus lesbar sein** (build 48): Die Änderungsliste trennt mit `\n`;
  bei Rainer klebten drei Einträge in einer Zeile, weil seiner Variablen die Option `MULTILINE`
  fehlt (Gegenprobe am nuc: damit bricht die Kachel korrekt um). Die Darstellung einer
  bestehenden Variablen kann ein Modul nicht nachziehen, deshalb beginnt jeder Eintrag mit „• "
  (`ChangeTracker::bulletList`). Dass der Wert bei `MULTILINE` die Umbrüche selbst tragen muss,
  steht in der Doku nirgends (Feedback an Symcon).
