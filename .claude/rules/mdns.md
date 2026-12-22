---
paths:
  - "MatterDiagnose/module.php"
  - "MatterDiagnose/libs/Mdns*.php"
  - "MatterDiagnose/libs/MatterDiscovery.php"
  - "MatterDiagnose/libs/SymconInventory.php"
  - "MatterDiagnose/libs/DeviceIdentity.php"
  - "tests/Mdns*.php"
  - "tests/MatterDiscoveryTest.php"
  - "tests/FollowUpCapacityTest.php"
  - "tests/HiddenBorderRouterTest.php"
  - "tests/*ByNameTest.php"
  - "tests/NameQueryBudgetTest.php"
  - "tests/UnaskedCarryOverTest.php"
  - "tests/*Recheck*.php"
  - "tests/SymconInventoryTest.php"
  - "tests/DeviceIdentityTest.php"
---

# mDNS abfragen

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
