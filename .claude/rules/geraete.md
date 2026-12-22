---
paths:
  - "MatterDiagnose/module.php"
  - "MatterDiagnose/libs/Device*.php"
  - "MatterDiagnose/libs/MatterDiscovery.php"
  - "MatterDiagnose/libs/SymconInventory.php"
  - "tests/Device*.php"
  - "tests/*Controller*.php"
  - "tests/BatteryPowerTest.php"
  - "tests/UnresolvedAnnouncementTest.php"
  - "tests/ReverseLookupTest.php"
  - "tests/LabelFormatTest.php"
  - "tests/MatterDiscoveryTest.php"
  - "tests/SymconInventoryTest.php"
---

# Geräte erkennen und benennen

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
