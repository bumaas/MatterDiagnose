---
paths:
  - "MatterDiagnose/module.php"
  - "MatterDiagnose/libs/RouteTable.php"
  - "MatterDiagnose/libs/OsAdapter.php"
  - "MatterDiagnose/libs/ThreadNetwork.php"
  - "MatterDiagnose/libs/DiagnosisEngine.php"
  - "tests/*Route*.php"
  - "tests/OsAdapterTest.php"
  - "tests/ThreadNetworkTest.php"
  - "tests/DiagnosisEngineTest.php"
  - "tests/MacosCommandsTest.php"
  - "tests/MeshcopDebugTest.php"
  - "tests/SystemCommandsTest.php"
  - "tests/ContainerToolsTest.php"
  - "tests/ActiveTimestampTest.php"
  - "tests/LanByIdentityTest.php"
---

# Thread-Netz und Routen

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
