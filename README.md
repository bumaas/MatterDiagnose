# Matter Diagnose

[![Checks](https://github.com/bumaas/MatterDiagnose/actions/workflows/check.yml/badge.svg)](https://github.com/bumaas/MatterDiagnose/actions/workflows/check.yml)

🇬🇧 [English version](README.en.md)

Ein Symcon-Modul, das mit einem Klick prüft, warum Matter-Geräte sich nicht
koppeln lassen oder plötzlich verstummen, besonders bei **Matter over Thread**.
Geprüft werden die Route ins Thread-Netz, IPv6 und die Border Router, außerdem
welche gekoppelten Geräte sich im Netz tatsächlich melden, auch gegenüber Apple
Home oder Home Assistant. Das Ergebnis ist eine Ampel-Liste in Klartext mit
Bedeutung und Abhilfe. Als Wächter wiederholt das Modul die Prüfung im
Hintergrund und meldet jede Änderung, etwa ein verschwundenes Gerät. Am System
ändert es nichts, Befehle mit Administratorrechten stehen nur zum Kopieren
bereit. Läuft unter Windows, Linux (auch SymBox) und macOS.

![Beispielbericht](docs/bericht.png)

## Wann brauche ich das?

**Die Kopplung endet mit „Fehlgeschlagen", ohne weitere Angabe.**
Meist scheitert sie in der letzten Phase: Der Symcon-Rechner findet den Weg ins
Thread-Funknetz nicht, hat kein IPv6, oder das Gerät ist schon mit so vielen
Systemen verbunden, dass kein Platz mehr ist. Die Diagnose nennt den Grund und,
wo nötig, den Befehl, der ihn behebt.

**Ein Gerät steht auf „aktiv", liefert aber keine Werte mehr. In der
Hersteller-App oder in Home Assistant läuft es weiter.**
Symcon zeigt den Verlust der Verbindung nicht an der Instanz an: Der Status
bleibt grün, der letzte Wert bleibt stehen. Die Diagnose vergleicht die in Symcon
gekoppelten Geräte mit denen, die sich im Netz tatsächlich melden, und sagt,
welches fehlt.

**Nach einem Neustart oder Update sind Thread-Geräte tot.**
Dann fehlt oft die Route ins Thread-Netz oder der Border Router hat eine neue
Adresse. Die Diagnose sieht beides.

## Installation und erster Lauf

1. Modul installieren: über den Module Store oder in der
   Modulverwaltung mit `https://github.com/bumaas/MatterDiagnose.git`.
2. Eine Instanz **Matter Diagnose** anlegen (Instanz hinzufügen → Kern-Instanzen).
3. Im Konfigurationsformular **Diagnose starten** klicken. Ein Lauf dauert bis zu
   30 Sekunden; solange steht der Fortschritt im Formular.

Der Bericht erscheint als Liste im Formular und zusätzlich als HTML in der
Variablen **Letzter Bericht**, die sich in jede Visualisierung einbinden lässt.

## So lesen Sie den Bericht

Jeder Befund hat eine Ampel:

| Zeichen | Bedeutung |
|---|---|
| ❌ | **Blocker**: so wird keine Kopplung gelingen und kein Gerät zuverlässig laufen. Steht immer ganz oben. |
| ⚠️ | **Hinweis**: funktioniert gerade, wird aber Ärger machen (etwa nach dem nächsten Neustart), oder es fehlt ein Beleg. |
| ✅ | **In Ordnung**: mit dem Detail, das geprüft wurde. |

Unter jedem Befund steht, was er bedeutet, und, wenn etwas zu tun ist, die
Empfehlung. Befehle, die Administratorrechte brauchen (etwa das Setzen einer
Route), führt das Modul **nie selbst aus**; sie stehen gesammelt im Feld
**Auszuführende Befehle** zum Kopieren.

Ein Lauf ohne Blocker heißt nicht, dass alles perfekt ist. Lesen Sie die
Hinweise. Ein Lauf mit Blocker heißt nicht, dass alles kaputt ist. Erst den
Blocker beheben, dann erneut prüfen, oft erledigen sich die Hinweise mit.

## Dauerbetrieb: Wächter und Benachrichtigung

Im Formular steht ein **Prüfintervall in Minuten** (Vorgabe 60, 0 = aus). Mit
eingeschaltetem Wächter wiederholt sich die Prüfung im Hintergrund und schreibt
das Ergebnis in Statusvariablen. Angepingt wird dabei nicht, schlafende
Batteriegeräte bleiben in Ruhe.

> Instanzen, die vor Version 0.4 angelegt wurden, zeigen hier 0: Der Wächter
> ist dann aus, bis Sie einen Wert eintragen.

| Variable | Bedeutung |
|---|---|
| Matter-Netz OK | falsch, sobald ein Befund als Blocker gilt |
| Gekoppelte Geräte / Geräte, die sich annoncieren | Soll- und Ist-Zahl |
| Thread Border Router | Anzahl der gefundenen Border Router |
| Letzte Prüfung | Zeitpunkt des letzten Laufs |
| Letzte Änderungen | Klartext dessen, was sich gegenüber dem Vorlauf geändert hat, ein Eintrag je Ereignis (**wird nur bei einer echten Änderung beschrieben**) |
| Befunde | Kurzfassung des letzten Laufs als Klartext: eine Zeile je Befund mit Handlungsbedarf samt Abhilfe, die übrigen als Zahl |
| Letzter Bericht | vollständiger Bericht als HTML |

**Benachrichtigung in drei Schritten:** Ein Skript anlegen, darunter ein Ereignis
**„Bei Variablenaktualisierung"** auf die Variable **Letzte Änderungen** der
Diagnose-Instanz, und im Skript die Änderung weiterreichen, so wie Sie
Meldungen sonst verschicken (Push, E-Mail, Telegram …):

```php
<?php
// 12345 durch die ID der Matter-Diagnose-Instanz ersetzen
$ok        = GetValueBoolean(IPS_GetObjectIDByIdent('Healthy', 12345));
$aenderung = GetValueString(IPS_GetObjectIDByIdent('Changes', 12345));
$text      = ($ok ? 'Matter-Netz in Ordnung. ' : 'Matter-Netz gestört! ') . $aenderung;
// hier die eigene Benachrichtigung einsetzen, z. B.
IPS_LogMessage('Matter Diagnose', $text);
```

Das Ereignis feuert, wenn ein Gerät verschwindet oder zurückkommt, ein Border
Router wegfällt oder ein Befund neu auftritt bzw. sich erledigt. Gemeldet wird
nur, was sich wirklich ändert. Ein einzelner Aussetzer, ein Lauf ohne
Erreichbarkeitstest oder ein offenes Kopplungsfenster lösen keine Meldung aus.
Der erste Lauf meldet nichts, er legt nur den Vergleichsstand an.

### Per Skript oder KI-Assistent abfragen

Zwei Funktionen liefern das Ergebnis als Text zurück:

| Funktion | Was sie tut |
|---|---|
| `MATD_RunSelfTest(int $InstanceID): string` | Befunde des letzten Laufs mit Zeitpunkt und Art des Laufs, dazu die Einstellung des Wächters. Startet keine Prüfung und ändert nichts. |
| `MATD_RunDiagnosis(int $InstanceID, bool $pingDevices): string` | Startet eine neue Prüfung (10 bis 30 Sekunden) und liefert ihre Befunde. `true` prüft zusätzlich per Ping den Weg ins Thread-Netz und weckt dabei schlafende Batteriegeräte, `false` ist die leise Prüfung des Wächters. Aktualisiert die Statusvariablen wie der Knopf im Formular. Läuft gerade schon eine Prüfung (etwa die des Wächters), startet keine zweite; die Antwort sagt das dann. |

```php
<?php
echo MATD_RunSelfTest(12345);   // 12345 durch die ID der Instanz ersetzen
```

Für KI-Assistenten, die die Anlage über den MCP-Server von Symcon bedienen, stehen
dieselben Angaben als unsichtbare Hinweise im Formular. Namen, die fremde Geräte im
Netz verbreiten, kürzt das Modul auf 40 Zeichen und entfernt Steuerzeichen, bevor sie
in Bericht, Änderungen oder Befunde gelangen.

## Die Befunde im Überblick

**Ist mein Symcon-Rechner richtig eingerichtet?**
<!-- findings: no_ipv6 no_ipv6_no_thread ipv6_ok mdns_silent mdns_ok sysctl_ra_ignored sysctl_forwarding sysctl_route_info sysctl_route_info_unsupported sysctl_ok -->
- IPv6 vorhanden oder nicht. VPN-Adapter wie Tailscale oder WireGuard zählen
  nicht, Matter braucht IPv6 im Heimnetz. Fehlt IPv6 und gibt es einen Border
  Router oder Thread-Geräte, ist das ein Blocker. Ohne beides ist es nur ein
  Hinweis, denn Matter über LAN oder WLAN läuft auch ohne IPv6.
- Kommt Multicast an? Antwortet kein einziger Matter-Dienst, prüft das Modul
  mit einer allgemeinen Anfrage, ob das Netz überhaupt Multicast durchlässt
  (typischer Fall: Docker ohne `--network host`). Antworten des eigenen
  Rechners zählen dabei nicht.
- Nimmt das System die Ansagen des Border Routers an? Läuft Symcon unter Linux
  und ist Thread im Spiel, liest das Modul drei IPv6-Einstellungen des Systems.
  Passen sie nicht, verwirft Linux die Routenansage des Border Routers
  stillschweigend, und die Thread-Geräte bleiben unerreichbar, obwohl sonst
  alles stimmt. Symcon bietet die Korrektur selbst an: im Matter-Konfigurator
  erscheint dann eine Warnung mit dem Knopf „Fix Settings".
  Auf der SymBox sind die Werte ab Werk richtig; betroffen sind vor allem
  selbst eingerichtete Linux-Systeme und Docker-Hosts.
- Kennt der Linux-Kernel die Einstellung für Routenansagen gar nicht (beobachtet
  an einer Synology), lernt er den Weg ins Thread-Netz nie von selbst, und auch
  „Fix Settings" hilft nicht. Das Modul sagt das und nennt den Befehl für die
  Route von Hand, passend zum aktuellen Adressbereich.

**Was ist im Netz zu sehen?**
<!-- findings: no_border_router border_router_found operational_found operational_found_unresolved commissionable_found no_commissionable no_commissionable_closed_only -->
- Thread Border Router: die Geräte, die das Thread-Funknetz mit dem Heimnetz
  verbinden (Apple TV/HomePod, DIRIGERA, Google Nest, Home Assistant mit
  OpenThread …). Ohne Border Router kein Matter over Thread.
- Matter-Geräte, die sich melden, und ob gerade eines **koppelbereit** ist.
  Geräte, die zwar sichtbar sind, deren Kopplungsfenster aber geschlossen ist,
  werden eigens genannt. Dann lebt das Gerät, nur das Kopplungsfenster ist zu.
  Gekoppelte Geräte fehlen in dieser Aufzählung, bei ihnen ist ein
  geschlossenes Fenster normal.
- Ansagen, deren Gerätename im Lauf nicht aufgelöst wurde, lassen sich keinem
  Gerät zuordnen. Der Bericht nennt ihre Zahl, in der Geräteliste stehen sie
  nicht.

**Welche Geräte gibt es überhaupt?**
- Unter den Befunden steht eine Zeile je Gerät: Name (bei eigenen Geräten der
  Name aus dem Objektbaum mit Id, sonst der Hostname), Hersteller mit Modell,
  Anbindung (LAN/WLAN oder Thread samt dem Border Router, der das Gerät
  annonciert, beschriftet wie im Befund „Thread Border Router gefunden"),
  Betrieb (Batterie, Netz oder unbekannt; Batterie steht bei jedem Thread-Gerät,
  für das Symcon Batteriewerte führt, auch wenn es wie ein Türschloss nie
  schläft), je System eine Spalte mit Häkchen
  („Symcon" ist diese Installation, „A", „B" … sind die anderen Systeme im Netz,
  deren Kennung und Gerätezahl die Zeile darunter nennt) und seine Adresse.
- Der Name aus dem Objektbaum ist der der Geräteinstanz. Wer zu einem Gerät nur
  Instanzen der einzelnen Endpunkte angelegt hat, sieht den Namen der Instanz an
  Endpunkt 1, in den Befunden mit dem Produkt dahinter („Fenster Bad [MYGGBETT
  door/window sensor]"). Ohne Instanz steht dort der Name aus dem Matter
  Konfigurator. Nach dem Umbenennen gilt der neue Name ab der nächsten Prüfung.
- Fremde Systeme haben aus der Annonce keinen Namen; welches davon Apple Home oder
  DIRIGERA ist, erkennt man an der Besetzung der Spalte. Einmal erkannt, lässt sich
  das System in der Konfiguration unter **„Namen für andere Systeme"** benennen. Nach
  dem Übernehmen heißt die Spalte „Apple Home (A)" statt „A", ein neuer Lauf ist dafür
  nicht nötig. Ein Gerät ohne Häkchen bei
  „Symcon", das Symcon eigentlich kennt, meldet sich nur für andere Systeme. In
  diesem Fall findet Symcon es nach einem Neustart womöglich nicht wieder.
- Die Spalte „Hersteller" füllt sich aus drei Quellen: bei eigenen
  Geräten aus Symcon, bei LAN-/WLAN-Geräten aus anderen Diensten desselben Geräts
  (Shelly, Philips Hue, Google Cast, HomeKit, ESPHome nennen Hersteller und Modell)
  oder aus der MAC-Adresse (Herstellerkennung, z. B. „Espressif" für einen ESP-Chip),
  entweder aus dem Hostnamen oder, wenn der zufällig gewählt ist, aus der
  IPv6-Adresse des Geräts.
- Fremde Geräte im LAN tragen zusätzlich den Namen, unter dem sie im Router
  stehen. Aus „3D59C51D251F" wird so „EchoDot-Kueche", sofern sich
  das Gerät bei der Adressvergabe mit Namen gemeldet hat. Thread-Geräte haben
  keinen solchen Eintrag. Fremde Thread-Geräte bleiben Nummern: Ihre Kennung ist zufällig,
  und die Matter-Annonce sagt nichts über das Gerät.
- Ein Hub, der Geräte anderer Funkstandards nach Matter übersetzt (etwa der Aqara
  Hub M3 mit seinen ZigBee-Geräten), meldet jedes davon unter eigenem Namen, aber
  mit seiner eigenen Adresse. Solche Geräte tragen den Zusatz „(über Aqara Hub M3)"
  und erben dessen Hersteller. Sie bleiben eine eigene Zeile, denn
  für Matter sind es eigene Geräte. Die Richtung wird nur angegeben, wenn sie belegt
  ist, sonst steht dort nichts.
- Auch Controller sagen sich an: der Matter-Server von Home Assistant in seinem
  System, die DIRIGERA für ihr IKEA-System zusätzlich zu ihrer Bridge. Solche Zeilen
  tragen den Zusatz „(Controller des Systems)" und zählen weder als Gerät noch als
  belegter Platz eines Geräts.
- Die Liste ist kein Befund. Sie zeigt, was im Netz zu sehen ist, auch die
  Geräte anderer Systeme, und an welchem Border Router ein Gerät hängt.

**Mein Thread-Netz hat öffentliche Adressen. Wird es erkannt?**
- Ja. Delegiert Ihr Router ein öffentliches IPv6-Präfix, nimmt
  sich mancher Border Router (etwa der Aqara Hub) daraus einen Adressbereich für das
  Thread-Netz. Das Modul erkennt ihn, wenn der Border Router ihn in seiner Ansage
  nennt oder die Thread-Geräte stellvertretend annonciert; ein Adressbereich ohne
  solchen Beleg gilt weiterhin nicht als Thread-Netz.

**Kommen meine gekoppelten Geräte durch?**
<!-- findings: no_matter_controller no_own_devices fabric_unknown own_devices_visible own_devices_missing own_devices_missing_battery own_devices_silent_for_symcon own_devices_found_by_name own_devices_no_connection own_devices_unasked own_devices_unsubscribed own_devices_unsubscribed_ping own_devices_announce_missing own_devices_visible_data own_devices_ambiguous device_fabrics_full -->
- Meldet sich ein Gerät zwar im Netz, aber nur für andere Systeme (Apple Home,
  Home Assistant) und nicht für Symcon, sagt der Bericht das. Das Gerät lebt,
  nur die Kopplung mit Symcon hakt. Was zu tun ist, steht dabei:
  im Matter Konfigurator unter „Verbundene Systeme" nachsehen, ob Symcon noch
  eingetragen ist, sonst neu koppeln. Erkannt wird das über den Netzwerknamen, den
  sich das Modul beim letzten sichtbaren Lauf gemerkt hat; ein Gerät, das nie
  sichtbar war, kann so nicht zugeordnet werden.
- Taucht ein Gerät bei der Suche im Netz nicht auf und wird erst angesagt, wenn das
  Modul nach seinem Namen fragt, steht das als Hinweis im Bericht, sobald Symcon
  das Gerät als nicht gefunden führt. Der Hinweis nennt die Adresse, von der die
  Antwort kam, mit dem Namen des Border Routers oder dem Hersteller, soweit sie
  sich zuordnen lässt. Dahinter steht bei Thread-Geräten ein Border Router, der die
  allgemeine Suche in diesem Lauf nicht beantwortet hat. Zu prüfen ist er erst,
  wenn das über mehrere Läufe so bleibt.
- Meldet sich ein Gerät im Netz, und Symcon meldet trotzdem keine Verbindung (im
  Matter Konfigurator etwa dauerhaft „Verbinde…“), steht das als Hinweis im Bericht.
  Er kommt erst, wenn der Zustand bei zwei Läufen im Abstand von mindestens 15 Minuten
  derselbe war und keine frischen Werte ankamen. Nach einem Neustart von Symcon zählt
  die Zeit neu, ebenso wenn der letzte Lauf länger als einen Tag zurückliegt. Geräte,
  die schlafen, sind ausgenommen, auch solche, bei denen das nicht bekannt ist. Als
  behoben gilt der Hinweis erst, wenn die Verbindung steht oder wieder Werte kommen.
- Hat ein Lauf keine Zeit mehr, nach einem vermissten Gerät beim Namen zu fragen,
  nennt der Bericht das als Hinweis und urteilt nicht über das Gerät. Ein zweiter
  Lauf holt die Frage nach. War das Gerät schon im Lauf davor vermisst, steht der
  Hinweis nur im Bericht; die Variable „Letzte Änderungen“ meldet weder ihn noch den
  alten Befund als behoben.
- Jedes in Symcon gekoppelte Gerät wird im Netz gesucht. Meldet sich eines nicht,
  nennt der Befund den Verbindungszustand aus Symcons Sicht: Steht der auf „OK",
  kommen weiter Werte herein. Ein Gerät kann seine Ansage einstellen, ohne eine
  bestehende Verbindung zu verlieren. Eine erfolgreiche Abfrage im Matter
  Konfigurator läuft über dieselbe Verbindung und widerlegt den Befund deshalb
  nicht. Eilig ist das nicht. Symcon braucht die Ansage aber, um ein Gerät nach
  einem Neustart oder mit neuer Adresse wiederzufinden. Im Feldtest lieferte ein
  stummes Gerät auch nach einem Neustart weiter Werte, darauf verlassen sollte
  man sich nicht.
- Meldet Symcon für ein Gerät gar keine Verbindung mehr, schaut das Modul zuerst in
  die Variablen seiner Instanz. Hat das Gerät in den letzten 15 Minuten Daten
  geliefert, arbeitet es, auch wenn es sich nicht ansagt. Dann gibt es keinen
  Befund, der Gutbefund zählt solche Geräte nur gesondert. Sonst fragt das Modul
  zweimal nach, bevor es das glaubt: einmal namentlich nach dem
  Matter-Eintrag des Geräts und einmal danach, ob sich dasselbe Gerät unter einem
  anderen Dienst meldet (Shelly, Apple HomeKit, Philips Hue, Google Cast, ESPHome).
  Fehlt diese Antwort, fragt es das Gerät unter der Adresse, unter der es sich
  zuletzt gemeldet hat, bis zu dreimal direkt, weil WLAN-Geräte oft für ein, zwei
  Sekunden aussetzen. Antwortet es dort, ist es eingeschaltet und im Netz, und der
  Bericht sagt, dass nur die Matter-Ansage fehlt. Beheben kann das nur das Gerät
  selbst, deshalb rät der Bericht, es dem Hersteller zu melden. Antwortet das Gerät
  unter seiner letzten Adresse nur noch auf Ping, ist es zwar am Strom und im Netz,
  Symcon findet es aber nicht. Das bleibt ein roter Befund, nur ohne den Rat, Strom
  und Reichweite zu prüfen. Erst wenn auch der Ping nichts ergibt, meldet der Bericht
  das Gerät als nicht mehr erreichbar.
- Damit das richtige Gerät gemeint ist, nennt der Bericht bei einem
  vermissten Gerät die Adresse, unter der es sich zuletzt gemeldet hat, und bei
  WLAN-Geräten die MAC-Adresse, etwa „Shelly Plug S Gen3 (Id 7, 192.168.178.176,
  MAC D0:CF:13:CA:74:30)". Bei zwei Geräten desselben Modells ist nur so klar,
  welches gemeint ist. Dazu steht die Symcon-Instanz („Id 7, #30402, …“), auch bei
  Geräten, deren Verbindung der Matter-Konfigurator als
  „Nicht gefunden“ führt und denen er selbst keine Instanz zuordnet.
- Batteriegeräte, die zwischendurch schlafen, sind in der Liste mit 🔋
  gekennzeichnet: Sie dürfen die meiste Zeit still sein, ein Gerät am Stromnetz
  oder ein wach bleibendes Batteriegerät sollte sich melden. Ob ein Gerät
  schläft, sagt Symcons Abo-Spalte („OK (ICD)“), sonst die letzte Ansage des
  Geräts und zuletzt die Batteriewerte, die Symcon dafür führt.
- Gibt es noch keinen Matter-Controller oder kein gekoppeltes Gerät, sagt der
  Bericht das, statt zu schweigen; konnte das Modul die Kennung des eigenen
  Systems nicht lesen oder war die Zuordnung nicht eindeutig, steht auch das
  dabei.
- Ist die Tabelle der verbundenen Systeme eines Geräts voll (bei den meisten
  Geräten fünf), scheitert jede weitere Kopplung ohne erkennbaren Grund. Das
  Modul warnt vorher.

**Stimmt der Weg ins Thread-Funknetz?**
<!-- findings: thread_prefix_reachable thread_prefix_unreachable thread_prefix_no_reply thread_prefix_route_ok thread_prefix_untested thread_prefix_untested_budget thread_prefix_untested_no_device thread_prefix_untested_quick thread_prefix_untested_no_ping os_unsupported shell_disabled thread_route_learned thread_route_learned_with_persistent thread_route_not_persistent thread_route_stale thread_route_gateway_unknown -->
- Ist das Thread-Netz erreichbar? Ein kurzer Ping auf Geräteadressen, mit
  Rücksicht auf schlafende Geräte: Ein Fehlversuch ist „nicht eindeutig", kein
  Ausfall; im Wächterbetrieb und bei einem Lauf ohne Erreichbarkeitstest entfällt der Ping ganz, dann zählt nur die Route.
- Konnte der Test nicht laufen, sagt der Hinweis, warum: keine Zeit mehr im
  Lauf, keine Geräteadresse zum Anpingen, eine nicht lesbare Ping-Ausgabe oder
  (ohne Erreichbarkeitstest) eine nicht lesbare Routentabelle.
- Läuft Symcon in einem Container ohne `ping` oder `ip` (schlanke
  Docker-Images), liest das Modul die Routen direkt aus dem Kernel und sagt,
  wenn der Erreichbarkeitstest mangels `ping` nicht laufen konnte, samt Befehl,
  um ihn auf dem Host nachzuholen.
- Routen und Erreichbarkeit prüft das Modul unter Windows, Linux und macOS, dort
  kennt es die Befehle. Auf einem anderen System (etwa BSD) oder wenn `shell_exec`
  in der `php.ini` gesperrt ist, sagt der Bericht das in einem Hinweis und
  urteilt nicht über den Weg ins Thread-Netz; die Suche nach Border Routern und
  Geräten und der Abgleich mit Symcon laufen trotzdem.
- Sagt ein Border Router ein Gerät mit einer Adresse aus einem Bereich an, den er
  selbst nicht anbietet, prüft und meldet das Modul diesen Bereich nicht: Eine
  Route dorthin würde nichts bewirken. Es erkennt das daran, dass der Rechner von
  diesem Border Router Routen in andere Bereiche gelernt hat. Im Debug-Fenster
  steht der Bereich mit dem Grund.
- Woher hat der Rechner die Route? Unter Windows meldet das Modul, ob sie
  **automatisch gelernt** wird (dann ist nichts zu tun) oder nur von Hand gesetzt
  und nach dem nächsten Neustart weg wäre, samt Befehl, der sie dauerhaft macht.
  Unter Linux und macOS erkennt es gelernte Routen ebenfalls und lässt sie unbeanstandet.
- Veraltete Routen nach einem Wechsel des Adressbereichs und Routen auf Border
  Router, die es nicht mehr gibt, werden mit Löschbefehl genannt. „Veraltet"
  urteilt das Modul nur, wenn feststeht, welche Adressbereiche genutzt werden.
  Meldet sich in einem Lauf nicht jedes Gerät vollständig, bleibt die Route
  unbewertet, statt zu Unrecht gelöscht zu werden.

**Ist das Thread-Funknetz gesund?**
<!-- findings: thread_network_ok thread_single_border_router thread_networks_split thread_partitions thread_dataset_mismatch thread_router_data_missing -->
- Nur ein Border Router (fällt er aus, ist das ganze Netz weg), zwei getrennte
  Thread-Netze (typisch, wenn Apple und Google jeweils ein eigenes aufgemacht
  haben), ein in Teile zerfallenes Netz oder Border Router mit
  unterschiedlichen Einstellungen.
- „In Ordnung" meldet das Modul nur, wenn jeder gefundene Border Router seine
  Netzdaten geschickt hat. Schweigt einer (Apple-Geräte tun das in einem Lauf
  öfter), sagt die Diagnose das und urteilt nicht. Dann die Prüfung nach ein paar
  Minuten wiederholen.

## Grenzen

- Die Diagnose ist **rein lesend**. Empfohlene Befehle führt sie nicht aus.
- In Docker ohne `--network host` kommt kein Multicast an. Das meldet die
  Diagnose als eigenen Befund, beheben kann sie es nicht.
- Über die **Funkqualität** im Thread-Netz sagt sie nichts; dafür wäre die
  Schnittstelle eines eigenen Border Routers nötig, die Apple und Google nicht
  anbieten. Ein Gerät gilt als sichtbar, sobald es sich meldet.
- Der Abgleich der gekoppelten Geräte liest die Konfigurationsformulare der
  Matter-Kernmodule aus. Ändert Symcon deren Aufbau, fällt das Modul auf die
  Zuordnung über die Geräteinstanzen zurück und sagt, dass es die Fabric-ID
  nicht lesen konnte.
- Windows-Ausgaben werden in Deutsch und Englisch verstanden; bei anderen
  Sprachen liest das Modul die Routentabelle positionsweise. Das ist nicht für
  jede Sprache geprüft.
- Routen und Erreichbarkeitstest gibt es nur unter Windows, Linux und macOS.
  Auf anderen Systemen und bei gesperrtem `shell_exec` bleibt die Diagnose bei
  dem, was sie über mDNS erfährt, und sagt das im Bericht.
- Die macOS-Befehle sind an den Ausgaben eines einzigen Mac mini geprüft.
- Unter macOS dauert ein Lauf mit Erreichbarkeitstest bis zu 30 Sekunden, weil `ping6`
  auf ein Gerät, das nicht antwortet, fest zehn Sekunden wartet.

## Begriffe

| Begriff | Bedeutung |
|---|---|
| **Fabric** | Ein Matter-System mit seinen Geräten: Symcon ist eines, die Apple-Home-Welt ein anderes. Ein Gerät kann zu mehreren gehören, aber nur zu einer begrenzten Zahl. |
| **Kopplungsfenster** | Der Zeitraum (meist 15 Minuten), in dem ein Gerät neue Systeme annimmt. Wird per Taste oder App geöffnet. |
| **Border Router** | Das Gerät, das Thread-Funk mit dem Heimnetz verbindet. Thread-Geräte sind ohne ihn unerreichbar. |
| **Abonnement** | Symcons stehende Verbindung zu einem Gerät, über die Werte hereinkommen. Geht sie verloren, bleibt die Instanz trotzdem „aktiv". |
| **Route** | Der Eintrag, der dem Rechner sagt, dass die Adressen des Thread-Netzes über den Border Router zu erreichen sind. |

---

## Anhang für Neugierige

### Wie die Prüfung arbeitet

Das Modul fragt wie Symcon selbst: von UDP-Port 5353 aus, den es sich mit Bonjour
(Windows) bzw. Avahi (Linux) teilt, über IPv4 und IPv6.
Manche Geräte antworten nur über IPv6, in einem Forumsfall ein Apple TV, der
bis dahin samt aller Thread-Geräte fehlte. Es fragt per mDNS/DNS-SD nach drei Diensten: `_meshcop._udp` (Border
Router), `_matter._tcp` (eingebundene Geräte) und `_matterc._udp`
(koppelbereite Geräte). Fehlende Einzelheiten (Hostnamen, IPv6-Adressen, die
Netzangaben der Border Router, die TXT-Angaben zum Kopplungsmodus) fragt es in bis zu drei weiteren Runden nach,
Border Router zuerst; einmal gestellte Fragen wiederholt es nicht. Das
Gesamtbudget eines Laufs liegt bei 24 Sekunden, der Erreichbarkeitstest bekommt
den Rest, mit so vielen Ping-Versuchen, wie ohne Antwort noch hineinpassen. Die
Kopplungsbereitschaft steht im TXT-Schlüssel `CM` (0 = Fenster
zu, 1/2 = offen). Manche Geräte annoncieren nach dem Boot minutenlang mit
`CM=0`, das ist kein Kopplungsfenster.

Als Thread-Gerät gilt nur, was keine IPv4-Adresse hat: Thread-Geräte erreichen das
Heimnetz allein über IPv6 und den Border Router. Ein Gerät mit IPv4 (eine Shelly,
eine Hue Bridge, ein Gerät aus einem gespiegelten Nachbarsegment) hängt im LAN,
und sein Adressbereich ist kein Thread-Netz, auch wenn er wie eines aussieht.
Umgekehrt ist nicht jedes Gerät ohne IPv4 ein Thread-Gerät: Wer im Netz selbst
antwortet, hängt im LAN oder WLAN. Die Einträge eines Thread-Geräts sagt immer ein
Border Router an. Zusätzlich zur Multicast-Anfrage fragt das Modul jeden Border
Router direkt nach den Geräten, die er stellvertretend annonciert.

Die eigene Fabric erkennt das Modul an den Konfigurationsformularen der
Matter-Kernmodule (Fabric-ID des Controllers, Node-IDs der Geräte) und sucht
die passenden `<FabricID>-<NodeID>`-Annoncen im Netz. Bei mehreren Controllern
gleicht es jeden mit seiner eigenen Fabric und seinen eigenen Konfiguratoren ab.

### Thread-Details

Die Border Router verraten in ihren `_meshcop`-TXT-Records mehr, als für die
Kopplung nötig ist: `xp` (Extended PAN ID) und `nn` (Netzname) identifizieren
das Thread-Netz, `pt` die Partition, `at` den aktiven Datensatz, `sb` die
Backbone-Router-Rolle, `tv` die Thread-Version. Daraus ergeben sich die Befunde
zur Netzgesundheit. Hersteller kodieren die Partition-ID in unterschiedlicher
Byte-Reihenfolge, und OpenThread (etwa im SLZB-MR5U) schreibt den Zeitstempel des
Datensatzes ohne die Verschiebung um 16 Bit, die Apple nutzt. Der Vergleich
toleriert beides.

### Windows und die Thread-Route

Der Border Router verteilt die Route ins Thread-Netz per Router Advertisement
(Route Information Option). Windows übernimmt sie, sofern der Heimrouter fremde
Präfixe zulässt (FRITZ!Box: „Auch IPv6-Präfixe zulassen, die andere IPv6-Router
im Heimnetz bekanntgeben", wirksam nach einem Neustart der Box). In der
Routentabelle sehen solche Routen wie von Hand gesetzte aus; nur ihre
Gültigkeitsdauer (`netsh interface ipv6 show route level=verbose`) verrät sie:
endlich und laufend erneuert bei gelernten, „Unendlich" bei manuellen. Das Modul
liest das aus und meldet gelernte Routen als in Ordnung. Ein zusätzlich
vorhandener dauerhafter Eintrag gilt als Reserve für die Zeit nach einem
Neustart. Lernt Windows die Route nicht, hilft der vorgeschlagene Befehl mit
`store=persistent`; ohne den Zusatz wäre sie nach dem nächsten Neustart weg.
Unter Linux erneuert das Router Advertisement die Route selbst; das Modul erkennt
solche Routen an `proto ra` bzw. auf der SymBox an `expires` und bewertet sie
nicht als veraltet.

### Nicht geprüft, und warum

Die eigene Controller-Annonce und die Belegung von UDP-Port 5353 (nach
Rücksprache mit Symcon): Symcon ist als Matter-Controller reiner Konsument und
annonciert sich nicht; den mDNS-Port hält Bonjour (Windows) beziehungsweise
Avahi (Linux), ohne die Symcon gar nicht startet. Das Modul nutzt den Port mit,
es fragt aber nur und antwortet nie. Ebenso nicht: die Zahl fremder
Matter-Systeme im Netz. Daraus folgt keine Handlung.

### Bei Rückfragen: das Debug-Fenster

Meldet der Bericht etwas, das nicht zu Ihrer Anlage passt, öffnen Sie in der
Konsole das Debug-Fenster der Instanz und starten die Diagnose erneut. Dort steht
alles, was das Modul erhoben hat: welche Geräte und Border Router mit welchen
Adressen geantwortet haben, was nach den Nachfragen offen blieb, die
Routentabelle samt Bewertung, die Ping-Ergebnisse und die in Symcon gekoppelten
Geräte mit Abonnement und Batterieangabe. Dieser Auszug ist das, was bei einer
Rückfrage im Forum weiterhilft.

Ohne offenes Fenster geht es auch: `IPS_EnableDebugFile(<InstanzID>)` in einem
Skript ausführen, die Diagnose starten, danach `IPS_DisableDebugFile(<InstanzID>)`.
Der Auszug liegt dann im Log-Ordner von Symcon als `debug_<InstanzID>.log`.

### Tests

```
php tests/run_tests.php
php tests/check_locale.php
```

Die Unit-Tests laufen ohne Symcon: mDNS-Parser, Routenbewertung und
Befund-Logik werden mit echten Paketmitschnitten, echten Systemausgaben und
Szenario-Fixtures geprüft (`tests/fixtures/`). Ein Test hält außerdem diese
README und die englische Fassung gegen den Befundkatalog: Jede Befundgruppe
trägt dafür einen `<!-- findings: … -->`-Kommentar. `tests/capture_fixtures.php`
sammelt bei Bedarf frische Mitschnitte aus dem eigenen LAN ein.
