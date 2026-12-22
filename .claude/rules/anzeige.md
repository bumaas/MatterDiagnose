---
paths:
  - "MatterDiagnose/module.php"
  - "MatterDiagnose/form.json"
  - "MatterDiagnose/libs/ChangeTracker.php"
  - "MatterDiagnose/libs/FindingSummary.php"
  - "MatterDiagnose/libs/Device*.php"
  - "tests/ChangeTrackerTest.php"
  - "tests/FindingSummaryTest.php"
  - "tests/Instance*.php"
  - "tests/BorderRouterKeyTest.php"
  - "tests/LifeSignTest.php"
  - "tests/Device*.php"
---

# Anzeige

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
