<?php

declare(strict_types=1);

require_once __DIR__ . '/harness.php';

require_once __DIR__ . '/../MatterDiagnose/libs/MdnsCodec.php';
require_once __DIR__ . '/../MatterDiagnose/libs/MdnsResponses.php';
require_once __DIR__ . '/../MatterDiagnose/libs/MatterDiscovery.php';
require_once __DIR__ . '/../MatterDiagnose/libs/SymconInventory.php';
require_once __DIR__ . '/../MatterDiagnose/libs/DiagnosisEngine.php';
require_once __DIR__ . '/../MatterDiagnose/libs/DeviceInventory.php';
require_once __DIR__ . '/../MatterDiagnose/libs/ChangeTracker.php';

/**
 * Geräte heißen wie im Objektbaum, das Modell steht beim Hersteller.
 *
 * Anlass Forum t/144417/88 (eXxeL12, 12.12.2026): Bei mehreren gleichen Sensoren stand in der
 * Liste mehrmals derselbe Produktname, unterscheidbar nur an der Id. Am nuc waren es zwei
 * MYGGBETT.
 *
 * Zwei Bauformen, beide im Mitschnitt:
 * - nuc: je Gerät eine Geräteinstanz (Endpunkt 0). Ihr Objektname ist der Name des Geräts.
 * - Testbox: nur Endpunkt-Instanzen. Dort gilt der Name an Endpunkt 1. Er heißt ab Werk
 *   „Kontakt Sensor“, in Befunden steht deshalb das Produkt dahinter. Eine Bridge behält
 *   ihren Namen, ihre Geräte liegen auf höheren Endpunkten (DIRIGERA: 10, 12, 13).
 *
 * Fixture: tests/fixtures/symcon/object_names.json (nuc und Testbox, 12.12.2026).
 */

$quelle = json_decode((string)file_get_contents(__DIR__ . '/fixtures/symcon/object_names.json'), true, 64, JSON_THROW_ON_ERROR);

/** Geräte einer Anlage, benannt wie im Lauf (module.php::readInventory) */
$geraete = static function (string $anlage) use ($quelle): array {
    $ergebnis = [];
    foreach (SymconInventory::devicesFromConfiguratorForm($quelle[$anlage]['form']) as $device) {
        $name = $quelle[$anlage]['namen'][(string)($device['nameInstance'] ?? 0)] ?? null;
        if ($name !== null && method_exists(SymconInventory::class, 'withObjectName')) {
            $device = SymconInventory::withObjectName($device, $name);
        }
        $ergebnis[$device['nodeId']] = $device;
    }

    return $ergebnis;
};
$nuc     = $geraete('nuc');
$testbox = $geraete('testbox');

// --- 1. Geräteinstanz vorhanden (nuc) -------------------------------------------------
assertSame('Küche.Verschluss.Fenster links (klein) [Matter]', $nuc[6]['name'], 'MYGGBETT Id 6: Name aus dem Objektbaum');
assertSame('Gäste WC.Verschluss.Fenster', $nuc[14]['name'], 'MYGGBETT Id 14: Name aus dem Objektbaum');
assertSame('MYGGBETT door/window sensor', $nuc[14]['product'], 'Das Produkt bleibt daneben erhalten');
assertSame('Reserve.Energie.Steckdose GRILLPLATS (#11)', $nuc[11]['name'], 'Vermisstes Gerät (Abo „Nicht gefunden“, Instanz in der Unterzeile): derselbe Name');
assertSame('Schlafen.Taster.Burkhard', $nuc[29]['name'], 'BILRESA: die Geräteinstanz geht vor den beiden Tasten');
assertSame('KLIPPBOK water leak sensor', $nuc[9]['name'], 'Nicht umbenannt: unverändert der Produktname');
assertSame('DIRIGERA', $nuc[12]['name'], 'Ohne Instanz: Name aus dem Konfigurator');

// --- 2. Nur Endpunkt-Instanzen (Testbox) ----------------------------------------------
assertSame('Ein/Aus Steckdose [Shelly Plug S Gen3]', $testbox[5]['name'], 'Einzelner Endpunkt: sein Name, dahinter das Produkt');
assertSame('Ein/Aus Steckdose', $testbox[5]['objectName'] ?? null, 'Für die Geräteliste der Name allein');
assertSame('Anwesenheitssensor [Presence Multi-Sensor FP300]', $testbox[11]['name'], 'FP300 mit fünf Endpunkten: Endpunkt 1 steht für das Gerät');
assertSame('Wasserleck Sensor [KLIPPBOK water leak sensor]', $testbox[8]['name'], 'Vermisstes Gerät: Endpunkt 1 aus der Unterzeile „8_1“');
assertSame('DIRIGERA', $testbox[3]['name'], 'Bridge: heißt nicht nach einem ihrer Geräte');

$umbenannt = method_exists(SymconInventory::class, 'withObjectName')
    ? SymconInventory::withObjectName(['name' => 'PARASOLL', 'product' => '', 'nameFromEndpoint' => false], 'Fenster Bad')
    : [];
assertSame(['Fenster Bad', 'PARASOLL'], [$umbenannt['name'] ?? null, $umbenannt['product'] ?? null], 'Ohne Produktangabe rückt der bisherige Name dorthin');
$leer = method_exists(SymconInventory::class, 'withObjectName')
    ? SymconInventory::withObjectName(['name' => 'PARASOLL', 'product' => 'PARASOLL', 'nameFromEndpoint' => false], '  ')
    : [];
assertSame('PARASOLL', $leer['name'] ?? null, 'Leerer Objektname ändert nichts');

// Der Befund zur Systemzahl nennt die Endpunkte ohnehin, das Produkt gehört einmal dazu
$befund = static function (array $device): string {
    $methode = new ReflectionMethod(DiagnosisEngine::class, 'deviceLabelWithEndpoints');

    return (string)$methode->invoke(null, $device);
};
assertSame('BILRESA dual button (Id 12) [Generischer Schalter, Generischer Schalter]', $befund($testbox[12]), 'Systemzahl, nur Endpunkte: Produkt und Endpunktnamen, kein Name doppelt');
assertSame('Schlafen.Taster.Burkhard (Id 29, #46298) [Schlafen.Taster.Burkhard Taste 1, Schlafen.Taster.Burkhard Taste 2]', $befund($nuc[29]), 'Systemzahl, Geräteinstanz: Objektname und Endpunkte');

// --- 3. Geräteliste -------------------------------------------------------------------
$dir      = __DIR__ . '/fixtures/mdns/dualstack';
$manifest = json_decode((string)file_get_contents($dir . '/manifest.json'), true);
$pakete   = [];
foreach ($manifest as $m) {
    if ($m['anlage'] !== 'nuc') {
        continue;
    }
    $from     = $m['family'] === 'v6' ? '[' . $m['from'] . ']:' . $m['port'] : $m['from'] . ':' . $m['port'];
    $pakete[] = ['from' => $from, 'message' => MdnsCodec::decodeMessage((string)file_get_contents($dir . '/' . $m['file']))];
}
$fragen = [
    ['name' => '_meshcop._udp.local', 'type' => MdnsCodec::TYPE_PTR],
    ['name' => '_matter._tcp.local', 'type' => MdnsCodec::TYPE_PTR],
    ['name' => '_matterc._udp.local', 'type' => MdnsCodec::TYPE_PTR],
];
$survey = MatterDiscovery::collect(MdnsResponses::relevant(MdnsResponses::preferIpv4($pakete), $fragen), ['192.168.178.86']);
$liste  = static function (array $known) use ($survey): array {
    $zeilen = [];
    foreach (DeviceInventory::build($survey['operationalDevices'], $survey['borderRouters'], array_values($known), ['A5AC1650B5C2EE16']) as $row) {
        if ($row['nodeId'] !== null) {
            $zeilen[$row['nodeId']] = $row;
        }
    }

    return $zeilen;
};
$zeilen = $liste($nuc);
assertSame(['Küche.Verschluss.Fenster links (klein) [Matter]', 'MYGGBETT door/window sensor'], [$zeilen[6]['name'] ?? null, $zeilen[6]['model'] ?? null], 'Liste: Objektname als Gerät, Produkt als Modell');
assertSame(['KLIPPBOK water leak sensor', ''], [$zeilen[9]['name'] ?? null, $zeilen[9]['model'] ?? null], 'Liste: nicht umbenannt, Produkt nur einmal');

// Dieselbe Ansage (Knoten 6), als hinge nur eine Endpunkt-Instanz daran
$endpunkt = ['nodeId' => 6] + $testbox[10];
$zeilen   = $liste([$endpunkt]);
assertSame(['Kontakt Sensor', 'MYGGBETT door/window sensor'], [$zeilen[6]['name'] ?? null, $zeilen[6]['model'] ?? null], 'Liste: bei Endpunkt-Instanzen ohne Produkt in der Klammer, es steht daneben');

// --- 4. Anzeigezeilen: Hersteller mit Modell, Anbindung mit Border Router --------------
$zeile = static function (array $device): array {
    $instanz          = neueInstanz();
    $instanz->deutsch = true;
    $methode          = new ReflectionMethod(MatterDiagnose::class, 'deviceRows');

    return $methode->invoke($instanz, [$device + [
        'host' => 'X.local', 'name' => 'Fenster', 'nodeId' => 6, 'vendor' => '', 'model' => '', 'power' => DeviceInventory::POWER_MAINS,
        'fabrics' => 1, 'fabricIds' => [], 'symcon' => true, 'bridgedBy' => '', 'controller' => null, 'addresses' => ['fd00::1'],
    ]], [])[0];
};
$thread = $zeile(['vendor' => 'IKEA of Sweden', 'model' => 'MYGGBETT door/window sensor', 'link' => DeviceInventory::LINK_THREAD, 'via' => 'Wohnzimmer (Apple)']);
assertSame('IKEA of Sweden MYGGBETT door/window sensor', $thread['Vendor'], 'Hersteller und Modell in einer Spalte');
assertSame('Thread über Wohnzimmer (Apple)', $thread['Link'], 'Anbindung nennt den Border Router');
assertTrue(!array_key_exists('Via', $thread), 'Keine eigene Spalte mehr für den Border Router');
$lan = $zeile(['vendor' => 'Shelly', 'model' => 'Shelly Plug S Gen3', 'link' => DeviceInventory::LINK_LAN, 'via' => DeviceInventory::VIA_SELF]);
assertSame('Shelly Plug S Gen3', $lan['Vendor'], 'Beginnt das Modell mit dem Hersteller, steht er nicht doppelt da');
assertSame('LAN/WLAN', $lan['Link'], 'LAN-Gerät meldet sich selbst');
assertSame('LAN/WLAN', $zeile(['link' => DeviceInventory::LINK_LAN, 'via' => 'DIRIGERA #666D (IKEA)'])['Link'], 'DIRIGERA: ihr eigener Name als Border Router sagt dort nichts');
assertSame('Thread', $zeile(['link' => DeviceInventory::LINK_THREAD, 'via' => ''])['Link'], 'Ohne bekannte Quelle nur die Anbindung');

// --- 5. Umbenennen ist keine Änderung am Gerät ------------------------------------------
// carryUnasked (build 106) verglich die Beschriftung samt Name. Seit der Name aus dem
// Objektbaum kommt, kann er sich zwischen zwei Läufen ändern, und das Update selbst ändert ihn.
$befunde = static fn(string $id, string $schwere, array $namen): array => [['severity' => $schwere, 'id' => $id, 'params' => [], 'title' => $id, 'devices' => $namen]];
$stand   = static fn(string $name, array $findings, int $zeit): array => ChangeTracker::snapshot([['nodeId' => 11, 'name' => $name, 'visible' => false]], ['Wohnzimmer'], $findings, $zeit);
$vorher  = $stand('GRILLPLATS Plug', $befunde('own_devices_unsubscribed', 'blocker', ['GRILLPLATS Plug (Id 11)']), 1000);
$neu     = 'Reserve.Energie.Steckdose GRILLPLATS (#11)';
$danach  = ChangeTracker::carryOver($vorher, $stand($neu, $befunde('own_devices_unasked', 'notice', [$neu . ' (Id 11)']), 2000));
assertSame([], ChangeTracker::diff($vorher, $danach), 'Umbenannt und nicht gefragt: keine Meldung');
assertSame([$neu . ' (Id 11)'], $danach['findingDevices']['own_devices_unsubscribed'] ?? null, 'Das Urteil wandert mit, unter dem neuen Namen');

// Zwei Controller können dieselbe Knoten-Id vergeben; ohne gleichen Namen entscheidet sie dann nicht
$doppelt = ChangeTracker::carryOver($vorher, $stand($neu, $befunde('own_devices_unasked', 'notice', ['Fenster (Id 11)', 'Tür (Id 11)']), 2000));
assertTrue(isset($doppelt['findings']['own_devices_unasked']), 'Id doppelt vergeben: kein Urteil geraten');
