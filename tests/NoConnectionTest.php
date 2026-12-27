<?php

declare(strict_types=1);

require_once __DIR__ . '/harness.php';

require_once __DIR__ . '/../MatterDiagnose/libs/SymconInventory.php';
require_once __DIR__ . '/../MatterDiagnose/libs/DiagnosisEngine.php';
require_once __DIR__ . '/../MatterDiagnose/libs/ChangeTracker.php';

/**
 * Im Netz sichtbar, aber Symcon bekommt keine Verbindung (build 111).
 *
 * Slummi (t/142087/1235, Dump per PN t/145357, 27.12.2026): Ein Shelly Power Strip Gen4 (Id 7)
 * sagt sich mit IPv4 und IPv6 für Symcon an, das Abo steht seit Tagen auf „Verbinde...“, und
 * schalten lässt er sich nicht. Der Bericht nannte ihn nicht, denn bei sichtbaren Geräten
 * zählte das Abo nur, wenn sie erst auf Nachfrage beim Namen gefunden wurden, und
 * „Verbinde...“ galt immer als Übergang.
 *
 * Ein einzelner Lauf kann den Übergang nicht vom Hänger unterscheiden. Die Momentaufnahme
 * merkt sich deshalb, seit wann ein Gerät sichtbar und ohne Verbindung ist.
 *
 * Fixture: die Zeilen „_matter._tcp (7)“ und „Symcon Geräte“ aus dem Dump. Anonymisiert sind
 * die IPv6-Präfixe und die letzten drei Bytes jeder MAC und jedes Hostnamens.
 */
$zeilen = file(__DIR__ . '/fixtures/debug/slummi_2026-12-27.txt', FILE_IGNORE_NEW_LINES) ?: [];
assertSame(2, count($zeilen), 'Fixture: zwei Debug-Zeilen');

preg_match_all('/"([^"\s]+) ← ([^,]+), Host ([^,:]+):(\d+), ([^,"]*)/u', $zeilen[0], $found, PREG_SET_ORDER);
$ansagen = array_map(static fn(array $m): array => [
    'instance' => $m[1], 'source' => $m[2], 'host' => $m[3], 'port' => (int)$m[4], 'addresses' => explode(' ', $m[5]),
], $found);
preg_match_all('/"(.+?) \(Id (\d+)\) sichtbar=(ja|nein) schläft=(ja|nein|\?) Abo=([^"]*)"/u', $zeilen[1], $found, PREG_SET_ORDER);
$symcon = array_map(static fn(array $m): array => [
    'nodeId' => (int)$m[2], 'name' => $m[1], 'vendor' => '', 'product' => '', 'subscription' => $m[5], 'instanceId' => 0,
], $found);
assertSame(7, count($ansagen), 'Fixture: 7 Ansagen');
assertSame(4, count($symcon), 'Fixture: 4 Geräte in Symcon');

$fabric  = '34056B5EE3C9009E';
$geraete = array_map(static fn(array $d): array => ['sleepy' => false] + $d, SymconInventory::matchDevices($symcon, $ansagen, $fabric)['devices']);
$strip   = $fabric . '-0000000000000007';
assertSame([4, 7], array_values(array_column(array_filter($geraete, static fn(array $d): bool => $d['visible']), 'nodeId')), 'Fixture: Hue Bridge und eine Leiste sind sichtbar');

$seit = static fn(array $devices, array $vorher, int $jetzt, int $start = 0): ?array => method_exists(SymconInventory::class, 'noConnectionSince')
    ? SymconInventory::noConnectionSince($devices, $vorher, $jetzt, $start)
    : null;
$haengt = static fn(?int $since, int $jetzt): ?bool => method_exists(SymconInventory::class, 'connectionStuck')
    ? SymconInventory::connectionStuck($since, $jetzt)
    : null;
$mit = static fn(array $werte, int $node = 7): array => array_map(static fn(array $d): array => $d['nodeId'] === $node ? $werte + $d : $d, $geraete);

// --- Seit wann? ---
$t0 = 1798380000;
assertSame([$strip => $t0], $seit($geraete, [], $t0), 'Erster Lauf: nur die sichtbare Leiste ohne Verbindung, ab jetzt');
assertSame([$strip => $t0], $seit($geraete, [$strip => $t0], $t0 + 3600), 'Zweiter Lauf: der erste Zeitpunkt bleibt');
assertSame([], $seit($mit(['subscription' => 'OK!']), [$strip => $t0], $t0 + 3600), 'Abo OK: vergessen');
assertSame([], $seit($mit(['subscription' => 'Unbekannt']), [$strip => $t0], $t0 + 3600), 'Knoten ohne Instanz: kein Fall');
assertSame([$strip => $t0], $seit($mit(['subscription' => 'Nicht gefunden']), [$strip => $t0], $t0 + 3600), '„Nicht gefunden“ trotz Ansage zählt ebenso');
assertSame([], $seit($mit(['visible' => false]), [$strip => $t0], $t0 + 3600), 'Nicht sichtbar: vergessen, dafür gibt es andere Befunde');
assertSame([], $seit($mit(['foundByName' => 'fe80::1']), [$strip => $t0], $t0 + 3600), 'Nur auf Nachfrage gefunden: eigener Befund');
assertSame([], $seit($mit(['freshData' => true]), [$strip => $t0], $t0 + 3600), 'Frische Daten: die Verbindung steht');
assertSame([], $seit($mit(['sleepy' => true]), [$strip => $t0], $t0 + 3600), 'Ein schlafendes Gerät darf auf sich warten lassen');
assertSame([], $seit($mit(['sleepy' => null]), [$strip => $t0], $t0 + 3600), 'Ohne Schlafangabe kein Urteil');
assertSame([$strip => $t0 + 3600], $seit($geraete, [$strip => $t0], $t0 + 3600, $t0 + 3500), 'Neustart von Symcon dazwischen: die Zeit beginnt neu');
assertSame([$strip => $t0], $seit($geraete, [$strip => $t0 + 9999], $t0), 'Ein Zeitpunkt in der Zukunft zählt nicht');

assertSame(false, $haengt($t0, $t0), 'Erster Lauf: noch kein Hänger');
assertSame(false, $haengt($t0, $t0 + 899), 'Zwei Läufe kurz nacheinander: noch kein Hänger');
assertSame(true, $haengt($t0, $t0 + 900), 'Ab 15 Minuten ein Hänger');
assertSame(false, $haengt(null, $t0), 'Kein Zeitpunkt, kein Hänger');

// --- Der Befund ---
$befunde = static function (array $known) use ($ansagen, $fabric): array {
    $liste = [];
    foreach (DiagnosisEngine::evaluate([
        'ipv6Addresses' => ['fd00:0:1:0:24bb:1445:2b96:4cfd'], 'mdnsResponses' => true, 'mdnsProbeResponders' => 0,
        'borderRouters' => [], 'commissionableDevices' => [], 'threadPrefixes' => [], 'platform' => 'Windows',
        'controllerPresent' => true, 'devicesAmbiguous' => false, 'threadNetworks' => null, 'routeAssessment' => null,
        'operationalDevices' => $ansagen, 'knownDevices' => $known, 'ownFabricId' => $fabric,
    ]) as $befund) {
        $liste[$befund['id']] = $befund;
    }

    return $liste;
};
$erster = $befunde($mit(['noConnection' => false]));
assertTrue(!isset($erster['own_devices_no_connection']), 'Erster Lauf: kein Befund');

$zweiter = $befunde($mit(['noConnection' => true]));
$befund  = $zweiter['own_devices_no_connection'] ?? [];
assertSame('notice', $befund['severity'] ?? null, 'Der Befund erscheint, als Hinweis');
assertSame('1', $befund['params']['count'] ?? null, 'Er zählt ein Gerät');
assertSame('Verbinde...', $befund['params']['states'] ?? null, 'Er nennt den Zustand aus Symcon');
assertTrue(str_contains((string)($befund['params']['devices'] ?? ''), 'Shelly Power Strip Gen4 (Id 7)'), 'Er nennt das Gerät');
assertSame(['Shelly Power Strip Gen4 (Id 7)'], $befund['devices'] ?? null, 'Kurzform für die Momentaufnahme');
assertTrue(str_contains((string)($zweiter['own_devices_unsubscribed']['params']['devices'] ?? ''), '(Id 8)'), 'Die ausgeschaltete Leiste behält ihren eigenen Befund');

$alleSichtbar = array_values(array_filter($mit(['noConnection' => true]), static fn(array $d): bool => $d['visible']));
assertTrue(!isset($befunde($alleSichtbar)['own_devices_visible']), 'Kein „Alle gekoppelten Geräte melden sich“ daneben');

// --- Die Momentaufnahme trägt den Zeitpunkt ---
$merkt = (new ReflectionMethod(ChangeTracker::class, 'snapshot'))->getNumberOfParameters() >= 5;
assertTrue($merkt, 'Die Momentaufnahme nimmt die Zeitpunkte auf');
if ($merkt) {
    $alt = ChangeTracker::snapshot($geraete, [], [], $t0, [$strip => $t0]);
    $alt = json_decode(json_encode($alt, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR);
    assertSame([$strip => $t0], ChangeTracker::noConnectionSince($alt), 'Nach dem Speichern wieder lesbar');
    assertSame([], ChangeTracker::noConnectionSince(null), 'Ohne Vorlauf leer');
    unset($alt['noConnection']);
    assertSame([], ChangeTracker::noConnectionSince($alt), 'Stand von build 110 ohne das Feld: leer');

    $alt    = ChangeTracker::snapshot($geraete, [], [], $t0, [$strip => $t0]);
    $stumm  = ChangeTracker::snapshot($geraete, [], [['severity' => 'blocker', 'id' => 'mdns_silent', 'params' => []]], $t0 + 3600, []);
    assertSame([$strip => $t0], ChangeTracker::noConnectionSince(ChangeTracker::carryOver($alt, $stumm)), 'Ein stummer Lauf vergisst nichts');
}
