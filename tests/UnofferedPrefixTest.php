<?php

declare(strict_types=1);

require_once __DIR__ . '/harness.php';

require_once __DIR__ . '/../MatterDiagnose/libs/ForeignText.php';
require_once __DIR__ . '/../MatterDiagnose/libs/OsAdapter.php';
require_once __DIR__ . '/../MatterDiagnose/libs/RouteTable.php';
require_once __DIR__ . '/../MatterDiagnose/libs/DiagnosisEngine.php';
require_once __DIR__ . '/../MatterDiagnose/libs/MatterDiscovery.php';
require_once __DIR__ . '/../MatterDiagnose/libs/MdnsCodec.php';
require_once __DIR__ . '/../MatterDiagnose/libs/ThreadNetwork.php';

/**
 * Ein Adressbereich, den kein Border Router anbietet, ist kein unerreichbares Thread-Netz.
 *
 * reblade (t/144417/82–86, Dump in #84 vom 05.12.2026, SymBox): Neun Aqara-Hubs bilden ein
 * Thread-Netz, 46 Thread-Geräte liegen in `fd1a:51a9:56c3:1::` und werden vom Camera Hub
 * G5 Pro 192.168.2.191 angesagt. Eine einzige Steckdose (Aqara Wall Outlet H2 UK, Id 100)
 * sagt der G5 Pro 192.168.2.171 an, mit einer Adresse aus `fd5a:c1ae:6f8:1::`. Die SymBox
 * hatte für `fd1a…` neun Routen gelernt, auch vom .171, für `fd5a…` keine. Der Bericht
 * meldete rot „Thread-Funknetz fd5a:c1ae:6f8:1:: ist NICHT erreichbar“ samt Routenbefehl
 * über den .171, der Ping dorthin (0 von 5) kostete 6 s, und für das eigentliche Netz blieb
 * keine Zeit. Die Steckdose ließ sich aus Symcon schalten.
 *
 * Nimmt der Rechner die Routenansagen des vorgeschlagenen Gateways nachweislich an (eine
 * von ihm gelernte Route zu einem anderen /64) und fehlt die Route zu diesem Bereich, dann
 * bietet der Border Router ihn nicht an. Ein Routenbefehl über ihn führt zu nichts.
 *
 * Fixture: fünf Zeilen aus seinem Debug, unverändert (Routentabelle, Eigene Adressen,
 * Border Router, _matter._tcp, Thread-Präfixe).
 */

$sections = [];
foreach (file(__DIR__ . '/fixtures/debug/reblade_2026-12-05.txt', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
    $parts = explode(' | ', $line, 3);
    if (count($parts) === 3) {
        $sections[trim($parts[1])] = str_replace(['<LF>', '<HT>'], ["\n", "\t"], $parts[2]);
    }
}
assertSame(['Routentabelle', 'Eigene Adressen', 'Border Router', '_matter._tcp (164)', 'Thread-Präfixe'], array_keys($sections), 'Fixture: fünf Debug-Zeilen');

$entries = static function (string $text): array {
    preg_match_all('/"([^"]+?) ← ([^,]+), Host ([^,]+), ([^,"]*)/u', $text, $found, PREG_SET_ORDER);

    return array_map(static function (array $match): array {
        [$host, $port] = array_pad(explode(':', $match[3], 2), 2, '');

        return [
            'instance'  => $match[1],
            'name'      => $match[1],
            'source'    => $match[2],
            'host'      => $host,
            'port'      => (int)$port,
            'addresses' => $match[4] === 'keine Adresse' ? [] : explode(' ', $match[4]),
            'txt'       => [],
        ];
    }, $found);
};
$borderRouters = $entries($sections['Border Router'] ?? '');
$devices       = $entries($sections['_matter._tcp (164)'] ?? '');
$ownAddresses  = json_decode($sections['Eigene Adressen'] ?? '[]', true, 8, JSON_THROW_ON_ERROR);
$debugPrefixes = json_decode($sections['Thread-Präfixe'] ?? '{}', true, 8, JSON_THROW_ON_ERROR);
$routes        = RouteTable::parse(OsAdapter::PLATFORM_LINUX, $sections['Routentabelle'] ?? '');

$unoffered = 'fd5a:c1ae:6f8:1::';
$used      = 'fd1a:51a9:56c3:1::';
$hub171    = 'fe80::56ef:44ff:fe78:a5ae';
$fritzbox  = 'fe80::9a9b:cbff:fec7:d1f3';

// --- Die Fixture zeigt den Fall ------------------------------------------------------
assertSame(9, count($borderRouters), 'Fixture: neun Border Router');
assertSame(164, count($devices), 'Fixture: 164 _matter-Ansagen');
$viaHub171 = array_values(array_filter($devices, static fn(array $d): bool => in_array('fd5a:c1ae:6f8:1:2d07:4fbf:2638:80c9', $d['addresses'], true)));
assertSame(3, count($viaHub171), 'Fixture: die Steckdose mit der fd5a-Adresse in drei Systemen');
assertSame(['192.168.2.171'], array_values(array_unique(array_column($viaHub171, 'source'))), 'Fixture: nur der G5 Pro .171 sagt sie an');
assertSame(['7ADAF5BD49F58D58.local'], array_values(array_unique(array_column($viaHub171, 'host'))), 'Fixture: ein Host');

$learnedToUsed = array_values(array_filter($routes, static fn(array $r): bool => $r['prefix'] === $used && $r['length'] === 64 && ($r['learned'] ?? false) === true));
assertSame(9, count($learnedToUsed), 'Fixture: neun gelernte Routen ins genutzte Thread-Präfix');
assertTrue(in_array($hub171, array_column($learnedToUsed, 'gateway'), true), 'Fixture: eine davon über den .171');
assertSame(true, RouteTable::hasRouteFor($routes, $used), 'Fixture: Route ins genutzte Präfix');
assertSame(false, RouteTable::hasRouteFor($routes, $unoffered), 'Fixture: keine Route nach fd5a');

// Dieselben Präfixe und Gateways, die sein Lauf ermittelt hat
$prefixes = DiagnosisEngine::threadPrefixes(
    MatterDiscovery::threadCandidateAddresses($devices, [], $borderRouters),
    $ownAddresses,
    MatterDiscovery::proxiedPrefixes($devices, $borderRouters)
);
$gateways = MatterDiscovery::prefixGateways($prefixes, $devices, $borderRouters);
assertSame(array_keys($debugPrefixes), array_keys($gateways), 'Fixture: dieselben zwei Thread-Präfixe wie im Lauf');
assertSame($debugPrefixes[$unoffered]['gateway'] ?? null, $gateways[$unoffered]['gateway'] ?? null, 'Fixture: Gateway für fd5a ist der .171');
assertSame($hub171, $gateways[$unoffered]['gateway'] ?? null, 'Fixture: Link-Local des .171');
assertSame(false, $debugPrefixes[$unoffered]['routeExists'] ?? null, 'Fixture: sein Lauf fand keine Route nach fd5a');
assertSame(false, $debugPrefixes[$unoffered]['reachable'] ?? null, 'Fixture: der Ping nach fd5a blieb ohne Antwort');
assertSame('budget', $debugPrefixes[$used]['pingReason'] ?? null, 'Fixture: für das genutzte Netz blieb keine Zeit');

// --- RouteTable::notOffered ------------------------------------------------------------
$notOffered = static fn(array $routes, string $prefix, ?string $gateway): ?bool => method_exists(RouteTable::class, 'notOffered')
    ? RouteTable::notOffered($routes, $prefix, $gateway)
    : null;

assertSame(true, $notOffered($routes, $unoffered, $gateways[$unoffered]['gateway'] ?? null), 'reblade: der .171 bietet fd5a nicht an');
assertSame(false, $notOffered($routes, $used, $gateways[$used]['gateway'] ?? null), 'reblade: das genutzte Präfix hat eine Route');
assertSame(true, $notOffered($routes, $unoffered, strtoupper($hub171) . '%eth0'), 'Gateway in anderer Schreibweise und mit Zone');
// Auch die FRITZ!Box sagt ein /64 an (das ULA des Heimnetzes), fd5a aber nicht
assertSame(true, $notOffered($routes, $unoffered, $fritzbox), 'Gateway mit gelernter /64-Route zu einem anderen Bereich');

// Gegenproben: ohne Beleg, dass die Ansagen dieses Gateways ankommen, bleibt es beim alten Urteil
$withoutHub171 = array_values(array_filter($routes, static fn(array $r): bool => ($r['gateway'] ?? null) !== $hub171));
assertSame(false, $notOffered($withoutHub171, $unoffered, $hub171), 'Keine gelernte Route über dieses Gateway: kein Urteil, auch wenn andere Border Router Routen liefern');
$manual = array_map(static fn(array $r): array => ['learned' => false] + $r, $routes);
assertSame(false, $notOffered($manual, $unoffered, $hub171), 'Von Hand gesetzte Routen belegen nichts');
$unmarked = array_map(static function (array $r): array {
    unset($r['learned']);

    return $r;
}, $routes);
assertSame(false, $notOffered($unmarked, $unoffered, $hub171), 'Routen ohne Angabe zur Herkunft belegen nichts');
assertSame(false, $notOffered([], $unoffered, $hub171), 'Leere Routentabelle (Windows ohne gelernte Routen): kein Urteil');
assertSame(false, $notOffered($routes, $unoffered, null), 'Ohne Gateway kein Urteil');
// Eine kürzere gelernte Route belegt nicht, dass der Rechner ein /64 angenommen hätte
$onlyShort = array_values(array_filter($routes, static fn(array $r): bool => ($r['gateway'] ?? null) !== $fritzbox || $r['length'] < 64));
assertTrue(count(array_filter($onlyShort, static fn(array $r): bool => ($r['gateway'] ?? null) === $fritzbox)) === 1, 'Fixture: über die FRITZ!Box bleibt nur das /56');
assertSame(false, $notOffered($onlyShort, $unoffered, $fritzbox), 'Nur eine kürzere gelernte Route über das Gateway: kein Urteil');

// --- Geurteilt wird über die Border Router, die den Bereich ansagen (build 110) -----------
// Review zu build 108 (12.12.2026): Ist die ansagende Quelle kein bekannter Border Router,
// nennt prefixGateways für den Routenbefehl ersatzweise den ersten. Das Urteil „nicht
// angeboten“ traf dann diesen unbeteiligten Router, und ein unerreichbares Thread-Netz fehlte
// im Bericht. Ohne notOfferedByAny gilt hier das Verhalten von build 108.
$judge = static fn(array $routes, string $prefix, array $info, array $omrPrefixes = []): bool => method_exists(RouteTable::class, 'notOfferedByAny')
    ? RouteTable::notOfferedByAny($routes, $prefix, $info['announcers'] ?? [], $omrPrefixes)
    : RouteTable::notOffered($routes, $prefix, $info['gateway']);
$sectionsOf = static function (string $file): array {
    $result = [];
    foreach (file(__DIR__ . '/fixtures/debug/' . $file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $parts = explode(' | ', $line, 3);
        if (count($parts) === 3) {
            $result[trim($parts[1])] = str_replace(['<LF>', '<HT>'], ["\n", "\t"], $parts[2]);
        }
    }

    return $result;
};

assertSame(true, $judge($routes, $unoffered, $gateways[$unoffered]), 'reblade: der einzige ansagende Border Router bietet fd5a nicht an');
assertSame(false, $judge($routes, $used, $gateways[$used]), 'reblade: das genutzte Präfix bleibt');
assertSame([$hub171], $gateways[$unoffered]['announcers'] ?? null, 'reblade: fd5a sagt nur der .171 an');

// Boui, 15.10.2026: Der SLZB-MR5U (.180) sagt Thread-Geräte an, seine eigene _meshcop-Ansage
// fehlt. Bekannt ist nur der HomePod (.148), der Geräte aus demselben Bereich ansagt.
$boui        = $sectionsOf('boui_survey_2026-10-15.txt');
$bouiRouters = $entries($boui['Border Router'] ?? '');
$bouiDevices = $entries($boui['_matter._tcp (124)'] ?? '');
$bouiPrefix  = 'fd8e:a0b0:66f8:1::';
$homePod     = 'fe80::4d2:7f82:9ca6:9396';
$bouiExample = [$bouiPrefix => 'fd8e:a0b0:66f8:1::1'];
$inBouiRange = array_values(array_filter($bouiDevices, static fn(array $d): bool => array_filter($d['addresses'], static fn(string $a): bool => DiagnosisEngine::prefix64($a) === $bouiPrefix) !== []));
$bouiSources = array_values(array_unique(array_column($inBouiRange, 'source')));
sort($bouiSources);
assertSame(['192.168.178.148', '192.168.178.180'], $bouiSources, 'Fixture Boui: zwei Quellen für den Bereich');
assertSame(['192.168.178.148'], array_column($bouiRouters, 'source'), 'Fixture Boui: nur der HomePod ist als Border Router bekannt');

// Angenommen ist nur die Routentabelle: eine gelernte Route über den HomePod in ein anderes /64
$otherNet = static fn(string $gateway): array => RouteTable::parse(OsAdapter::PLATFORM_LINUX, 'fd11:2222:3333:1::/64 via ' . $gateway . ' dev eth0 proto ra metric 1024 expires 1700sec');
$bouiInfo = MatterDiscovery::prefixGateways($bouiExample, $bouiDevices, $bouiRouters)[$bouiPrefix];
assertSame($homePod, $bouiInfo['gateway'], 'Boui: der Routenbefehl nennt weiter den bekannten Border Router');
assertSame(false, $judge($otherNet($homePod), $bouiPrefix, $bouiInfo), 'Boui: eine ansagende Quelle ist unbekannt, also kein Urteil');
$reversed = MatterDiscovery::prefixGateways($bouiExample, array_reverse($bouiDevices), $bouiRouters)[$bouiPrefix];
assertSame(false, $judge($otherNet($homePod), $bouiPrefix, $reversed), 'Boui: dasselbe bei umgekehrter Reihenfolge der Ansagen');
$onlyHomePod = array_values(array_filter($inBouiRange, static fn(array $d): bool => $d['source'] === '192.168.178.148'));
$bySlzb      = array_values(array_filter($inBouiRange, static fn(array $d): bool => $d['source'] === '192.168.178.180'));
assertSame(false, $judge($otherNet($homePod), $bouiPrefix, MatterDiscovery::prefixGateways($bouiExample, [...$onlyHomePod, ...$bySlzb], $bouiRouters)[$bouiPrefix]), 'Boui: auch wenn die bekannte Quelle zuerst steht');
assertSame(true, $judge($otherNet($homePod), $bouiPrefix, MatterDiscovery::prefixGateways($bouiExample, $onlyHomePod, $bouiRouters)[$bouiPrefix]), 'Gegenprobe: sagt nur der HomePod an, gilt das Urteil');

// Zwei bekannte Border Router sagen an, nur von einem kommen Routen an: kein Urteil
$slzb    = ['name' => 'SLZB', 'host' => 'slzb.local', 'addresses' => ['fe80::1234'], 'source' => '192.168.178.180'] + $bouiRouters[0];
$twoInfo = MatterDiscovery::prefixGateways($bouiExample, $bouiDevices, [...$bouiRouters, $slzb])[$bouiPrefix];
assertSame('fe80::1234', $twoInfo['gateway'], 'Gateway ist der Border Router der ersten Ansage');
assertSame(false, $judge($otherNet($homePod), $bouiPrefix, $twoInfo), 'Vom zweiten Border Router kam keine Route an: kein Urteil');
assertSame(false, $judge($otherNet('fe80::1234'), $bouiPrefix, $twoInfo), 'Vom ersten Border Router kam keine Route an: kein Urteil');
assertSame(true, $judge([...$otherNet($homePod), ...$otherNet('fe80::1234')], $bouiPrefix, $twoInfo), 'Beide liefern Routen, keiner diese: nicht angeboten');

// CrushedBonez, 10.11.2026: 12 Thread-Geräte, angesagt nur über eine fe80-Adresse, die zu
// keinem bekannten Border Router gehört (Border Router hier angenommen: Bouis HomePod).
$bonez       = $entries($sectionsOf('crushedbonez_rot_2026-11-10.txt')['_matter._tcp (21)'] ?? '');
$bonezPrefix = 'fde6:6c90:c57b:1::';
$bonezInfo   = MatterDiscovery::prefixGateways([$bonezPrefix => $bonezPrefix . '1'], $bonez, $bouiRouters)[$bonezPrefix];
assertSame($homePod, $bonezInfo['gateway'], 'CrushedBonez: Gateway nur ersatzweise');
assertSame(false, $judge($otherNet($homePod), $bonezPrefix, $bonezInfo), 'CrushedBonez: unbekannte Quelle, kein Urteil');

// --- Ein Bereich, den ein Border Router als sein Thread-Präfix nennt, ist angeboten --------
// Das OMR stammt aus der echten Ansage der DIRIGERA, die Routentabelle von der Testbox im
// selben LAN. Angenommen ist der Übergang nach einem Präfixwechsel: Die gelernten Routen
// führen noch in den alten Bereich, die neue fehlt.
$meshcop = [];
foreach (MdnsCodec::decodeMessage((string)file_get_contents(__DIR__ . '/fixtures/mdns/meshcop_dirigera.bin'))['records'] as $record) {
    if ($record['type'] === MdnsCodec::TYPE_TXT && str_contains($record['name'], '_meshcop')) {
        $meshcop = $record['txt'];
    }
}
$lanRouters  = [
    ['name' => 'DIRIGERA #666D', 'host' => 'gw2.local', 'addresses' => ['fe80::9d0e:6b3e:e991:9e09'], 'source' => '192.168.178.186', 'txt' => $meshcop],
    ['name' => 'Wohnzimmer', 'host' => 'Wohnzimmer-2.local', 'addresses' => ['fe80::8f7:24ce:93c4:8920'], 'source' => '192.168.178.63', 'txt' => []],
];
$omrPrefixes = array_merge(...array_column(ThreadNetwork::assess($lanRouters)['networks'], 'omrPrefixes'));
$omrPrefix   = 'fd89:6b7:bc55::';
assertSame([$omrPrefix], $omrPrefixes, 'Fixture: OMR der DIRIGERA');
$oldRoutes   = RouteTable::parse(OsAdapter::PLATFORM_LINUX, str_replace('fd89:6b7:bc55::/64', 'fd11:2222:3333:1::/64', (string)file_get_contents(__DIR__ . '/fixtures/os/route_linux_ip_testbox.txt')));
$omrInfo     = MatterDiscovery::prefixGateways([$omrPrefix => $omrPrefix . '1'], [[
    'instance' => 'X._matter._tcp.local', 'host' => 'X.local', 'addresses' => [$omrPrefix . '1'], 'source' => '192.168.178.63',
]], $lanRouters)[$omrPrefix];
assertSame(false, $judge($oldRoutes, $omrPrefix, $omrInfo, $omrPrefixes), 'Ein Border Router nennt den Bereich als OMR: kein „nicht angeboten“');
assertSame(false, $judge($oldRoutes, $omrPrefix, $omrInfo, ['FD89:06B7:BC55:0::']), 'OMR in anderer Schreibweise');
assertSame(true, $judge($oldRoutes, $omrPrefix, $omrInfo, ['fd11:2222:3333:1::']), 'Gegenprobe: ein anderes OMR ändert das Urteil nicht');

// --- Die Engine meldet den Bereich nicht ---------------------------------------------
$engineInput = static fn(array $threadPrefixes): array => [
    'ipv6Addresses'         => array_values(array_filter($ownAddresses, static fn(string $a): bool => str_contains($a, ':'))),
    'mdnsResponses'         => true,
    'mdnsProbeResponders'   => 0,
    'borderRouters'         => $borderRouters,
    'operationalDevices'    => $devices,
    'commissionableDevices' => [],
    'threadPrefixes'        => $threadPrefixes,
    'platform'              => OsAdapter::PLATFORM_LINUX,
    'controllerPresent'     => true,
    'ownFabricId'           => '439D5CA0A680605C',
    'knownDevices'          => [],
    'devicesAmbiguous'      => false,
    'threadNetworks'        => null,
    'routeAssessment'       => null,
];
$bySubject = static function (array $findings): array {
    $result = [];
    foreach ($findings as $finding) {
        if (isset($finding['subject'])) {
            $result[$finding['subject']][] = $finding['id'];
        }
    }

    return $result;
};

// So lief es bei ihm: ohne das Urteil über das Angebot ein roter Befund mit Routenbefehl
$asRun = $bySubject(DiagnosisEngine::evaluate($engineInput($debugPrefixes)));
assertSame(['thread_prefix_unreachable'], $asRun[$unoffered] ?? [], 'Ohne Urteil über das Angebot bleibt der rote Befund (Windows, keine gelernten Routen)');

$flagged             = $debugPrefixes;
$flagged[$unoffered] = ['unoffered' => true, 'reachable' => null, 'pingReason' => null] + $flagged[$unoffered];
$findings            = DiagnosisEngine::evaluate($engineInput($flagged));
$subjects            = $bySubject($findings);
assertSame([], $subjects[$unoffered] ?? [], 'Nicht angebotener Bereich: kein Befund dazu');
assertSame([], array_values(array_filter($findings, static fn(array $f): bool => $f['id'] === 'thread_prefix_unreachable')), 'Kein roter Befund');
assertTrue(!str_contains(json_encode($findings, JSON_THROW_ON_ERROR), 'route add ' . $unoffered), 'Kein Routenbefehl für den Bereich');
assertSame(['thread_prefix_untested_budget'], $subjects[$used] ?? [], 'Das genutzte Netz behält seinen Befund');

// --- module.php urteilt vor dem Ping und gibt das Urteil weiter --------------------------
$modulePhp = (string)file_get_contents(__DIR__ . '/../MatterDiagnose/module.php');
$judgement = strpos($modulePhp, "RouteTable::notOfferedByAny(\$routes, \$prefix, \$info['announcers'], \$omrPrefixes)");
$ping      = strpos($modulePhp, 'OsAdapter::pingCommand($platform, $address');
assertTrue($judgement !== false, 'module.php fragt RouteTable::notOfferedByAny mit den ansagenden Border Routern und ihren OMR');
assertTrue($judgement !== false && $ping !== false && $judgement < $ping, 'module.php urteilt vor dem Ping (die 6 s bleiben dem genutzten Netz)');
assertTrue(str_contains($modulePhp, "'unoffered'"), 'module.php gibt das Urteil an die Engine weiter');
