<?php

declare(strict_types=1);

require_once __DIR__ . '/DiagnosisEngine.php';
require_once __DIR__ . '/SymconInventory.php';
require_once __DIR__ . '/DeviceIdentity.php';
require_once __DIR__ . '/ThreadNetwork.php';
require_once __DIR__ . '/ForeignText.php';
require_once __DIR__ . '/MatterDiscovery.php';

/**
 * Geräteliste: verdichtet die Matter-Annoncen zu einem Inventar je physischem Gerät.
 *
 * Ein Gerät annonciert sich einmal je System (Fabric), dem es angehört — 37 Ansagen
 * auf dem nuc waren 13 Geräte (18.09.2026). Verbindendes Merkmal ist der Hostname
 * der Annonce. Je Gerät stehen die Eigenschaften, die im Alltag zählen: Anbindung
 * (Thread oder LAN/WLAN), Betriebsart (Batterie oder Netz), Zahl der Systeme und ob
 * Symcon dabei ist, über wen es annonciert wird, seine Adressen.
 *
 * Reine Funktionen — die Tests füttern sie mit den Strukturen aus MatterDiscovery
 * und SymconInventory.
 */
class DeviceInventory
{
    public const LINK_THREAD = 'thread';
    public const LINK_LAN    = 'lan';

    public const POWER_BATTERY = 'battery';
    public const POWER_MAINS   = 'mains';
    public const POWER_UNKNOWN = 'unknown';

    /** Quelle der Annonce ist das Gerät selbst (LAN-/WLAN-Gerät) */
    public const VIA_SELF = 'self';

    /**
     * @param array<int, array{instance: string, host: string, addresses: array<int, string>, source: string, sleepy?: bool|null}> $operational
     * @param array<int, array{name: string, source: string, addresses?: array<int, string>}> $borderRouters
     * @param array<int, array{nodeId: int, name: string, sleepy?: bool|null}> $known in Symcon gekoppelte Geräte
     * @param array<int, string> $ownFabrics Compressed Fabric IDs der eigenen Controller
     * @param array<int, array{host: string, addresses: array<int, string>, vendor: string, model: string}> $identities aus DeviceIdentity::fromResponses
     * @return array<int, array{host: string, name: string, nodeId: int|null, vendor: string, model: string, link: string, power: string, fabrics: int, fabricIds: array<int, string>, symcon: bool, via: string, bridgedBy: string, controller: string|null, addresses: array<int, string>}>
     */
    public static function build(array $operational, array $borderRouters, array $known, array $ownFabrics, array $identities = []): array
    {
        $fabrics = array_map('strtoupper', $ownFabrics);
        $byNode  = [];
        foreach ($known as $device) {
            $byNode[SymconInventory::nodeHex((int)$device['nodeId'])] = $device;
        }
        $routerBySource = [];
        // Beschriftet wie im Befund „Thread Border Router gefunden": Name mit Hersteller,
        // sonst sagt „Wohnzimmer" nicht, welches Gerät gemeint ist (Burkhard, 18.09.2026).
        foreach ($borderRouters as $router) {
            $routerBySource[$router['source']] = ThreadNetwork::routerLabel((string)$router['name'], $router['txt']['vn'] ?? null);
        }

        $devices = [];
        foreach ($operational as $announcement) {
            $parsed = SymconInventory::parseOperationalName((string)$announcement['instance']);
            if ($parsed === null || $parsed['reserved']) {
                continue;
            }
            // Ein Eintrag je Knoten (Host plus Port, build 70): Die DIRIGERA trägt auf 5541
            // ihren Controller neben der Bridge — zusammengefasst stand sie in fünf Systemen.
            $host = strtolower(trim((string)$announcement['host']));
            $key  = SymconInventory::nodeKey($announcement);
            $key  = $key !== '' ? $key : strtolower((string)$announcement['instance']);
            if (!isset($devices[$key])) {
                $devices[$key] = [
                    'host'      => $host !== '' ? (string)$announcement['host'] : '',
                    'name'      => '',
                    'nodeId'    => null,
                    'vendor'    => '',
                    'model'     => '',
                    'link'      => self::LINK_THREAD,
                    'power'     => self::POWER_UNKNOWN,
                    'fabrics'   => 0,
                    'fabricIds' => [],
                    'symcon'    => false,
                    'via'       => '',
                    'bridgedBy' => '',
                    'controller' => $announcement['controller'] ?? null,
                    'addresses' => [],
                    '_fabrics'  => [],
                    '_sleepy'   => [],
                    '_verdict'  => null,
                    '_battery'  => false,
                    '_product'  => '',
                ];
            }
            $entry = &$devices[$key];
            $entry['_fabrics'][$parsed['fabric']] = true;
            $entry['_sleepy'][]                   = $announcement['sleepy'] ?? null;
            foreach ($announcement['addresses'] as $address) {
                if (!in_array($address, $entry['addresses'], true)) {
                    $entry['addresses'][] = $address;
                }
                if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                    $entry['link'] = self::LINK_LAN;
                }
            }
            if ($entry['via'] === '') {
                $source = (string)$announcement['source'];
                if (isset($routerBySource[$source])) {
                    $entry['via'] = $routerBySource[$source];
                } elseif (in_array($source, $announcement['addresses'], true)) {
                    $entry['via'] = self::VIA_SELF;
                    // Wer selbst antwortet, hängt im LAN/WLAN — ein Thread-Gerät kann das nie,
                    // seine Einträge sagt ein Border Router an. Gilt auch ohne IPv4: Alexandros
                    // Govee-Stehlampe (Matter über WLAN, nur IPv6) stand als „Thread" da
                    // (Forum t/144417/53, build 69).
                    $entry['link'] = self::LINK_LAN;
                } else {
                    $entry['via'] = $source;
                }
            }
            if (in_array($parsed['fabric'], $fabrics, true)) {
                $entry['symcon'] = true;
                $knownDevice     = $byNode[$parsed['node']] ?? null;
                if ($knownDevice !== null) {
                    $entry['name']     = (string)($knownDevice['objectName'] ?? $knownDevice['name']);
                    $entry['nodeId']   = (int)$knownDevice['nodeId'];
                    $entry['vendor']   = trim((string)($knownDevice['vendor'] ?? ''));
                    $entry['_product'] = trim((string)($knownDevice['product'] ?? ''));
                    // Symcons Urteil (ICD-Kennzeichnung, Batteriewerte) schlägt die Annonce
                    if (($knownDevice['sleepy'] ?? null) !== null) {
                        $entry['_verdict'] = (bool)$knownDevice['sleepy'];
                    }
                    $entry['_battery'] = ($knownDevice['batteryVariables'] ?? false) === true;
                }
            }
            unset($entry);
        }

        $lan  = MatterDiscovery::lanAddresses($operational, $identities, $borderRouters);
        $rows = [];
        foreach ($devices as $entry) {
            // Ohne Host fehlt der Schlüssel, der die Ansagen eines Geräts zusammenführt: Bei
            // Loerdy stand so jeder Fenstergriff dreimal als „?“ da (build 82). Eine Zeile
            // bekommt nur, wen Symcon beim Namen kennt; die übrigen zählt operational_found.
            if ($entry['host'] === '' && $entry['name'] === '') {
                continue;
            }
            // Die IPv4 eines Geräts kann in einer anderen Ansage oder im Identitätsdienst
            // stehen (Loerdys Shelly kam über einen Spiegel nur mit IPv6, build 82)
            if ($entry['link'] === self::LINK_THREAD && MatterDiscovery::onLan($entry['addresses'], $lan)) {
                $entry['link'] = self::LINK_LAN;
            }
            $sleepy = array_filter($entry['_sleepy'], static fn(?bool $value): bool => $value !== null);
            if ($entry['_verdict'] !== null) {
                $sleepy = [$entry['_verdict']];
            }
            // Führt Symcon Batteriewerte, läuft das Gerät auf Batterie, auch wenn es nie schläft
            // (Türschloss U200 Lite, Forum t/144417/78, build 107). Nicht im LAN: Eine Bridge wie
            // die DIRIGERA trägt die Batteriewerte ihrer gebrückten Geräte und hängt selbst am Strom.
            if (($entry['_battery'] && $entry['link'] === self::LINK_THREAD) || in_array(true, $sleepy, true)) {
                $entry['power'] = self::POWER_BATTERY;
            } elseif ($sleepy !== []) {
                $entry['power'] = self::POWER_MAINS;
            }
            // LAN-/WLAN-Geräte hängen praktisch immer am Strom; die Annonce sagt dazu nichts.
            if ($entry['link'] === self::LINK_LAN && $entry['power'] === self::POWER_UNKNOWN) {
                $entry['power'] = self::POWER_MAINS;
            }
            $entry['fabricIds'] = array_keys($entry['_fabrics']);
            sort($entry['fabricIds'], SORT_STRING);
            $entry['fabrics'] = count($entry['fabricIds']);
            if ($entry['name'] === '') {
                $entry['name'] = ForeignText::clean(self::hostLabel($entry['host'])); // fremder Text
            }
            // Hersteller: Symcon weiß es bei eigenen Geräten; sonst ein anderer Dienst desselben
            // Geräts oder die MAC-Adresse im Hostnamen. Der Produktname ist meist schon der Name.
            if ($entry['vendor'] !== '') {
                $entry['model'] = strcasecmp($entry['_product'], $entry['name']) === 0 ? '' : $entry['_product'];
            } else {
                $identity        = DeviceIdentity::identify($entry['host'], $entry['addresses'], $identities);
                $entry['vendor'] = $identity['vendor'];
                $entry['model']  = $identity['model'];
            }
            // Wie in der Annonce: eine Quelle, die selbst ein Border Router ist, steht als Name da.
            if ($entry['via'] === self::VIA_SELF && $entry['host'] !== '' && isset($routerBySource[$entry['host']])) {
                $entry['via'] = $routerBySource[$entry['host']];
            }
            usort($entry['addresses'], static fn(string $a, string $b): int => self::addressRank($a) <=> self::addressRank($b));
            unset($entry['_fabrics'], $entry['_sleepy'], $entry['_verdict'], $entry['_battery'], $entry['_product']);
            $rows[] = $entry;
        }

        $rows = self::markBridged($rows);

        // Eigene Geräte zuerst, dann nach Namen — die Liste soll mit dem Bekannten beginnen.
        usort($rows, static fn(array $a, array $b): int => [$a['symcon'] ? 0 : 1, strtolower($a['name'])] <=> [$b['symcon'] ? 0 : 1, strtolower($b['name'])]);

        return $rows;
    }

    /**
     * Gebrückte Geräte kenntlich machen (Rainers Aqara Hub M3, 18.09.2026): Ein Hub, der
     * Fremdprotokolle nach Matter übersetzt, meldet jedes gebrückte Gerät unter eigenem
     * Namen — aber mit seiner eigenen Adresse. In der Liste stand es deshalb als anonyme
     * Nummer ohne Hersteller neben dem Hub, und niemand konnte sehen, dass beide dasselbe
     * Kästchen sind.
     *
     * Zwei Geräte mit derselben Adresse sind physisch eines. Wer davon der Träger ist,
     * wird nicht geraten: Entweder trägt einer die MAC der Adresse im Hostnamen, oder
     * genau einer der Gruppe ist in Symcon gekoppelt. Sonst bleibt die Gruppe unberührt —
     * eine falsche Richtung wäre schlimmer als gar keine Angabe.
     *
     * @param array<int, array<string, mixed>> $rows
     * @return array<int, array<string, mixed>>
     */
    public static function markBridged(array $rows): array
    {
        $byAddress = [];
        foreach ($rows as $index => $row) {
            // Ein Controller teilt die Adresse seines Geräts (DIRIGERA), ist aber nicht gebrückt
            if (($row['controller'] ?? null) !== null) {
                continue;
            }
            foreach ($row['addresses'] as $address) {
                $key = strtolower(trim((string)$address));
                if ($key !== '' && !in_array($index, $byAddress[$key] ?? [], true)) {
                    $byAddress[$key][] = $index;
                }
            }
        }

        foreach ($byAddress as $address => $indexes) {
            if (count($indexes) < 2) {
                continue;
            }
            $carrier = self::carrierIndex($rows, $indexes, (string)$address);
            if ($carrier === null) {
                continue;
            }
            foreach ($indexes as $index) {
                if ($index === $carrier || $rows[$index]['bridgedBy'] !== '') {
                    continue;
                }
                $rows[$index]['bridgedBy'] = (string)$rows[$carrier]['name'];
                if ($rows[$index]['vendor'] === '') {
                    $rows[$index]['vendor'] = (string)$rows[$carrier]['vendor'];
                }
            }
        }

        return $rows;
    }

    /**
     * Der Träger einer Adressgruppe — mit Beleg oder gar nicht (siehe markBridged).
     *
     * @param array<int, array<string, mixed>> $rows
     * @param array<int, int> $indexes
     */
    private static function carrierIndex(array $rows, array $indexes, string $address): ?int
    {
        $mac = DeviceIdentity::macFromAddress($address);
        if ($mac !== null) {
            foreach ($indexes as $index) {
                if (stripos(self::hostLabel((string)$rows[$index]['host']), $mac) !== false) {
                    return $index;
                }
            }
        }

        $known = array_values(array_filter($indexes, static fn(int $index): bool => $rows[$index]['nodeId'] !== null));

        return count($known) === 1 ? $known[0] : null;
    }

    /**
     * Die Spalten „ein System je Spalte": zuerst die eigenen Fabrics (auch ohne Gerät —
     * ein leerer Symcon-Spalte ist eine Aussage), dann die fremden nach Zahl ihrer
     * Geräte, beschriftet A, B, C … Fremde Systeme haben aus der Annonce keinen Namen;
     * was der Anwender in $names eingetragen hat (Kennung => Name), steht statt des
     * Buchstabens. Den Buchstaben behält jedes System trotzdem (Feld letter) — rückten
     * die übrigen auf, hieße das gerade benannte „C" im nächsten Lauf plötzlich „A".
     *
     * @param array<int, array{fabricIds: array<int, string>}> $rows aus build()
     * @param array<int, string> $ownFabrics
     * @param array<string, string> $names Compressed Fabric ID => Name (Anwender)
     * @return array<int, array{id: string, label: string, letter: string, own: bool, named: bool, count: int}>
     */
    public static function fabricColumns(array $rows, array $ownFabrics, array $names = []): array
    {
        $own    = array_values(array_unique(array_map('strtoupper', $ownFabrics)));
        $counts = [];
        foreach ($rows as $row) {
            // Gezählt werden Geräte — der Controller eines Systems ist keins
            if (($row['controller'] ?? null) !== null) {
                continue;
            }
            foreach ($row['fabricIds'] as $fabric) {
                $counts[$fabric] = ($counts[$fabric] ?? 0) + 1;
            }
        }

        $columns = [];
        foreach ($own as $index => $fabric) {
            $columns[] = [
                'id'    => $fabric,
                'label'  => count($own) > 1 ? 'Symcon ' . ($index + 1) : 'Symcon',
                'letter' => '',
                'own'    => true,
                'named'  => false,
                'count' => $counts[$fabric] ?? 0,
            ];
        }

        $foreign = array_diff_key($counts, array_flip($own));
        uksort($foreign, static fn(string $a, string $b): int => [$foreign[$b], $a] <=> [$foreign[$a], $b]);
        $index = 0;
        foreach ($foreign as $fabric => $count) {
            $letter    = self::columnLetter($index++);
            $columns[] = [
                'id'     => (string)$fabric,
                'label'  => $letter,
                'letter' => $letter,
                'own'    => false,
                'named'  => false,
                'count'  => $count,
            ];
        }

        return self::withNames($columns, $names);
    }

    /**
     * Setzt die Namen der Anwender in die Spalten fremder Systeme ein, ohne Namen steht
     * der Buchstabe. Das Formular ruft das mit den Spalten des letzten Laufs erneut auf:
     * Ein Name, der erst nach dem Lauf eingetragen wurde, gilt sonst erst im nächsten
     * (Burkhard 23.10.2026).
     *
     * @param array<int, array{id: string, label: string, letter: string, own: bool, named: bool, count: int}> $columns
     * @param array<string, string> $names Compressed Fabric ID => Name (Anwender)
     * @return array<int, array{id: string, label: string, letter: string, own: bool, named: bool, count: int}>
     */
    public static function withNames(array $columns, array $names): array
    {
        $named = [];
        foreach ($names as $fabric => $name) {
            if (trim((string)$name) !== '') {
                $named[strtoupper(trim((string)$fabric))] = trim((string)$name);
            }
        }
        foreach ($columns as $index => $column) {
            if ($column['own'] || ($column['letter'] ?? '') === '') {
                continue;
            }
            $name                     = $named[strtoupper($column['id'])] ?? null;
            $columns[$index]['label'] = $name ?? $column['letter'];
            $columns[$index]['named'] = $name !== null;
        }

        return $columns;
    }

    /**
     * Setzt Klarnamen aus den Reverse-Einträgen des Routers ein — nur bei Geräten, die
     * Symcon nicht kennt, denn dort steht schon der Symcon-Name. Der Domänenteil fällt
     * weg ("EchoDot-Kueche.fritz.box" → "EchoDot-Kueche"), und ein Name, der nur die
     * Matter-Kennung wiederholt, zählt nicht als Gewinn.
     *
     * @param array<int, array<string, mixed>> $rows
     * @param array<string, string> $namen Adresse => Reverse-Eintrag
     * @return array<int, array<string, mixed>>
     */
    public static function applyReverseNames(array $rows, array $namen): array
    {
        $namen = array_change_key_case($namen, CASE_LOWER);
        foreach ($rows as $index => $row) {
            if (($row['nodeId'] ?? null) !== null) {
                continue;
            }
            foreach ($row['addresses'] as $address) {
                $eintrag = $namen[strtolower((string)$address)] ?? null;
                $name    = $eintrag === null ? null : self::reverseLabel((string)$eintrag, (string)$row['host']);
                if ($name !== null) {
                    $rows[$index]['name'] = $name;
                    break;
                }
            }
        }

        return $rows;
    }

    /** "EchoDot-Kueche.fritz.box" → "EchoDot-Kueche"; null, wenn das nichts Neues sagt. */
    public static function reverseLabel(string $eintrag, string $host): ?string
    {
        // Erst auf eine Adresse prüfen: „192.168.178.69" zerfiele sonst zu „192"
        $eintrag = trim($eintrag, '. ');
        if ($eintrag === '' || filter_var($eintrag, FILTER_VALIDATE_IP) !== false) {
            return null;
        }
        $name = ForeignText::clean(explode('.', $eintrag)[0] ?? ''); // Name aus dem Router: fremder Text
        if ($name === '') {
            return null;
        }
        $vergleich = self::hostLabel($host);

        return strcasecmp($name, $vergleich) === 0 ? null : $name;
    }

    /**
     * Wie ein System überall heißt: „Apple Home (A)", solange es benannt ist, sonst der
     * Buchstabe allein. Eine Stelle für Spaltenkopf und Legende — vorher trug die Spalte
     * nur den Namen und die Legende Name plus Buchstabe (Burkhard, 18.09.2026: „die
     * Anzeige der Systeme ist nicht einheitlich").
     *
     * @param array{label: string, letter: string, named: bool} $column
     */
    public static function columnTitle(array $column): string
    {
        return $column['named'] && $column['letter'] !== ''
            ? sprintf('%s (%s)', $column['label'], $column['letter'])
            : $column['label'];
    }

    /**
     * Beschriftung in der Auswahlliste der Benennung: Buchstabe, Kennung, Gerätezahl —
     * ohne den Namen, denn der steht in der Spalte daneben und stand sonst zweimal
     * nebeneinander.
     *
     * @param array{id: string, label: string, letter: string, named: bool, count: int} $column
     */
    public static function columnChoice(array $column): string
    {
        $letter = $column['letter'] !== '' ? $column['letter'] : $column['label'];

        return sprintf('%s: %s (%d)', $letter, $column['id'], $column['count']);
    }

    /** 0 → A … 25 → Z, 26 → AA — mehr als 26 fremde Systeme wären ein eigener Befund. */
    private static function columnLetter(int $index): string
    {
        $label = '';
        do {
            $label = chr(65 + $index % 26) . $label;
            $index = intdiv($index, 26) - 1;
        } while ($index >= 0);

        return $label;
    }

    /** „IKEA of Sweden MYGGBETT door/window sensor", aber „Shelly Plug S Gen3" ohne doppeltes „Shelly". */
    public static function vendorLabel(string $vendor, string $model): string
    {
        return $vendor !== '' && stripos($model . ' ', $vendor . ' ') === 0 ? $model : trim($vendor . ' ' . $model);
    }

    /** "CA1ACE989841CBEB.local" → "CA1ACE989841CBEB"; ohne Host der Hinweis, dass nichts aufgelöst wurde. */
    private static function hostLabel(string $host): string
    {
        if ($host === '') {
            return '?';
        }
        $label = preg_replace('/\.local\.?$/i', '', $host) ?? $host;

        return $label === '' ? $host : $label;
    }

    /** ULA (Thread-Adressen) zuerst, dann GUA, dann Link-Local, IPv4 zuletzt. */
    private static function addressRank(string $address): int
    {
        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return 3;
        }
        if (stripos($address, 'fe80:') === 0) {
            return 2;
        }
        if (DiagnosisEngine::isUla($address)) {
            return 0;
        }

        return 1;
    }
}
