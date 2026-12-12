<?php

declare(strict_types=1);

require_once __DIR__ . '/MdnsCodec.php';
require_once __DIR__ . '/MdnsResponses.php';
require_once __DIR__ . '/DiagnosisEngine.php';
require_once __DIR__ . '/ThreadNetwork.php';
require_once __DIR__ . '/SymconInventory.php';
require_once __DIR__ . '/ForeignText.php';

/**
 * Verdichtet dekodierte mDNS-Antworten zu einem strukturierten Lagebild:
 * Border Router, betriebsbereite und koppelbereite Matter-Geräte samt
 * Hostnamen, Adressen und Quell-IP der Annonce.
 *
 * Reine Funktionen — die Tests füttern sie mit echten Paketmitschnitten.
 */
class MatterDiscovery
{
    public const SERVICE_MESHCOP        = '_meshcop._udp.local';
    public const SERVICE_MATTER         = '_matter._tcp.local';
    public const SERVICE_COMMISSIONABLE = '_matterc._udp.local';

    /** Controller-Selbstansage mit der Standard-Controller-ID des Matter-SDK (Home Assistant) */
    public const CONTROLLER_SDK_DEFAULT = 'sdk_default';
    /** Controller als zweiter Knoten eines Border Routers neben dessen Gerät (DIRIGERA) */
    public const CONTROLLER_SECOND_NODE = 'second_node';

    /**
     * Nachfragen je Runde und Zahl der Runden (build 83). Alexandros Apple TV sagte 150
     * Knoten an, rund 144 ohne SRV; mit 3 × 20 Fragen blieben 84 ohne Host, obwohl jede
     * Frage beantwortet wurde und Zeit übrig war. 3 × 60 deckt 150 SRV und die AAAA der
     * Hosts danach. Die Fragen einer Runde verteilt MdnsCodec::encodeQueries auf Pakete.
     */
    public const FOLLOW_UP_QUESTIONS = 60;
    public const FOLLOW_UP_ROUNDS    = 3;

    /** Node-ID 112233 — die Standard-Controller-ID des Matter-SDK, 16-stellig wie in der Ansage */
    private const SDK_DEFAULT_CONTROLLER_NODE = '000000000001B669';
    /** Matter-Standardport eines Geräts */
    private const DEFAULT_DEVICE_PORT = 5540;

    /**
     * @param array<int, array{from: string, message: array<string, mixed>}> $responses
     * @param array<int, string> $ownAddresses IPv4- und IPv6-Adressen des eigenen Hosts
     * @return array{
     *     borderRouters: array<int, array{instance: string, name: string, host: string, addresses: array<int, string>, source: string, txt: array<string, string>}>,
     *     operationalDevices: array<int, array{instance: string, host: string, port: int, addresses: array<int, string>, source: string, sleepy: bool|null}>,
     *     commissionableDevices: array<int, array{instance: string, host: string, port: int, addresses: array<int, string>, source: string, commissioningMode: int|null}>,
     *     missingRouterTxt: array<int, string>,
     *     missingSrv: array<int, string>,
     *     missingAddresses: array<int, string>,
     *     missingTxt: array<int, string>
     * }
     */
    public static function collect(array $responses, array $ownAddresses): array
    {
        // --- Rohdaten über alle Antworten hinweg einsammeln ---------------
        $ptr       = []; // dienst => [instanzname => quelle]
        $srv       = []; // instanzname => {target, port}
        $srvOrigin = []; // instanzname => {name, source} — für gezielt erfragte Einträge ohne PTR
        $txt       = []; // instanzname => array
        $addresses = []; // hostname => [adresse, ...]

        foreach ($responses as $response) {
            // „ip:port" oder „[ipv6]:port" (build 67) → nackte Adresse
            $source = MdnsResponses::address($response['from']);
            foreach ($response['message']['records'] as $record) {
                $name = $record['name'];
                // Alle Namen kleingeschrieben ablegen: mDNS-Namen sind case-insensitiv,
                // und Gerät und Advertising-Proxy schreiben denselben Instanznamen nicht
                // zwingend gleich.
                switch ($record['type']) {
                    case MdnsCodec::TYPE_PTR:
                        // Auch das Ziel kleingeschrieben als Schlüssel — die erste Schreibweise bleibt für die Anzeige
                        $ptr[strtolower($name)][strtolower($record['target'])] ??= ['instance' => $record['target'], 'source' => $source];
                        break;
                    case MdnsCodec::TYPE_SRV:
                        $srv[strtolower($name)] ??= ['target' => $record['target'], 'port' => $record['port']];
                        $srvOrigin[strtolower($name)] ??= ['name' => (string)$name, 'source' => $source];
                        break;
                    case MdnsCodec::TYPE_TXT:
                        $txt[strtolower($name)] ??= $record['txt'];
                        break;
                    case MdnsCodec::TYPE_A:
                    case MdnsCodec::TYPE_AAAA:
                        $addresses[strtolower($name)][] = $record['address'];
                        break;
                }
            }
        }
        foreach ($addresses as $host => $list) {
            $addresses[$host] = array_values(array_unique($list));
        }

        // --- Dienste zu Objekten auflösen ---------------------------------
        $missingSrv       = [];
        $missingAddresses = [];

        $resolve = static function (string $service, bool $skipOwn = false) use (
            $ptr,
            $srv,
            $srvOrigin,
            $addresses,
            $ownAddresses,
            &$missingSrv,
            &$missingAddresses
        ): array {
            // Eine gezielt gestellte Frage nach einem Betriebsnamen beantwortet der
            // Responder mit SRV — ohne PTR, denn durchsucht wurde kein Dienst, benannt
            // war ein Eintrag. Diese Antwort zählt genauso als Annonce; ohne sie fiele
            // ausgerechnet das unter den Tisch, was einen Fehlalarm ausräumt
            // (20.09.2026 am nuc: Der Apple TV beantwortet die Direktfrage nach zwei
            // Thread-Knoten mit zwei SRV und zwei AAAA — und keinem einzigen PTR).
            $announced = $ptr[strtolower($service)] ?? [];
            $suffix    = '.' . strtolower($service);
            foreach ($srv as $instanceKey => $unused) {
                if (!str_ends_with($instanceKey, $suffix) || isset($announced[$instanceKey])) {
                    continue;
                }
                $announced[$instanceKey] = [
                    'instance' => $srvOrigin[$instanceKey]['name'] ?? $instanceKey,
                    'source'   => $srvOrigin[$instanceKey]['source'] ?? '',
                ];
            }

            $result = [];
            foreach ($announced as $instanceKey => $announcement) {
                if ($skipOwn && self::isOwnAddress($announcement['source'], $ownAddresses)) {
                    continue;
                }
                $instance = $announcement['instance'];
                $entry    = [
                    'instance'  => $instance,
                    'host'      => '',
                    'port'      => 0,
                    'addresses' => [],
                    'source'    => $announcement['source'],
                ];
                if (isset($srv[$instanceKey])) {
                    $entry['host'] = $srv[$instanceKey]['target'];
                    $entry['port'] = $srv[$instanceKey]['port'];
                    $hostKey       = strtolower($entry['host']);
                    if (isset($addresses[$hostKey])) {
                        $entry['addresses'] = $addresses[$hostKey];
                    }
                    // Ohne IPv6-Adresse gilt der Host als unaufgelöst — auch wenn ein
                    // A-Record da ist. Der Apple TV beantwortet die kombinierte Abfrage
                    // nur mit seiner IPv4 (Mitschnitt 08.09.2026); für Thread-Route und
                    // Border-Router-Abgleich zählt aber allein die Link-Local.
                    if (!self::hasIpv6($entry['addresses'])) {
                        $missingAddresses[] = $entry['host'];
                    }
                } else {
                    $missingSrv[] = $instance;
                }
                $result[] = $entry;
            }

            return $result;
        };

        // Ohne die _meshcop-TXT-Angaben (Netzname, Extended PAN ID, Thread-Version) gehört
        // ein Border Router zu keinem Thread-Netz und fällt aus der Netzbewertung heraus —
        // Loerdys Apple TV stand deshalb unter „gefunden", aber in keinem Netz
        // (Forum t/144417). Solche Router werden gezielt nachgefragt.
        $borderRoutersRaw = $resolve(self::SERVICE_MESHCOP);
        $borderRouters    = [];
        $missingRouterTxt = [];
        foreach ($borderRoutersRaw as $br) {
            $routerTxt       = $txt[strtolower($br['instance'])] ?? [];
            $borderRouters[] = [
                'instance'  => $br['instance'],
                'name'      => ForeignText::clean(explode('.', $br['instance'])[0]), // fremder Text
                // Schlüssel der Momentaufnahme: bereinigt, aber ungekürzt — sonst meldete die
                // Kürzung lange Namen als verschwunden und neu, und zwei mit gleichem Anfang
                // verschmölzen (Code-Review build 77)
                'key'       => ForeignText::clean(explode('.', $br['instance'])[0], PHP_INT_MAX),
                'host'      => $br['host'],
                'addresses' => $br['addresses'],
                'source'    => $br['source'],
                'txt'       => $routerTxt,
            ];
            if ($routerTxt === []) {
                $missingRouterTxt[] = $br['instance'];
            }
        }

        // Annoncen des eigenen Hosts sind keine Geräte: Unter Linux annonciert Symcon
        // einen Dummy-Record für seine eigene Fabric (…-FFFFFFEFFFFFFFFF), und die
        // Antwort kommt per Multicast-Loopback zurück.
        // Schläft das Gerät? Der Schlüssel ICD sagt es ausdrücklich; sonst das Session Idle
        // Interval SII: Ein Batteriegerät meldet sich selten und nennt ein langes Intervall
        // (KLIPPBOK 15800 ms, MYGGBETT 17000 ms), ein Gerät am Strom ein kurzes (GRILLPLATS
        // 2000 ms, andere 500 ms) — alles echte Werte vom 18.09.2026. Das bloße Vorhandensein
        // von SII/SAI taugt nicht: Auch die GRILLPLATS am Strom trägt beide. Ohne TXT bleibt
        // es unbekannt, damit ein vermisstes Gerät später richtig eingeordnet wird.
        $operationalDevices    = array_map(
            static function (array $device) use ($txt): array {
                $record           = $txt[strtolower($device['instance'])] ?? null;
                $device['sleepy'] = $record === null ? null : self::sleepyFromTxt($record);

                return $device;
            },
            $resolve(self::SERVICE_MATTER, true)
        );
        $commissionableDevices = $resolve(self::SERVICE_COMMISSIONABLE);

        // Ob das Kopplungsfenster wirklich offen ist, steht im TXT-Schlüssel CM
        // (0 = nicht im Kopplungsmodus, 1 = Fenster offen, 2 = per Administrator
        // geöffnet). Shelly annonciert _matterc nach jedem Boot ~15 Minuten lang
        // mit CM=0 (Extended Discovery) — ohne diesen Blick zählte das als
        // "koppelbereit" (Lehrgeld 08.09.2026). Fehlt das TXT, bleibt der Modus
        // unbekannt (null) und wird gezielt nachgefragt. Ein vorhandenes TXT ohne
        // brauchbaren CM-Wert bleibt ebenfalls unbekannt — aber ohne Nachfrage.
        $missingTxt = [];
        foreach ($commissionableDevices as &$device) {
            $record = $txt[strtolower($device['instance'])] ?? null;
            if ($record === null) {
                $missingTxt[]                = $device['instance'];
                $device['commissioningMode'] = null;
                continue;
            }
            $raw                         = array_change_key_case($record, CASE_UPPER)['CM'] ?? null;
            $device['commissioningMode'] = ($raw !== null && ctype_digit((string)$raw)) ? (int)$raw : null;
        }
        unset($device);

        return [
            'borderRouters'         => $borderRouters,
            'operationalDevices'    => self::markControllers($operationalDevices, $borderRouters),
            'commissionableDevices' => $commissionableDevices,
            'missingRouterTxt'      => array_values(array_unique($missingRouterTxt)),
            'missingSrv'            => array_values(array_unique($missingSrv)),
            'missingAddresses'      => array_values(array_unique($missingAddresses)),
            'missingTxt'            => array_values(array_unique($missingTxt)),
        ];
    }

    /**
     * Stellt die Nachfragen für die nächste mDNS-Runde in der Reihenfolge ihrer
     * Bedeutung zusammen, damit die Kappung auf $limit nie das Wichtige trifft:
     * zuerst die AAAA der Border Router ohne IPv6-Adresse (ohne ihre Link-Local
     * ist keine Routenbewertung möglich), dann die TXT der Border Router selbst
     * (ohne sie gehören sie zu keinem Thread-Netz), dann die TXT der
     * _matterc-Annoncen (Kopplungsmodus), dann die SRV (erst sie liefern Hostnamen), zuletzt die
     * übrigen AAAA. Anlass (08.09.2026): 29 _matter-Instanzen des Apple-Proxys
     * ohne SRV füllten die Liste, die AAAA-Nachfrage für den Border Router fiel
     * hinten runter — und umgekehrt verhungerten die SRV, sobald reine
     * IPv4-Hosts jede Runde erneut nach AAAA gefragt wurden, obwohl sie nie
     * antworten. Deshalb kommen bereits gestellte Fragen ($asked) nicht wieder;
     * liefert der Aufruf nichts mehr, ist die Nachfrage erschöpft.
     *
     * @param array{borderRouters: array<int, array{host: string, addresses: array<int, string>}>, missingSrv: array<int, string>, missingAddresses: array<int, string>, missingTxt: array<int, string>} $survey
     * @param array<int, array{name: string, type: int}> $asked bereits gestellte Fragen aller Runden
     * @return array<int, array{name: string, type: int}>
     */
    public static function followUpQuestions(array $survey, int $limit = 20, array $asked = []): array
    {
        $questions = [];
        $seen      = [];
        foreach ($asked as $question) {
            $seen[strtolower($question['name']) . '/' . $question['type']] = true;
        }
        $add       = static function (string $name, int $type) use (&$questions, &$seen): void {
            $key = strtolower($name) . '/' . $type;
            if ($name === '' || isset($seen[$key])) {
                return;
            }
            $seen[$key]  = true;
            $questions[] = ['name' => $name, 'type' => $type];
        };

        foreach ($survey['borderRouters'] as $router) {
            if (!self::hasIpv6($router['addresses'])) {
                $add($router['host'], MdnsCodec::TYPE_AAAA);
            }
        }
        foreach ($survey['missingRouterTxt'] ?? [] as $instance) {
            $add($instance, MdnsCodec::TYPE_TXT);
        }
        foreach ($survey['missingTxt'] as $instance) {
            $add($instance, MdnsCodec::TYPE_TXT);
        }
        foreach ($survey['missingSrv'] as $instance) {
            $add($instance, MdnsCodec::TYPE_SRV);
        }
        foreach ($survey['missingAddresses'] as $host) {
            $add($host, MdnsCodec::TYPE_AAAA);
        }

        return array_slice($questions, 0, max(0, $limit));
    }

    /**
     * Schlüssel der Border Router für Momentaufnahme und Abgleich (nicht der gekürzte
     * Anzeigename).
     *
     * @param array<int, array{key: string}> $borderRouters
     * @return array<int, string>
     */
    public static function borderRouterKeys(array $borderRouters): array
    {
        return array_map(static fn(array $router): string => (string)$router['key'], $borderRouters);
    }

    /**
     * Link-Local-Adressen der aktuellen Border Router für den Gateway-Abgleich —
     * aber nur, wenn sie für ALLE bekannt sind. Liefert ein Border Router per mDNS
     * nur GUA/ULA (Avahi/OTBR auf einem Pi), lässt sich sein Gateway nicht belegen;
     * dann lieber kein Urteil als ein Löschrat ohne Beweislage (Review 08.09.2026).
     *
     * @param array<int, array{host: string, addresses: array<int, string>}> $borderRouters
     * @return array<int, string> kleingeschrieben; leer, wenn die Liste unvollständig wäre
     */
    public static function borderRouterLinkLocals(array $borderRouters): array
    {
        $linkLocals = [];
        foreach ($borderRouters as $router) {
            $found = null;
            foreach ($router['addresses'] as $address) {
                if (stripos($address, 'fe80:') === 0) {
                    $found = strtolower($address);
                    break;
                }
            }
            if ($found === null) {
                return [];
            }
            $linkLocals[] = $found;
        }

        return $linkLocals;
    }

    /** Session Idle Interval (ms), ab dem ein Gerät als Energiesparknoten gilt. */
    public const SLEEPY_SII_MS = 5000;

    /**
     * Schlafangabe aus dem TXT einer _matter-Annonce: true (Batterie/Energiesparen),
     * false (am Strom) oder null, wenn das TXT nichts dazu sagt.
     *
     * @param array<string, string> $txt
     */
    public static function sleepyFromTxt(array $txt): ?bool
    {
        $upper = [];
        foreach ($txt as $key => $value) {
            if ($key !== '') {
                $upper[strtoupper((string)$key)] = (string)$value;
            }
        }
        if ($upper === []) {
            return null;
        }
        if (isset($upper['ICD'])) {
            return true;
        }
        if (isset($upper['SII']) && ctype_digit($upper['SII'])) {
            return (int)$upper['SII'] >= self::SLEEPY_SII_MS;
        }

        return false;
    }

    /**
     * /64-Präfixe der Geräte, die ein Border Router stellvertretend annonciert (Quelle
     * der Annonce = Adresse eines Border Routers) und die keine IPv4 haben — der Beleg,
     * dass ein Präfix ein Thread-Präfix ist, auch wenn es kein ULA ist (build 45).
     *
     * @param array<int, array{addresses: array<int, string>, source: string}> $devices
     * @param array<int, array{source: string}> $borderRouters
     * @param array<int, array{addresses: array<int, string>}> $identities aus DeviceIdentity::fromResponses
     * @return array<int, string>
     */
    public static function proxiedPrefixes(array $devices, array $borderRouters, array $identities = []): array
    {
        $sources = array_flip(array_map(static fn(array $br): string => (string)$br['source'], $borderRouters));
        $lan     = self::lanAddresses($devices, $identities, $borderRouters);
        $result  = [];
        foreach ($devices as $device) {
            if (!isset($sources[(string)$device['source']])) {
                continue;
            }
            if (self::onLan($device['addresses'], $lan)) {
                continue; // LAN-Gerät, auch wenn ein Router es weiterreicht
            }
            foreach ($device['addresses'] as $address) {
                if (stripos($address, 'fe80:') === 0) {
                    continue;
                }
                $prefix = DiagnosisEngine::prefix64($address);
                if ($prefix !== null && !in_array($prefix, $result, true)) {
                    $result[] = $prefix;
                }
            }
        }

        return $result;
    }

    /**
     * IPv4-Quellen, die Geräte ohne LAN-Adresse stellvertretend ansagen, selbst aber nicht
     * als Border Router bekannt sind (build 95). Bouis SLZB-MR5U beantwortete die gemeinsame
     * Frage nach `_meshcop`, `_matter` und `_matterc` nur mit den `_matter`-Ansagen seiner
     * Thread-Geräte; die eigene `_meshcop`-Ansage fehlte in jedem Lauf, `dns-sd -B` sah ihn
     * sofort (t/144417/69–73, HiddenBorderRouterTest). Diese Quellen fragt das Modul direkt.
     *
     * @param array<int, array{addresses: array<int, string>, source: string}> $devices
     * @param array<int, array{source: string}> $borderRouters
     * @return array<int, string>
     */
    public static function hiddenBorderRouters(array $devices, array $borderRouters): array
    {
        $known  = array_flip(array_map(static fn(array $br): string => (string)$br['source'], $borderRouters));
        $lan    = self::lanAddresses($devices, [], $borderRouters);
        $result = [];
        foreach ($devices as $device) {
            $source = (string)$device['source'];
            if (isset($known[$source]) || in_array($source, $result, true)
                || filter_var($source, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false
                || in_array($source, $device['addresses'], true)
                || self::onLan($device['addresses'], $lan)) {
                continue;
            }
            $result[] = $source;
        }

        return $result;
    }

    /**
     * Adressen der Geräte, die hinter einem Thread Border Router liegen können.
     * Thread-Geräte haben nie eine IPv4-Adresse — wer eine hat (Shelly, Hue Bridge,
     * ein Gerät aus einem gespiegelten Nachbarsegment), hängt im LAN, und sein
     * ULA-Präfix ist ein Netzsegment, kein Thread-Netz. Ohne diese Trennung erklärte
     * das Modul Loerdys IoT-VLAN fdb2:3abb:80f6:2::/64 zum Thread-Netz und empfahl
     * eine Route über den Aqara-Hub (Forum t/144417, 18.09.2026).
     *
     * Die IPv4 muss nicht in derselben Ansage stehen (build 82): Loerdys Shelly Plug S Gen3
     * kam über einen Spiegel nur mit seiner IPv6 an, und sein IoT-Segment war wieder ein
     * „Thread-Netz“. Seine IPv4 nannte im selben Lauf der `_shelly`-Dienst zur selben IPv6.
     * Ebenso kann sie in der `_meshcop`-Ansage eines Border Routers stehen (build 83):
     * Alexandros Apple TV sagte sich auch als Matter-Knoten an, nur mit IPv6.
     *
     * @param array<int, array{addresses: array<int, string>}> $devices
     * @param array<int, array{addresses: array<int, string>}> $identities aus DeviceIdentity::fromResponses
     * @param array<int, array{addresses?: array<int, string>}> $borderRouters
     * @return array<int, string>
     */
    public static function threadCandidateAddresses(array $devices, array $identities = [], array $borderRouters = []): array
    {
        $lan    = self::lanAddresses($devices, $identities, $borderRouters);
        $result = [];
        foreach ($devices as $device) {
            if (self::onLan($device['addresses'], $lan)) {
                continue;
            }
            foreach ($device['addresses'] as $address) {
                $result[] = $address;
            }
        }

        return array_values(array_unique($result));
    }

    /**
     * Adressen, die erwiesenermaßen einem Gerät mit IPv4 gehören: aus jeder Ansage, jeder
     * Identität und jedem Border Router mit IPv4 alle ihre Adressen (klein geschrieben). Ein
     * Thread-Gerät hat nie eine IPv4; steht seine Adresse neben einer, hängt es im LAN oder
     * WLAN. Ein Border Router kann sich zusätzlich als Matter-Knoten ansagen, dann ohne IPv4
     * (Alexandros Apple TV, build 83).
     *
     * @param array<int, array{addresses?: array<int, string>}> ...$sources Ansagen, Identitäten, Border Router
     * @return array<string, true>
     */
    public static function lanAddresses(array ...$sources): array
    {
        $result = [];
        foreach ($sources as $records) {
            foreach ($records as $record) {
                $addresses = $record['addresses'] ?? [];
                foreach ($addresses as $address) {
                    if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                        continue;
                    }
                    foreach ($addresses as $any) {
                        $result[strtolower((string)$any)] = true;
                    }
                    break;
                }
            }
        }

        return $result;
    }

    /**
     * Gehört eine der Adressen einem Gerät mit IPv4? Link-Local zählt nicht als Beleg,
     * sie ist nur auf dem eigenen Segment eindeutig.
     *
     * @param array<int, string> $addresses
     * @param array<string, true> $lan aus lanAddresses
     */
    public static function onLan(array $addresses, array $lan): bool
    {
        foreach ($addresses as $address) {
            if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                return true;
            }
            if (stripos($address, 'fe80:') !== 0 && isset($lan[strtolower($address)])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Adressen für den Erreichbarkeitstest eines Thread-Präfixes, nach Betriebsart:
     * Netzgeräte zuerst (sie antworten), dann Unbekannte, Schlafende zuletzt. Auf dem
     * nuc traf der Ping sonst den schlafenden KLIPPBOK (0 von 4 Antworten) und meldete
     * „Weg besteht, kein Gerät antwortete", obwohl die GRILLPLATS am Strom im selben
     * Netz hängt (Debug-Auszug 18.09.2026).
     *
     * @param array<int, array{addresses: array<int, string>, sleepy?: bool|null}> $devices
     * @return array<int, string> höchstens $limit Adressen
     */
    public static function pingCandidates(array $devices, string $prefix, int $limit = 2): array
    {
        $rank  = [];
        $order = [];
        foreach ($devices as $index => $device) {
            $sleepy = $device['sleepy'] ?? null;
            $r      = $sleepy === false ? 0 : ($sleepy === null ? 1 : 2);
            foreach ($device['addresses'] as $address) {
                if (DiagnosisEngine::prefix64($address) !== $prefix || isset($rank[$address])) {
                    continue;
                }
                $rank[$address]  = $r;
                $order[$address] = count($order);
            }
        }
        uksort($rank, static fn(string $a, string $b): int => [$rank[$a], $order[$a]] <=> [$rank[$b], $order[$b]]);

        return array_slice(array_keys($rank), 0, max(0, $limit));
    }

    /**
     * Antworten ohne die des eigenen Hosts. Über Multicast-Loopback beantworten
     * Bonjour bzw. Avahi auf demselben Rechner jede Anfrage selbst — daran lässt
     * sich nicht ablesen, ob mDNS im Netz funktioniert.
     *
     * @param array<int, array{from: string}> $responses
     * @param array<int, string> $ownAddresses
     * @return array<int, array{from: string}>
     */
    public static function foreignResponses(array $responses, array $ownAddresses): array
    {
        return array_values(array_filter(
            $responses,
            static fn(array $response): bool => !self::isOwnAddress($response['from'], $ownAddresses)
        ));
    }

    /**
     * Steht fest, welche Thread-Präfixe in Gebrauch sind? Erst dann darf eine Route
     * als veraltet gelten (Review 17.09.2026: sonst empfahl das Modul, eine richtige
     * Route zu löschen, nur weil in diesem Lauf keine Geräteadresse ankam).
     *
     * Vollständig ist die Liste, wenn jeder Border Router sein OMR-Präfix nennt —
     * Apple-Border-Router tun das nicht — oder wenn jedes betriebsbereite Gerät bis
     * zur IPv6-Adresse aufgelöst ist. Ohne jede Matter-Antwort ist sie es nie.
     *
     * @param array{borderRouters: array<int, array{txt?: array<string, string>}>, operationalDevices: array<int, mixed>, missingSrv: array<int, string>, missingAddresses: array<int, string>} $survey
     */
    public static function prefixEvidenceComplete(array $survey): bool
    {
        if ($survey['borderRouters'] !== []) {
            $allWithOmr = true;
            foreach ($survey['borderRouters'] as $router) {
                if (ThreadNetwork::parseMeshcop($router['txt'] ?? [])['omr'] === null) {
                    $allWithOmr = false;
                    break;
                }
            }
            if ($allWithOmr) {
                return true;
            }
        }

        return $survey['operationalDevices'] !== []
            && $survey['missingSrv'] === []
            && $survey['missingAddresses'] === [];
    }

    /**
     * Kennzeichnet Ansagen, hinter denen kein Gerät steht, sondern ein Controller, der sich
     * in seiner eigenen Fabric ansagt (`controller`, sonst null). Sie zählen weder als Gerät
     * noch als belegter Platz in der Fabric-Tabelle eines Geräts.
     *
     * Zwei Belege, beide am nuc gefunden (26.09.2026):
     *
     * - **Node-ID 112233** (0x1B669) ist die Standard-Controller-ID des Matter-SDK; der
     *   Matter-Server von Home Assistant sagt sich damit an (`haos-pi4`, bei Alexandro
     *   `027A78CD64980000`). Nur wenn es die einzige Ansage des Hosts ist — ein Gerät steht
     *   in mehreren Fabrics, der Server nur in seiner.
     * - **Ein zweiter Knoten auf einem Border Router:** Die DIRIGERA ist Bridge (Port 5540,
     *   in vier Fabrics) und zugleich Controller ihrer IKEA-Fabric (Port 5541, TXT eigen).
     *   Symcon zeigte „4 von 10", das Modul zählte fünf. Verlangt werden: ein weiterer
     *   Knoten desselben Hosts auf dem Standardport, genau eine Fabric, ein Border Router
     *   mit denselben Adressen und weitere Geräte in dieser Fabric. Der Port allein sagt
     *   nichts — der Echo Dot läuft als einziger Knoten auf 5541.
     *
     * Fehlt ein Beleg, bleibt die Ansage ein Gerät: Ein übersehener Controller kostet eine
     * Zeile zu viel, ein falsch erkannter ließe ein Gerät verschwinden.
     *
     * @param array<int, array<string, mixed>> $operational
     * @param array<int, array{addresses?: array<int, string>, source?: string}> $borderRouters
     * @return array<int, array<string, mixed>>
     */
    public static function markControllers(array $operational, array $borderRouters): array
    {
        $routerAddresses = [];
        foreach ($borderRouters as $router) {
            foreach (array_merge($router['addresses'] ?? [], [(string)($router['source'] ?? '')]) as $address) {
                if ($address !== '') {
                    $routerAddresses[strtolower($address)] = true;
                }
            }
        }

        // Je Host: Knoten (Port => Fabrics) und Zahl der Ansagen; je Fabric: Ansagen je Host.
        // Dazu die Adressen der Geräteknoten auf dem Standardport: Der Aqara Hub M3 sagt seinen
        // Controller unter anderem Hostnamen an (build 85), mit denselben Adressen.
        $nodes          = [];
        $perHost        = [];
        $fabricsOnHosts = [];
        $deviceAddress  = [];
        foreach ($operational as $device) {
            $parsed = SymconInventory::parseOperationalName((string)$device['instance']);
            if ($parsed === null) {
                continue;
            }
            $host = strtolower(trim((string)($device['host'] ?? '')));
            $key  = $host !== '' ? $host : strtolower((string)$device['instance']);
            $perHost[$key] = ($perHost[$key] ?? 0) + 1;
            $nodes[$key][(int)($device['port'] ?? 0)][$parsed['fabric']] = true;
            $fabricsOnHosts[$parsed['fabric']][$key] = true;
            if ($host !== '' && (int)($device['port'] ?? 0) === self::DEFAULT_DEVICE_PORT) {
                foreach ($device['addresses'] ?? [] as $address) {
                    if (stripos((string)$address, 'fe80:') !== 0) {
                        $deviceAddress[strtolower((string)$address)] = true;
                    }
                }
            }
        }

        foreach ($operational as &$device) {
            $device['controller'] = null;
            $parsed               = SymconInventory::parseOperationalName((string)$device['instance']);
            $host                 = strtolower(trim((string)($device['host'] ?? '')));
            if ($parsed === null || $parsed['reserved'] || $host === '') {
                continue;
            }
            if ($parsed['node'] === self::SDK_DEFAULT_CONTROLLER_NODE && $perHost[$host] === 1) {
                $device['controller'] = self::CONTROLLER_SDK_DEFAULT;
                continue;
            }
            $port = (int)($device['port'] ?? 0);
            if ($port <= 0 || $port === self::DEFAULT_DEVICE_PORT) {
                continue;
            }
            // Dasselbe Gerät: derselbe Host oder eine gemeinsame Adresse mit einem Geräteknoten
            // (ohne Link-Local, die ist nur im Segment eindeutig)
            $onRouter   = false;
            $sameDevice = isset($nodes[$host][self::DEFAULT_DEVICE_PORT]);
            foreach ($device['addresses'] ?? [] as $address) {
                $address    = strtolower((string)$address);
                $onRouter   = $onRouter || isset($routerAddresses[$address]);
                $sameDevice = $sameDevice || (stripos($address, 'fe80:') !== 0 && isset($deviceAddress[$address]));
            }
            if (!$sameDevice) {
                continue;
            }
            if ($onRouter && count($nodes[$host][$port]) === 1 && count($fabricsOnHosts[$parsed['fabric']]) > 1) {
                $device['controller'] = self::CONTROLLER_SECOND_NODE;
            }
        }
        unset($device);

        return $operational;
    }

    /** Stammt die Quelle ("ip:port", "[ipv6]:port" oder nackte Adresse) vom eigenen Host? */
    private static function isOwnAddress(string $source, array $ownAddresses): bool
    {
        $address = preg_replace('/^\[(.*)\](?::\d+)?$/', '$1', $source) ?? $source;
        if (substr_count($address, ':') === 1) {
            $address = preg_replace('/:\d+$/', '', $address) ?? $address;
        }
        $address = strtolower(preg_replace('/%.*$/', '', $address) ?? $address);
        if ($address === '127.0.0.1' || $address === '::1') {
            return true;
        }

        return in_array($address, array_map('strtolower', $ownAddresses), true);
    }

    /**
     * @param array<int, string> $addresses
     */
    private static function hasIpv6(array $addresses): bool
    {
        foreach ($addresses as $address) {
            if (str_contains($address, ':')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Ordnet jedem Thread-Präfix den passenden Border Router als Gateway zu:
     * bevorzugt den, dessen Advertising-Proxy das Gerät annonciert hat
     * (gleiche Quell-IP), als Gateway dessen Link-Local-Adresse. Ist die Quelle kein
     * bekannter Border Router, steht dort ersatzweise der erste mit Adresse: gut genug
     * für den Befehl im Befund, aber kein Beleg, dass er für den Bereich zuständig ist.
     *
     * `announcers` nennt deshalb das Gateway jeder Quelle, die ein Gerät aus dem Bereich
     * ansagt, und null für eine unbekannte (build 110).
     *
     * @param array<string, string> $prefixes Präfix => Beispiel-Adresse (aus DiagnosisEngine::threadPrefixes)
     * @param array<int, array{instance: string, host: string, addresses: array<int, string>, source: string}> $devices
     * @param array<int, array{name: string, host: string, addresses: array<int, string>, source: string}> $borderRouters
     * @return array<string, array{testAddress: string, gateway: string|null, announcers: array<int, string|null>}>
     */
    public static function prefixGateways(array $prefixes, array $devices, array $borderRouters): array
    {
        $bySource = [];
        $fallback = null;
        foreach ($borderRouters as $br) {
            $gateway                  = self::gatewayAddress($br['addresses']);
            $bySource[$br['source']] ??= $gateway;
            $fallback                ??= $gateway;
        }

        $result = [];
        foreach ($prefixes as $prefix => $exampleAddress) {
            $sources = [];
            foreach ($devices as $device) {
                foreach ($device['addresses'] as $address) {
                    if (DiagnosisEngine::prefix64($address) === $prefix) {
                        $sources[$device['source']] = true;
                        break;
                    }
                }
            }
            $announcers = array_map(static fn(int|string $source): ?string => $bySource[$source] ?? null, array_keys($sources));

            $result[$prefix] = [
                'testAddress' => $exampleAddress,
                'gateway'     => $announcers[0] ?? $fallback,
                'announcers'  => $announcers,
            ];
        }

        return $result;
    }

    /**
     * Die Adresse, über die ein Border Router als Gateway taugt: seine Link-Local, sonst die
     * erste IPv6-Adresse, nie eine IPv4. Ein Apple TV nennt mitunter nur diese, und ein
     * IPv6-Routenbefehl darüber ist ungültig; dann bleibt es beim Platzhalter im Befehl.
     *
     * @param array<int, string> $addresses
     */
    private static function gatewayAddress(array $addresses): ?string
    {
        $ipv6 = null;
        foreach ($addresses as $address) {
            if (stripos($address, 'fe80:') === 0) {
                return $address;
            }
            if ($ipv6 === null && str_contains($address, ':')) {
                $ipv6 = $address;
            }
        }

        return $ipv6;
    }
}
