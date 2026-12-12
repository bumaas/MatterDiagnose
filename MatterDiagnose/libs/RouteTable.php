<?php

declare(strict_types=1);

require_once __DIR__ . '/OsAdapter.php';

/**
 * Liest die IPv6-Routingtabelle (netsh unter Windows, ip -6 route unter Linux,
 * netstat -rn -f inet6 unter macOS) und bewertet die Routen zu Thread-Präfixen:
 *
 *  - notPersistent: Route nur im aktiven Speicher (Windows) — nach dem nächsten
 *    Neustart weg. Beleg vom nuc (02.09.2026): "show route store=persistent" war leer.
 *  - stale: Route zu einem ULA-Präfix, das kein Border Router mehr annonciert und
 *    kein Gerät mehr nutzt — typisch nach Präfixwechsel (Reset/Tausch des Routers).
 *  - gatewayUnknown: Gateway ist keine Link-Local-Adresse eines aktuellen Border
 *    Routers — der Router wurde getauscht oder hat eine neue Adresse.
 *  - learned: Das System hat die Route per Router Advertisement (RIO) gelernt und
 *    verlängert sie selbst — kein Persistenz-Befund. Unter Windows erkennbar allein
 *    an der endlichen Lebensdauer aus "show route level=verbose"; Typ und Protokoll
 *    sagen es nicht (Lehrgeld 08.09.2026: RA-Routen stehen als „Manuell" da). Unter
 *    Linux an "proto ra" (iproute2) bzw. "expires" (BusyBox, SymBox). Unter macOS
 *    am fehlenden Flag S (RTF_STATIC, „Manually added“, setzt `route add` selbst).
 *
 * Reine Logik ohne Systemzugriff. Die netsh-Ausgabe kommt in Codepage 850, die
 * Kopfzeilen enthalten deshalb Byte-Reste; gelesen werden nur die ASCII-Spalten
 * Typ, Präfix, Index und Gateway.
 */
class RouteTable
{
    /**
     * @return array<int, array{prefix: string, length: int, gateway: ?string, interface: string, type: string, learned?: bool, validLifetime?: ?int}>
     */
    public static function parse(string $platform, string $output): array
    {
        $windows   = strcasecmp($platform, OsAdapter::PLATFORM_WINDOWS) === 0;
        if (strcasecmp($platform, OsAdapter::PLATFORM_MACOS) === 0) {
            return self::parseNetstat($output);
        }
        $routes    = [];
        $multipath = null;
        foreach (preg_split('/\R/', $output) ?: [] as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            // Linux-Multipath (Alexandro, PN t/144583/17): Sagen zwei Border Router dasselbe
            // Präfix an, steht in der Kopfzeile kein „dev“, Gateway und Schnittstelle folgen
            // eingerückt je Next Hop. Jeder Next Hop wird eine eigene Route; Präfix, proto
            // und expires kommen aus der Kopfzeile.
            //   fd24:…:1::/64 proto ra metric 1024 expires 1667sec pref medium
            //       nexthop via fe80::c1e:55c2:5bec:80f5 dev eth0 weight 1
            if (!$windows && preg_match('/^nexthop\s+via\s+(\S+)\s+dev\s+(\S+)/', $line, $hop) === 1) {
                if ($multipath === null) {
                    continue;
                }
                [$prefix, $length, $type, $header] = $multipath;
                $gateway   = strtolower($hop[1]);
                $interface = $hop[2];
                $line      = $header;
            } elseif (!$windows && preg_match('/^([0-9A-Fa-f:]+)\/(\d{1,3})\s(?!.*\bdev\s)(?:.*?\bproto\s+(\S+))?/', $line, $m) === 1) {
                $multipath = [$m[1], (int)$m[2], $m[3] ?? '', $line];
                continue;
            } elseif ($windows) {
                // Veröff.  Typ  Met  Präfix/Länge  Idx  Gateway-oder-Schnittstellenname
                //
                // Die Metrik ist NICHT immer eine Zahl: Im persistenten Speicher
                // steht dort "Standard" bzw. "Default" (echter Mitschnitt nuc,
                // 02.09.2026: "Nein  Andere  Standard  fd89:6b7:bc55::/64  12  fe80::…").
                // Mit \d+ fiel jede persistente Zeile durch das Raster, und das
                // Modul warnte ausgerechnet dann vor fehlender Dauerhaftigkeit,
                // wenn die Route gerade dauerhaft gesetzt worden war.
                if (preg_match('/^\S+\s+(\S+)\s+\S+\s+([0-9A-Fa-f:]+)\/(\d{1,3})\s+(\d+)\s+(.+)$/', $line, $m) !== 1) {
                    continue;
                }
                $type      = $m[1];
                $prefix    = $m[2];
                $length    = (int)$m[3];
                $interface = $m[4];
                $tail      = trim($m[5]);
                $gateway   = self::isIpv6($tail) ? strtolower($tail) : null;
            } else {
                $multipath = null;
                // fd89::/64 via fe80::1 dev eth0 proto ra metric 100 …  ("default …" wird übersprungen)
                if (preg_match('/^([0-9A-Fa-f:]+)\/(\d{1,3})(?:\s+via\s+(\S+))?\s+dev\s+(\S+)(?:.*?\bproto\s+(\S+))?/', $line, $m) !== 1) {
                    continue;
                }
                $prefix    = $m[1];
                $length    = (int)$m[2];
                $gateway   = ($m[3] ?? '') !== '' ? strtolower($m[3]) : null;
                $interface = $m[4];
                $type      = $m[5] ?? '';
            }
            $network = self::network($prefix, $length);
            if ($network === null) {
                continue;
            }
            $route = [
                'prefix'    => $network,
                'length'    => $length,
                'gateway'   => $gateway,
                'interface' => $interface,
                'type'      => $type,
            ];
            if (!$windows) {
                // Per Router Advertisement gelernt: iproute2 schreibt "proto ra", BusyBox
                // auf der SymBox kennt kein proto und nennt nur "expires" (Mitschnitt
                // Testbox 17.09.2026, dort stets "expires 0sec"). Von Hand gesetzte Routen
                // laufen nie ab. Unter Windows verrät das erst annotateLifetimes().
                $expires                = preg_match('/\bexpires\s+(\d+)sec\b/', $line, $e) === 1 ? (int)$e[1] : null;
                $route['learned']       = $type === 'ra' || $expires !== null;
                $route['validLifetime'] = $expires !== null && $expires > 0 ? $expires : null;
            }
            $routes[] = $route;
        }

        return $routes;
    }

    /**
     * `netstat -rn -f inet6` unter macOS (reblades Mac mini, t/144609/3):
     *
     *   Destination              Gateway                         Flags  Netif Expire
     *   fd2a:692a:52d3:1::/64    fe80::8628:59ff:fefe:fc86%en1   UGc    en1
     *   2003:f5:1f30:d300::/64   link#7                          UC     en1
     *
     * Ziel und Gateway tragen bei Link-Local eine Zone („%en1“), die fällt weg; „link#7“
     * heißt on-link, also kein Gateway. Zeilen ohne Präfixlänge sind Host-Einträge
     * (eigene Adressen, Nachbarn mit MAC) und bleiben wie „default“ draußen, so wie
     * `ip -6 route` sie gar nicht erst zeigt. Gelernt ist jede Route ohne Flag S; eine Zahl
     * in Expire ist die Restlaufzeit (im Mitschnitt ist die Spalte leer).
     *
     * @return array<int, array{prefix: string, length: int, gateway: ?string, interface: string, type: string, learned: bool, validLifetime: ?int}>
     */
    private static function parseNetstat(string $output): array
    {
        $routes = [];
        foreach (preg_split('/\R/', $output) ?: [] as $line) {
            $fields = preg_split('/\s+/', trim($line)) ?: [];
            if (count($fields) < 4 || preg_match('/^([0-9A-Fa-f:]+)(?:%\S+)?\/(\d{1,3})$/', $fields[0], $m) !== 1) {
                continue;
            }
            $length  = (int)$m[2];
            $network = self::network($m[1], $length);
            if ($network === null) {
                continue;
            }
            $gateway  = preg_replace('/%.*$/', '', $fields[1]) ?? '';
            $flags    = $fields[2];
            $expires  = isset($fields[4]) && ctype_digit($fields[4]) ? (int)$fields[4] : null;
            $routes[] = [
                'prefix'        => $network,
                'length'        => $length,
                'gateway'       => self::isIpv6($gateway) ? strtolower($gateway) : null,
                'interface'     => $fields[3],
                'type'          => $flags,
                'learned'       => !str_contains($flags, 'S'),
                'validLifetime' => $expires !== null && $expires > 0 ? $expires : null,
            ];
        }

        return $routes;
    }

    /**
     * Liest aus "netsh interface ipv6 show route level=verbose" die Gültigkeitsdauer
     * je Route. Rückgabe: "<präfix>/<länge>|<gateway oder leer>|<schnittstelle>" =>
     * Sekunden, bei „Unendlich"/„Infinite" null. Die Blöcke sind sprachabhängig
     * beschriftet; gelesen wird positionsfest (Zeile 1 Präfix, Zeile 3 Schnittstelle,
     * Zeile 4 Gateway) und die Lebensdauer über ihre Beschriftung („Gültigkeitsdauer",
     * „Valid Lifetime"/„ValidLifetime") mit Rückfall auf Zeile 9. Die Schnittstelle
     * gehört in den Schlüssel, weil dieselbe Route auf zwei Schnittstellen liegen kann
     * (Review 08.09.2026). Fixture: echte nuc-Ausgabe 08.09.2026.
     *
     * @return array<string, int|null>
     */
    public static function parseLifetimes(string $output): array
    {
        $result = [];
        foreach (preg_split('/\R[ \t]*\R/', trim($output)) ?: [] as $block) {
            $lines = array_values(array_filter(
                array_map('trim', preg_split('/\R/', $block) ?: []),
                static fn(string $line): bool => $line !== ''
            ));
            if (count($lines) < 4) {
                continue;
            }
            if (preg_match('/^[^:]+:\s*([0-9A-Fa-f:]+)\/(\d{1,3})$/', $lines[0], $m) !== 1) {
                continue;
            }
            $length  = (int)$m[2];
            $network = self::network($m[1], $length);
            if ($network === null || preg_match('/^[^:]+:\s*(.+)$/', $lines[3], $g) !== 1) {
                continue;
            }
            $tail      = trim($g[1]);
            $gateway   = self::isIpv6($tail) ? strtolower($tail) : '';
            $interface = preg_match('/^[^:]+:\s*(\S+)$/', $lines[2], $i) === 1 ? $i[1] : '';

            $lifetimeLine = null;
            foreach ($lines as $line) {
                if (preg_match('/^(G.ltigkeitsdauer|Valid\s*Lifetime)\b/iu', $line) === 1) {
                    $lifetimeLine = $line;
                    break;
                }
            }
            $lifetimeLine ??= $lines[8] ?? '';
            $tokens        = preg_split('/\s+/', $lifetimeLine) ?: [];
            $last          = (string)end($tokens);

            $result[$network . '/' . $length . '|' . $gateway . '|' . $interface] = ctype_digit($last) ? (int)$last : null;
        }

        return $result;
    }

    /**
     * Ergänzt die Routen um validLifetime (Sekunden|null) und learned (endliche
     * Lebensdauer = per Router Advertisement gelernt). Routen ohne Eintrag in der
     * Lebensdauer-Liste bleiben unverändert — dann greift die alte Bewertung.
     *
     * @param array<int, array{prefix: string, length: int, gateway: ?string, interface: string, type: string}> $routes
     * @param array<string, int|null> $lifetimes
     * @return array<int, array<string, mixed>>
     */
    public static function annotateLifetimes(array $routes, array $lifetimes): array
    {
        foreach ($routes as &$route) {
            $key = $route['prefix'] . '/' . $route['length'] . '|' . ($route['gateway'] ?? '') . '|' . $route['interface'];
            if (!array_key_exists($key, $lifetimes)) {
                continue;
            }
            $route['validLifetime'] = $lifetimes[$key];
            $route['learned']       = $lifetimes[$key] !== null;
        }
        unset($route);

        return $routes;
    }

    // Routen-Flags aus include/uapi/linux/route.h und ipv6_route.h (21.09.2026).
    private const RTF_REJECT    = 0x00000200;
    private const RTF_ADDRCONF  = 0x00040000;
    private const RTF_EXPIRES   = 0x00400000;
    private const RTF_ROUTEINFO = 0x00800000;
    private const RTF_CACHE     = 0x01000000;
    private const RTF_LOCAL     = 0x80000000;

    /**
     * Liest /proc/net/ipv6_route — dieselbe Tabelle wie `ip -6 route`, aber ohne
     * Werkzeug; der Rückweg für Container ohne `ip` (reblade, t/142087/1140).
     *
     * Je Zeile: Ziel (32 Hex), Länge (Hex), Quelle, Quelllänge, Nächster Hop, Metrik,
     * Referenzen, Nutzung, Flags, Schnittstelle. Die Datei führt alle Tabellen; wie
     * `ip -6 route` bleiben lokale Adressen, Sperr- und Cache-Einträge, Multicast und
     * die Default-Route draußen. Am Mitschnitt der Testbox ergibt das Zeile für Zeile
     * dieselben Routen wie parse() auf die ip-Ausgabe desselben Augenblicks.
     *
     * @return array<int, array{prefix: string, length: int, gateway: ?string, interface: string, type: string, learned: bool, validLifetime: ?int}>
     */
    public static function parseProcIpv6Route(string $content): array
    {
        $routes = [];
        foreach (preg_split('/\R/', $content) ?: [] as $line) {
            $fields = preg_split('/\s+/', trim($line)) ?: [];
            if (count($fields) < 10 || preg_match('/^[0-9a-f]{32}$/i', $fields[0]) !== 1 || preg_match('/^[0-9a-f]{32}$/i', $fields[4]) !== 1) {
                continue;
            }
            $length = (int)hexdec($fields[1]);
            $flags  = (int)hexdec($fields[8]);
            if ($length === 0
                || ($flags & (self::RTF_LOCAL | self::RTF_REJECT | self::RTF_CACHE)) !== 0
                || str_starts_with(strtolower($fields[0]), 'ff')
            ) {
                continue;
            }
            $network = self::network((string)inet_ntop((string)hex2bin($fields[0])), $length);
            if ($network === null) {
                continue;
            }
            $gateway  = trim($fields[4], '0') === '' ? null : strtolower((string)inet_ntop((string)hex2bin($fields[4])));
            $routes[] = [
                'prefix'        => $network,
                'length'        => $length,
                'gateway'       => $gateway,
                'interface'     => $fields[9],
                'type'          => '',
                // Gelernt wie in parse(): per Router Advertisement oder mit Ablaufzeit.
                // Die verbleibende Dauer steht nicht in der Datei.
                'learned'       => ($flags & (self::RTF_ADDRCONF | self::RTF_ROUTEINFO | self::RTF_EXPIRES)) !== 0,
                'validLifetime' => null,
            ];
        }

        return $routes;
    }

    /**
     * Die Routentabelle aus dem, was das System hergibt. Unter Linux gilt `ip -6 route`;
     * fehlt das Programm (oder kommt nichts zurück), /proc/net/ipv6_route.
     *
     * null heißt „unbekannt", nicht „leer": Aus einer nicht lesbaren Tabelle darf kein
     * „keine Route" werden (reblade, t/142087/1140: im Wächterlauf ein roter Befund).
     * Das gilt seit build 87 auch unter Windows: ohne Shell (null), ohne Ausgabe oder
     * ohne netsh gab es dort ein leeres Array, also denselben roten Befund
     * (Store-Review 07.10.2026). Eine aktive Tabelle hat immer Routen (::1/128 steht in
     * jedem Mitschnitt); liest der Parser aus einer nicht leeren Ausgabe keine einzige,
     * war es keine Tabelle, sondern eine Meldung von netsh (netsh_error_windows_de.txt,
     * Code-Review 07.10.2026). Für den persistenten Speicher gilt das nicht, siehe
     * persistentRoutes().
     *
     * @return array<int, array<string, mixed>>|null
     */
    public static function fromSystem(string $platform, ?string $commandOutput, ?string $procContent): ?array
    {
        $usable = $commandOutput !== null && trim($commandOutput) !== '' && !OsAdapter::commandMissing($commandOutput);
        // macOS wie Windows: Ein /proc gibt es nicht, und die Tabelle hat immer Routen
        // (fe80::%lo0/64 steht in jedem Fall darin).
        if (strcasecmp($platform, OsAdapter::PLATFORM_WINDOWS) === 0 || strcasecmp($platform, OsAdapter::PLATFORM_MACOS) === 0) {
            $routes = $usable ? self::parse($platform, (string)$commandOutput) : [];

            return $routes === [] ? null : $routes;
        }
        if ($usable) {
            return self::parse($platform, (string)$commandOutput);
        }

        return $procContent === null ? null : self::parseProcIpv6Route($procContent);
    }

    /**
     * Der persistente Routenspeicher von Windows (`netsh … show route store=persistent`).
     * Er ist leer, solange keine Route dauerhaft gesetzt ist, und genau daraus entsteht
     * thread_route_not_persistent (build 22, nuc 02.09.2026): Leer heißt hier „keine
     * dauerhafte Route“ und nicht „unbekannt“. Unbekannt (null) bleibt er nur ohne Shell
     * oder ohne netsh. Ging der Speicher über fromSystem(), wäre der Befund nie mehr
     * erschienen (Code-Review 07.10.2026).
     *
     * @return array<int, array<string, mixed>>|null
     */
    public static function persistentRoutes(string $platform, ?string $commandOutput): ?array
    {
        if ($commandOutput === null || OsAdapter::commandMissing($commandOutput)) {
            return null;
        }

        return self::parse($platform, $commandOutput);
    }

    /**
     * Schnittstelle (Windows: Index, Linux und macOS: Gerätename), an der die eigenen
     * Adressen hängen — für den empfohlenen Routenbefehl. Globale Adressen zuerst,
     * Link-Local nur als Rückfall (fe80::/64 gibt es an jedem Interface). Die eigenen
     * Adressen kommen ohne Zone an; steht fe80::/64 an mehreren Schnittstellen (am Mac
     * en6, ap1 und en1), ist die Zuordnung offen und das Ergebnis null, statt der ersten
     * Schnittstelle der Tabelle (Code-Review 11.10.2026).
     *
     * @param array<int, array{prefix: string, length: int, gateway: ?string, interface: string}> $routes
     * @param array<int, string> $ownAddresses
     */
    public static function interfaceForAddresses(array $routes, array $ownAddresses): ?string
    {
        foreach ([false, true] as $allowLinkLocal) {
            foreach ($ownAddresses as $address) {
                if (self::isLinkLocal($address) !== $allowLinkLocal) {
                    continue;
                }
                $candidates = [];
                foreach ($routes as $route) {
                    if ($route['gateway'] !== null || $route['length'] === 0) {
                        continue;
                    }
                    if (!$allowLinkLocal && self::isLinkLocal($route['prefix'])) {
                        continue;
                    }
                    if (self::inNetwork($address, $route['prefix'], $route['length'])) {
                        if (!$allowLinkLocal) {
                            return $route['interface'];
                        }
                        $candidates[$route['interface']] = true;
                    }
                }
                if (count($candidates) === 1) {
                    return (string)array_key_first($candidates);
                }
            }
        }

        return null;
    }

    /**
     * @param array<int, array{prefix: string, length: int, gateway: ?string, interface: string}> $routes
     * @param array<int, array{prefix: string, length: int}>|null $persistentRoutes Windows: Inhalt von store=persistent; Linux: null
     * @param array<int, string>|null $prefixesInUse Thread-/64-Präfixe aus OMR-Records und Geräteadressen;
     *                                               null, wenn die Erhebung dafür nicht vollständig war —
     *                                               dann gilt keine Route als veraltet (kein Löschrat ohne Beleg)
     * @param array<int, string> $borderRouterLinkLocals Link-Local-Adressen der aktuellen Border Router
     * @param array<int, string> $ownAddresses eigene Adressen (deren ULA-Präfix gehört zum LAN, nicht zu Thread)
     * @return array{notPersistent: array<int, array<string, mixed>>, stale: array<int, array<string, mixed>>, gatewayUnknown: array<int, array<string, mixed>>, learned: array<int, array<string, mixed>>}
     */
    public static function assess(
        array $routes,
        ?array $persistentRoutes,
        ?array $prefixesInUse,
        array $borderRouterLinkLocals,
        array $ownAddresses,
        string $platform
    ): array {
        $result  = ['notPersistent' => [], 'stale' => [], 'gatewayUnknown' => [], 'learned' => []];
        $windows = strcasecmp($platform, OsAdapter::PLATFORM_WINDOWS) === 0;

        $ownPrefixes = [];
        foreach ($ownAddresses as $address) {
            $prefix = self::prefix64($address);
            if ($prefix !== null) {
                $ownPrefixes[$prefix] = true;
            }
        }
        $inUse = [];
        foreach ($prefixesInUse ?? [] as $prefix) {
            $key = self::prefix64($prefix);
            if ($key !== null) {
                $inUse[$key] = true;
            }
        }
        // Zwei Sichten auf den persistenten Speicher: Für „dauerhaft gesetzt" zählt nur
        // derselbe Weg (Präfix, Gateway, Schnittstelle) — ein Eintrag über das Gateway eines
        // getauschten Border Routers macht die neue Route nicht dauerhaft. Für den Hinweis
        // „Reserve vorhanden" bei gelernten Routen genügt das Präfix.
        $persistentKeys     = null;
        $persistentPrefixes = null;
        if ($persistentRoutes !== null) {
            $persistentKeys     = [];
            $persistentPrefixes = [];
            foreach ($persistentRoutes as $route) {
                $persistentKeys[self::routeKey($route)]                          = true;
                $persistentPrefixes[$route['prefix'] . '/' . $route['length']] = true;
            }
        }
        $linkLocals = array_map('strtolower', $borderRouterLinkLocals);

        foreach ($routes as $route) {
            // Nur Thread-artige Routen: ULA-Präfix über ein Link-Local-Gateway — oder ein
            // globales Präfix, das nachweislich ein Thread-Präfix ist (build 45, Rainers
            // Aqara-Hub mit delegiertem /64 der FRITZ!Box); ohne Beleg kein Urteil darüber.
            if ($route['gateway'] === null || !self::isLinkLocal($route['gateway'])) {
                continue;
            }
            if ($route['length'] < 48) {
                continue;
            }
            $prefix64 = self::prefix64($route['prefix']);
            if (!self::isUla($route['prefix']) && ($prefixesInUse === null || $prefix64 === null || !in_array(strtolower($prefix64), array_map('strtolower', $prefixesInUse), true))) {
                continue;
            }
            if ($prefix64 === null || isset($ownPrefixes[$prefix64])) {
                continue; // das ULA-Präfix des eigenen LANs, geroutet über den Heimrouter
            }
            $entry = [
                'prefix'    => $route['prefix'],
                'length'    => $route['length'],
                'gateway'   => $route['gateway'],
                'interface' => $route['interface'],
            ];
            // Per Router Advertisement gelernt: Das System verlängert die Route selbst,
            // ein persistenter Eintrag ist nicht nötig (und wäre nur Reserve). Das
            // Gateway ist dann per Definition ein aktueller Router und das Präfix
            // nicht veraltet — auch wenn diese mDNS-Runde die Link-Local nicht
            // lieferte oder kein Gerät das Präfix nutzt. Sonst empfähle das Modul
            // ein Löschen, das beim nächsten RA rückgängig gemacht wird.
            if (($route['learned'] ?? false) === true) {
                $entry['validLifetime'] = $route['validLifetime'] ?? null;
                // Ein zusätzlich vorhandener dauerhafter Eintrag ist Reserve für die Zeit
                // nach einem Neustart bis zum ersten RA — der Befund soll ihn nennen.
                $entry['persistent'] = $persistentPrefixes !== null
                    && isset($persistentPrefixes[$route['prefix'] . '/' . $route['length']]);
                $result['learned'][] = $entry;
                continue;
            }
            if ($prefixesInUse !== null && !self::coversPrefixInUse($route, $inUse)) {
                $result['stale'][] = $entry;
                continue;
            }
            if ($linkLocals !== [] && !in_array($route['gateway'], $linkLocals, true)) {
                $result['gatewayUnknown'][] = $entry;
                continue;
            }
            if ($windows && $persistentKeys !== null && !isset($persistentKeys[self::routeKey($route)])) {
                $result['notPersistent'][] = $entry;
            }
        }

        return $result;
    }

    /**
     * Führt eine Route ins Thread-/64? Zählt eine Route, deren Netz das /64 enthält
     * (gleich lang oder kürzer — etwa das ULA-/48 des Heimnetzes, aus dem ein Border
     * Router sein Thread-Präfix nimmt), und Routen innerhalb des /64 (zwei /65 als
     * Schutz gegen RA-Invalidierung durch den Heimrouter). Die Default-Route zählt
     * nicht: Sie führt zum Heimrouter, nicht ins Thread-Netz.
     *
     * Anlass (Forum t/144417, 18.09.2026): Der Wächterlauf urteilt ohne Ping allein
     * nach der Tabelle; die frühere Textsuche nach dem /64 übersah die kürzere Route
     * und meldete stündlich einen Blocker, den der manuelle Lauf per Ping aufhob.
     *
     * @param array<int, array{prefix: string, length: int}> $routes
     */
    public static function hasRouteFor(array $routes, string $prefix64): bool
    {
        $target = self::prefix64($prefix64);
        if ($target === null) {
            return false;
        }
        foreach ($routes as $route) {
            if ($route['length'] <= 0) {
                continue;
            }
            if ($route['length'] <= 64
                ? self::inNetwork($target, $route['prefix'], $route['length'])
                : self::prefix64($route['prefix']) === $target) {
                return true;
            }
        }

        return false;
    }

    /**
     * Bietet der Border Router den Adressbereich gar nicht an? Ja, wenn zum /64 keine
     * Route führt, der Rechner von diesem Gateway aber eine Route zu einem anderen /64
     * (oder enger) gelernt hat: Dann kommen seine Routenansagen an und werden in dieser
     * Länge angenommen, und dieser Bereich ist nicht darunter. Ein Routenbefehl über das
     * Gateway führt dann zu nichts.
     *
     * Anlass (reblade, t/144417/82–86, 05.12.2026): Eine einzige Steckdose stand beim
     * Camera Hub G5 Pro mit einer Adresse aus fd5a:c1ae:6f8:1:: in der Ansage, alle
     * anderen Thread-Geräte lagen in fd1a:51a9:56c3:1::, wohin die SymBox neun Routen
     * gelernt hatte, auch von diesem Hub. Der Bericht meldete rot „Thread-Funknetz nicht
     * erreichbar“ mit Routenbefehl; die Steckdose ließ sich aus Symcon schalten.
     *
     * Ohne gelernte Route über dieses Gateway (Windows, das solche Wege nicht übernimmt,
     * oder von Hand gesetzte Routen) gibt es kein Urteil; eine kürzere gelernte Route
     * belegt nicht, dass ein /64 angenommen würde.
     *
     * @param array<int, array{prefix: string, length: int, gateway?: ?string, learned?: bool}> $routes
     */
    public static function notOffered(array $routes, string $prefix64, ?string $gateway): bool
    {
        $router = $gateway === null ? false : @inet_pton(explode('%', $gateway, 2)[0]);
        if (!is_string($router) || self::prefix64($prefix64) === null || self::hasRouteFor($routes, $prefix64)) {
            return false;
        }
        foreach ($routes as $route) {
            if (($route['learned'] ?? false) !== true || $route['length'] < 64 || ($route['gateway'] ?? null) === null) {
                continue;
            }
            if (@inet_pton(explode('%', (string)$route['gateway'], 2)[0]) === $router) {
                return true;
            }
        }

        return false;
    }

    /**
     * Bietet keiner der Border Router, die Geräte aus dem Bereich ansagen, ihn an?
     *
     * Geurteilt wird nur über die ansagenden Router (build 110, Review vom 12.12.2026). Ist
     * eine Quelle unbekannt (Bouis SLZB verschweigt seine _meshcop-Ansage), kann der Bereich
     * ihr Thread-Netz sein; was ein anderer Border Router anbietet, sagt darüber nichts.
     * Nennt irgendein Border Router den Bereich selbst als sein Thread-Präfix (`omr`), ist er
     * angeboten, auch wenn die Route dorthin noch fehlt.
     *
     * @param array<int, array{prefix: string, length: int, gateway?: ?string, learned?: bool}> $routes
     * @param array<int, string|null> $announcers Gateways aus MatterDiscovery::prefixGateways, null = unbekannt
     * @param array<int, string> $omrPrefixes
     */
    public static function notOfferedByAny(array $routes, string $prefix64, array $announcers, array $omrPrefixes): bool
    {
        if ($announcers === [] || in_array(self::prefix64($prefix64), array_map(self::prefix64(...), $omrPrefixes), true)) {
            return false;
        }
        foreach ($announcers as $gateway) {
            if (!self::notOffered($routes, $prefix64, $gateway)) {
                return false;
            }
        }

        return true;
    }

    /** @param array{prefix: string, length: int, gateway: ?string, interface: string} $route */
    private static function routeKey(array $route): string
    {
        return $route['prefix'] . '/' . $route['length'] . '|' . ($route['gateway'] ?? '') . '|' . $route['interface'];
    }

    /**
     * Führt die Route zu einem genutzten /64? Eine kürzere Route (/48, /56) deckt
     * jedes /64 in ihrem Netz ab, eine längere (/65 …) zählt über ihr /64.
     *
     * @param array{prefix: string, length: int} $route
     * @param array<string, true> $inUse kanonische /64-Präfixe
     */
    private static function coversPrefixInUse(array $route, array $inUse): bool
    {
        if ($route['length'] >= 64) {
            return isset($inUse[(string)self::prefix64($route['prefix'])]);
        }
        foreach (array_keys($inUse) as $prefix) {
            if (self::inNetwork((string)$prefix, $route['prefix'], $route['length'])) {
                return true;
            }
        }

        return false;
    }

    private static function isIpv6(string $value): bool
    {
        return str_contains($value, ':') && @inet_pton($value) !== false && strlen((string)@inet_pton($value)) === 16;
    }

    private static function isLinkLocal(string $address): bool
    {
        $binary = @inet_pton($address);

        return is_string($binary) && strlen($binary) === 16 && ord($binary[0]) === 0xFE && (ord($binary[1]) & 0xC0) === 0x80;
    }

    private static function isUla(string $address): bool
    {
        $binary = @inet_pton($address);

        return is_string($binary) && strlen($binary) === 16 && (ord($binary[0]) & 0xFE) === 0xFC;
    }

    /** Netzadresse eines Präfixes in kanonischer Schreibweise (Hostbits genullt). */
    private static function network(string $prefix, int $length): ?string
    {
        $binary = @inet_pton($prefix);
        if (!is_string($binary) || strlen($binary) !== 16 || $length < 0 || $length > 128) {
            return null;
        }
        $masked = '';
        for ($i = 0; $i < 16; $i++) {
            $bits = max(0, min(8, $length - $i * 8));
            $mask = $bits === 0 ? 0 : (0xFF << (8 - $bits)) & 0xFF;
            $masked .= chr(ord($binary[$i]) & $mask);
        }
        $result = inet_ntop($masked);

        return $result === false ? null : $result;
    }

    private static function inNetwork(string $address, string $network, int $length): bool
    {
        return self::network($address, $length) === self::network($network, $length);
    }

    private static function prefix64(string $address): ?string
    {
        return self::network($address, 64);
    }
}
