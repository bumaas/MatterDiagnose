<?php

declare(strict_types=1);

require_once __DIR__ . '/DiagnosisEngine.php';

/**
 * Vergleicht zwei Diagnoseläufe miteinander. Erst dadurch wird aus der
 * Momentaufnahme eine Betriebsüberwachung: Gemeldet wird, was sich seit dem
 * letzten Lauf geändert hat — verschwundene Geräte, verschwundene Border
 * Router, neu aufgetretene und behobene Befunde.
 *
 * Reine Funktionen; die Momentaufnahme wird vom Modul als JSON in einem
 * Attribut abgelegt.
 */
class ChangeTracker
{
    /**
     * Aufbau der Momentaufnahme; ältere Stände werden verworfen statt fehlgedeutet.
     * 2 (17.09.2026): Befunde je Gegenstand (Präfix, Route) statt nur je ID.
     */
    public const VERSION = 2;

    /**
     * Befunde, deren Wechsel keine Meldung wert ist: Ob gerade ein Kopplungsfenster
     * offen ist, ändert sich bei jedem Kopplungsversuch und nach jedem Neustart eines
     * Shelly (CM=0) — ohne dass etwas gestört wäre.
     */
    private const UNTRACKED_FINDINGS = ['no_commissionable', 'no_commissionable_closed_only', 'commissionable_found'];

    /**
     * Befunde, die einmal gemeldet werden und nie als behoben (build 73). „Kein Platz
     * mehr frei" zählt Annoncen und ist eine Untergrenze: Fehlt in einem Lauf eine,
     * verschwand der Hinweis und kam später als „Neuer Befund" wieder — auf dem nuc
     * dreimal in zwei Wochen, ohne dass ein System entfernt wurde. Er ist eine
     * Information, keine Warnung, der man nachgehen muss (Burkhard 02.10.2026).
     */
    private const STICKY_FINDINGS = ['device_fabrics_full'];

    /** Ohne mDNS enthält ein Lauf keine Aussage über Geräte, Router und übrige Befunde. */
    private const SILENT_FINDING = 'mdns_silent';

    /**
     * Erreichbarkeitstest ohne Ergebnis — keine Aussage über das Präfix (build 64, je Ursache
     * seit build 80). In der Momentaufnahme stehen alle Varianten unter dem Schlüssel der
     * ersten: Ein Wechsel der Ursache ist kein neuer Befund (Code-Review build 80).
     */
    private const UNTESTED_FINDINGS = [
        'thread_prefix_untested',
        'thread_prefix_untested_budget',
        'thread_prefix_untested_no_device',
        'thread_prefix_untested_quick',
    ];

    /** Die Aussagen über die Erreichbarkeit eines Thread-Präfixes, je Lauf höchstens eine. */
    private const REACHABILITY_FINDINGS = [
        'thread_prefix_reachable',
        'thread_prefix_route_ok',
        'thread_prefix_no_reply',
        'thread_prefix_unreachable',
        'thread_prefix_untested_no_ping',
    ];

    /**
     * Ein Lauf ohne Systembefehle (fremdes Betriebssystem, shell_exec gesperrt; build 87)
     * liest keine Routen und pingt nicht. Was er über Präfixe und Routen nicht sagt, hat
     * er nicht gemessen, also bleibt der Stand des Vorlaufs stehen, wie beim ungetesteten
     * Präfix (build 64). Sonst stünde beim Verlust der Shell „Behoben“ neben dem neuen
     * Hinweis, obwohl sich im Netz nichts getan hat (Code-Review 07.10.2026).
     */
    private const UNMEASURED_FINDINGS = ['os_unsupported', 'shell_disabled'];

    /** Befunde, die nur ein Lauf mit Systembefehlen treffen kann (Präfix-Erreichbarkeit und Routen). */
    private const MEASURED_PREFIXES = ['thread_prefix_', 'thread_route_'];

    /**
     * Fiel die Nachfrage beim Namen aus, sagt der Lauf über das Gerät nichts (build 106).
     * Am nuc standen am 11.11.2026 zwei seit Tagen vermisste Geräte für eine Stunde in
     * diesem Hinweis: ein „Neuer Befund“ und zweimal „Behoben“, danach dasselbe umgekehrt.
     * Ein nicht gefragtes Gerät behält deshalb das Urteil des Vorlaufs (carryUnasked), und
     * der Hinweis selbst gilt nie als behoben.
     */
    private const UNASKED_FINDING = 'own_devices_unasked';

    /** Befunde über gekoppelte Geräte; ihre Gerätelisten sind die Urteile des Vorlaufs. */
    private const DEVICE_FINDING_PREFIX = 'own_devices_';

    /**
     * Sichtbar, aber ohne Verbindung (build 111). Fehlt der Hinweis in einem Lauf, heißt das
     * nicht, dass die Verbindung steht (carryNoConnection).
     */
    private const NO_CONNECTION_FINDING = 'own_devices_no_connection';

    /** So viele Geräte nennt eine Änderungsmeldung beim Namen; die übrigen werden gezählt. */
    public const NAMED_DEVICES = 3;

    /**
     * Baut die Momentaufnahme eines Laufs.
     *
     * @param array<int, array{nodeId: int, name: string, visible: bool, sleepy?: bool|null}> $devices
     * @param array<int, string> $borderRouters
     * Befunde, die je Präfix oder Route auftreten, tragen ein „subject"; ihr Schlüssel
     * ist dann "<id>@<subject>". Sonst verschmölzen zwei veraltete Routen zu einem
     * Eintrag, und das Auftauchen der zweiten bliebe ungemeldet.
     *
     * @param array<int, array{severity: string, id: string, params: array<string, string>, subject?: string}> $findings
     * @param array<string, int> $noConnection sichtbare Geräte ohne Verbindung, seit wann (build 111)
     * @return array{version: int, time: int, devices: array<int, array{nodeId: int, name: string, visible: bool}>, borderRouters: array<int, string>, findings: array<string, string>, findingTitles: array<string, string>}
     */
    public static function snapshot(array $devices, array $borderRouters, array $findings, int $time, array $noConnection = []): array
    {
        // „sleepy" wandert mit in die Momentaufnahme, weil ein vermisstes Gerät nichts
        // mehr annonciert: Ob es auf Batterie läuft, weiß nur der Lauf, in dem es sich
        // zuletzt gemeldet hat (Forum t/144417). Für den Vergleich zählt es nicht.
        $slim = [];
        foreach ($devices as $device) {
            $slim[] = [
                'nodeId'  => (int)$device['nodeId'],
                'name'    => (string)$device['name'],
                'visible' => (bool)$device['visible'],
                'sleepy'  => isset($device['sleepy']) ? (bool)$device['sleepy'] : null,
                // Der Host ebenso: Ein Gerät, das sich für Symcon nicht mehr meldet, ist nur
                // über ihn unter den Annoncen anderer Systeme wiederzufinden (build 43).
                'host'    => isset($device['host']) && $device['host'] !== '' ? (string)$device['host'] : null,
                // Und die IPv4, unter der es zuletzt über einen anderen Dienst geantwortet
                // hat: Fehlt diese Antwort im nächsten Lauf, wird dort direkt nachgefragt,
                // statt das Gerät sofort für unerreichbar zu erklären (build 63).
                'aliveAt' => self::ipv4Only($device['aliveAddresses'] ?? []),
            ];
        }

        $routers = array_values(array_unique(array_map('strval', $borderRouters)));
        sort($routers);

        $severities  = [];
        $titles      = [];
        $deviceLists = [];
        foreach ($findings as $finding) {
            if (in_array((string)$finding['id'], self::UNTRACKED_FINDINGS, true)) {
                continue;
            }
            $id               = (string)$finding['id'];
            $id               = in_array($id, self::UNTESTED_FINDINGS, true) ? self::UNTESTED_FINDINGS[0] : $id;
            $key              = $id . (isset($finding['subject']) ? '@' . $finding['subject'] : '');
            $severities[$key] = (string)$finding['severity'];
            if (isset($finding['title']) && $finding['title'] !== '') {
                $titles[$key] = (string)$finding['title'];
            }
            // Die Geräte eines Befunds wandern mit wie sein Titel: Beim behobenen Befund
            // stehen sie sonst nirgends mehr (build 62).
            if (isset($finding['devices']) && is_array($finding['devices']) && $finding['devices'] !== []) {
                $deviceLists[$key] = array_values(array_map('strval', $finding['devices']));
            }
        }
        ksort($severities);
        ksort($titles);
        ksort($deviceLists);

        $open = [];
        foreach ($devices as $device) {
            if (isset($noConnection[SymconInventory::deviceKey($device)])) {
                $open[] = DiagnosisEngine::nodeLabel($device, false);
            }
        }

        return [
            'version'        => self::VERSION,
            'time'           => $time,
            'devices'        => $slim,
            'borderRouters'  => $routers,
            'findings'       => $severities,
            'findingTitles'  => $titles,
            'findingDevices' => $deviceLists,
            'noConnection'   => $noConnection,
            // Dieselben Geräte in der Schreibweise der Befundlisten, für carryNoConnection
            'noConnectionDevices' => $open,
        ];
    }

    /**
     * Die Momentaufnahme, die nach einem Lauf gespeichert wird. Ein stummer Lauf
     * (mDNS tot) hat nichts über Geräte, Border Router und die übrigen Befunde
     * erfahren — er übernimmt deshalb den Stand des Vorlaufs und ergänzt nur den
     * Ausfall. Sonst meldete ein einzelner Aussetzer alle Befunde als behoben und
     * der nächste gute Lauf alle wieder als neu (Review 17.09.2026).
     *
     * @param array<string, mixed>|null $previous
     * @param array<string, mixed> $snapshot
     * @return array<string, mixed>
     */
    public static function carryOver(?array $previous, array $snapshot): array
    {
        if ($previous === null || ($previous['version'] ?? null) !== self::VERSION) {
            return $snapshot;
        }
        if (!isset($snapshot['findings'][self::SILENT_FINDING])) {
            return self::carrySticky($previous, self::carryUnmeasured($previous, self::carryNoConnection($previous, self::carryUnasked($previous, self::carryUntested($previous, $snapshot)))));
        }

        $carried                                   = $previous;
        $carried['time']                           = $snapshot['time'];
        $carried['findings'][self::SILENT_FINDING] = $snapshot['findings'][self::SILENT_FINDING];
        if (isset($snapshot['findingTitles'][self::SILENT_FINDING])) {
            $carried['findingTitles'][self::SILENT_FINDING] = $snapshot['findingTitles'][self::SILENT_FINDING];
        }
        ksort($carried['findings']);
        if (isset($carried['findingTitles'])) {
            ksort($carried['findingTitles']);
        }

        return $carried;
    }

    /**
     * Ein Lauf ohne Systembefehle übernimmt alle Präfix- und Routenbefunde des Vorlaufs,
     * die ihm fehlen (UNMEASURED_FINDINGS). Der Hinweis selbst bleibt die einzige
     * Änderung; der nächste Lauf mit Systembefehlen urteilt wieder selbst.
     *
     * @param array<string, mixed> $previous
     * @param array<string, mixed> $snapshot
     * @return array<string, mixed>
     */
    private static function carryUnmeasured(array $previous, array $snapshot): array
    {
        $unmeasured = false;
        foreach (self::UNMEASURED_FINDINGS as $id) {
            $unmeasured = $unmeasured || isset($snapshot['findings'][$id]);
        }
        if (!$unmeasured) {
            return $snapshot;
        }
        foreach ($previous['findings'] ?? [] as $oldKey => $severity) {
            $oldKey   = (string)$oldKey;
            $measured = false;
            foreach (self::MEASURED_PREFIXES as $prefix) {
                $measured = $measured || str_starts_with($oldKey, $prefix);
            }
            if (!$measured || isset($snapshot['findings'][$oldKey])) {
                continue;
            }
            $snapshot['findings'][$oldKey] = $severity;
            if (isset($previous['findingTitles'][$oldKey])) {
                $snapshot['findingTitles'][$oldKey] = $previous['findingTitles'][$oldKey];
            }
            if (isset($previous['findingDevices'][$oldKey])) {
                $snapshot['findingDevices'][$oldKey] = $previous['findingDevices'][$oldKey];
            }
        }
        ksort($snapshot['findings']);
        if (isset($snapshot['findingTitles'])) {
            ksort($snapshot['findingTitles']);
        }
        if (isset($snapshot['findingDevices'])) {
            ksort($snapshot['findingDevices']);
        }

        return $snapshot;
    }

    /**
     * Ein Thread-Netz, dessen Erreichbarkeit dieser Lauf nicht testen konnte, übernimmt
     * die Aussage des Vorlaufs für genau dieses Präfix (build 64). „Ungetestet" ist das
     * Fehlen einer Aussage: Am nuc schickte ein Handlauf ohne Ping-Ergebnis „Neuer
     * Befund" und der nächste „Behoben" — zwei Meldungen ohne Inhalt; und ein roter
     * „nicht erreichbar" wäre durch einen ungetesteten Lauf als behoben erschienen.
     * Hatte der Vorlauf keine Aussage zu dem Präfix, bleibt der Hinweis stehen.
     *
     * @param array<string, mixed> $previous
     * @param array<string, mixed> $snapshot
     * @return array<string, mixed>
     */
    private static function carryUntested(array $previous, array $snapshot): array
    {
        foreach (array_keys($snapshot['findings'] ?? []) as $key) {
            if (!in_array(self::findingId((string)$key), self::UNTESTED_FINDINGS, true)) {
                continue;
            }
            $subject = substr((string)$key, strlen(self::findingId((string)$key)) + 1);
            $earlier = [];
            foreach ($previous['findings'] ?? [] as $oldKey => $severity) {
                $oldKey = (string)$oldKey;
                if (in_array(self::findingId($oldKey), self::REACHABILITY_FINDINGS, true)
                    && $oldKey === self::findingId($oldKey) . '@' . $subject) {
                    $earlier[$oldKey] = $severity;
                }
            }
            if ($earlier === []) {
                continue;
            }
            unset($snapshot['findings'][$key], $snapshot['findingTitles'][$key], $snapshot['findingDevices'][$key]);
            foreach ($earlier as $oldKey => $severity) {
                $snapshot['findings'][$oldKey] = $severity;
                if (isset($previous['findingTitles'][$oldKey])) {
                    $snapshot['findingTitles'][$oldKey] = $previous['findingTitles'][$oldKey];
                }
            }
        }
        ksort($snapshot['findings']);
        if (isset($snapshot['findingTitles'])) {
            ksort($snapshot['findingTitles']);
        }

        return $snapshot;
    }

    /**
     * Geräte, nach deren Namen dieser Lauf nicht fragen konnte, bleiben in dem Befund, in
     * dem der Vorlauf sie führte. Hatten alle ein Urteil, entfällt der Hinweis in der
     * Momentaufnahme. Ist eines ohne Urteil dabei (im Vorlauf noch sichtbar), bleibt er
     * samt Titel und ganzer Geräteliste stehen und wird gemeldet, die alten Urteile aber
     * auch. Der Bericht zeigt in beiden Fällen den aktuellen Lauf.
     *
     * @param array<string, mixed> $previous
     * @param array<string, mixed> $snapshot
     * @return array<string, mixed>
     */
    private static function carryUnasked(array $previous, array $snapshot): array
    {
        $unasked = array_map('strval', $snapshot['findingDevices'][self::UNASKED_FINDING] ?? []);
        if (!isset($snapshot['findings'][self::UNASKED_FINDING]) || $unasked === []) {
            return $snapshot;
        }
        $open = $unasked;
        foreach ($previous['findings'] ?? [] as $oldKey => $severity) {
            $oldKey = (string)$oldKey;
            if ($oldKey === self::UNASKED_FINDING
                || !str_starts_with($oldKey, self::DEVICE_FINDING_PREFIX)
                || $severity === DiagnosisEngine::SEVERITY_OK) {
                continue;
            }
            $carried = self::sameDevices(array_map('strval', $previous['findingDevices'][$oldKey] ?? []), $unasked);
            if ($carried === []) {
                continue;
            }
            if (!isset($snapshot['findings'][$oldKey])) {
                $snapshot['findings'][$oldKey] = $severity;
                if (isset($previous['findingTitles'][$oldKey])) {
                    $snapshot['findingTitles'][$oldKey] = $previous['findingTitles'][$oldKey];
                }
            }
            $snapshot['findingDevices'][$oldKey] = array_values(array_unique(array_merge(
                array_map('strval', $snapshot['findingDevices'][$oldKey] ?? []),
                $carried
            )));
            $open = array_values(array_diff($open, $carried));
        }
        if ($open === []) {
            unset(
                $snapshot['findings'][self::UNASKED_FINDING],
                $snapshot['findingTitles'][self::UNASKED_FINDING],
                $snapshot['findingDevices'][self::UNASKED_FINDING]
            );
        }
        foreach (['findings', 'findingTitles', 'findingDevices'] as $field) {
            if (isset($snapshot[$field])) {
                ksort($snapshot[$field]);
            }
        }

        return $snapshot;
    }

    /**
     * Ein Gerät aus own_devices_no_connection bleibt dort, solange sein Abo hängt (build 112,
     * Code-Review 27.12.2026). Der Hinweis fehlt auch, wenn die Zählung nach einem Neustart
     * von Symcon neu beginnt oder die Ansage einen Lauf lang ausbleibt; daraus wurde „Behoben“
     * und einen Lauf später „Neuer Befund“. Behoben ist er erst mit einem Abo auf OK oder
     * frischen Werten, dann fällt das Gerät aus `noConnectionDevices`.
     *
     * @param array<string, mixed> $previous
     * @param array<string, mixed> $snapshot
     * @return array<string, mixed>
     */
    private static function carryNoConnection(array $previous, array $snapshot): array
    {
        $key = self::NO_CONNECTION_FINDING;
        if (!isset($previous['findings'][$key])) {
            return $snapshot;
        }
        $held = self::sameDevices(
            array_map('strval', $previous['findingDevices'][$key] ?? []),
            array_map('strval', $snapshot['noConnectionDevices'] ?? [])
        );
        if ($held === []) {
            return $snapshot;
        }
        if (!isset($snapshot['findings'][$key])) {
            $snapshot['findings'][$key] = $previous['findings'][$key];
            if (isset($previous['findingTitles'][$key])) {
                $snapshot['findingTitles'][$key] = $previous['findingTitles'][$key];
            }
        }
        $snapshot['findingDevices'][$key] = array_values(array_unique(array_merge(
            array_map('strval', $snapshot['findingDevices'][$key] ?? []),
            $held
        )));
        foreach (['findings', 'findingTitles', 'findingDevices'] as $field) {
            if (isset($snapshot[$field])) {
                ksort($snapshot[$field]);
            }
        }

        return $snapshot;
    }

    /**
     * Welche Geräte aus $current schon in $old standen, in der Schreibweise von $current.
     * Der Name kommt aus dem Objektbaum und kann sich zwischen zwei Läufen ändern (build 109);
     * dann entscheidet die Node-ID. Tragen mehrere aktuelle Geräte dieselbe (zwei Controller),
     * zählt nur der gleiche Name.
     *
     * @param array<int, string> $old „Name (Id 7)"
     * @param array<int, string> $current
     * @return array<int, string>
     */
    private static function sameDevices(array $old, array $current): array
    {
        $node = static fn(string $label): ?int => preg_match('/\(Id (\d+)\)$/', $label, $match) === 1 ? (int)$match[1] : null;

        $currentNodes = array_map($node, $current);
        $same         = [];
        foreach ($old as $label) {
            if (in_array($label, $current, true)) {
                $same[] = $label;
                continue;
            }
            $hits = $node($label) === null ? [] : array_keys($currentNodes, $node($label), true);
            if (count($hits) === 1) {
                $same[] = $current[$hits[0]];
            }
        }

        return array_values(array_unique($same));
    }

    /**
     * Ein Befund aus STICKY_FINDINGS, der in diesem Lauf fehlt, bleibt mit Titel und
     * Geräten aus dem Vorlauf stehen. Der Bericht zeigt weiter den aktuellen Stand;
     * nur die Änderungsmeldung schweigt.
     *
     * @param array<string, mixed> $previous
     * @param array<string, mixed> $snapshot
     * @return array<string, mixed>
     */
    private static function carrySticky(array $previous, array $snapshot): array
    {
        foreach (self::STICKY_FINDINGS as $key) {
            if (isset($snapshot['findings'][$key]) || !isset($previous['findings'][$key])) {
                continue;
            }
            $snapshot['findings'][$key] = $previous['findings'][$key];
            foreach (['findingTitles', 'findingDevices'] as $field) {
                if (isset($previous[$field][$key])) {
                    $snapshot[$field][$key] = $previous[$field][$key];
                    ksort($snapshot[$field]);
                }
            }
        }
        ksort($snapshot['findings']);

        return $snapshot;
    }

    /**
     * Ermittelt die Änderungen zwischen zwei Momentaufnahmen.
     *
     * Der erste Lauf (kein oder unbrauchbarer Vorgänger) meldet nichts — sonst
     * käme beim Einrichten des Moduls eine Flut von "neu"-Meldungen.
     *
     * @param array<string, mixed>|null $old
     * @param array<string, mixed> $new
     * @return array<int, array{id: string, params: array<string, string>}>
     */
    public static function diff(?array $old, array $new): array
    {
        if ($old === null || ($old['version'] ?? null) !== self::VERSION) {
            return [];
        }

        $changes = [];

        // --- Geräte -------------------------------------------------------
        $oldDevices = [];
        foreach ($old['devices'] ?? [] as $device) {
            $oldDevices[(int)($device['nodeId'] ?? 0)] = $device;
        }
        foreach ($new['devices'] ?? [] as $device) {
            $nodeId = (int)($device['nodeId'] ?? 0);
            if (!isset($oldDevices[$nodeId])) {
                continue; // erstmals gesehen (frisch gekoppelt) — keine Änderungsmeldung
            }
            $wasVisible = (bool)($oldDevices[$nodeId]['visible'] ?? false);
            $isVisible  = (bool)($device['visible'] ?? false);
            if ($wasVisible === $isVisible) {
                continue;
            }
            $changes[] = [
                'id'     => $isVisible ? 'device_reappeared' : 'device_disappeared',
                'params' => [
                    'name' => (string)($device['name'] ?? ''),
                    'node' => (string)$nodeId,
                ],
            ];
        }

        // --- Border Router ------------------------------------------------
        $oldRouters = array_map('strval', $old['borderRouters'] ?? []);
        $newRouters = array_map('strval', $new['borderRouters'] ?? []);
        // Verglichen wird der ungekürzte Schlüssel, angezeigt der begrenzte Name
        foreach (array_diff($oldRouters, $newRouters) as $name) {
            $changes[] = ['id' => 'border_router_gone', 'params' => ['name' => ForeignText::clean($name)]];
        }
        foreach (array_diff($newRouters, $oldRouters) as $name) {
            $changes[] = ['id' => 'border_router_new', 'params' => ['name' => ForeignText::clean($name)]];
        }

        // --- Befunde ------------------------------------------------------
        $rank = [
            DiagnosisEngine::SEVERITY_BLOCKER => 0,
            DiagnosisEngine::SEVERITY_NOTICE  => 1,
            DiagnosisEngine::SEVERITY_OK      => 2,
        ];
        $oldFindings = $old['findings'] ?? [];
        $newFindings = $new['findings'] ?? [];

        foreach ($newFindings as $key => $severity) {
            $newRank = $rank[$severity] ?? 2;
            if ($newRank === 2) {
                continue; // ein neuer OK-Befund ist keine Meldung wert
            }
            $oldRank = isset($oldFindings[$key]) ? ($rank[$oldFindings[$key]] ?? 2) : 2;
            if ($newRank < $oldRank) {
                $changes[] = [
                    'id'     => 'finding_new',
                    'params' => [
                        'finding'  => self::findingId((string)$key),
                        'severity' => (string)$severity,
                        'title'    => (string)($new['findingTitles'][$key] ?? $key),
                    ] + self::deviceParams($new['findingDevices'][$key] ?? []),
                ];
            }
        }
        foreach ($oldFindings as $key => $severity) {
            $oldRank = $rank[$severity] ?? 2;
            // Der Hinweis auf die ausgefallene Namensfrage endet mit dem nächsten Lauf, der
            // fragt. Was der findet, steht als eigener Befund oder als Gerätezeile da.
            if ($oldRank === 2 || $key === self::UNASKED_FINDING) {
                continue;
            }
            $newRank = isset($newFindings[$key]) ? ($rank[$newFindings[$key]] ?? 2) : 2;
            if ($newRank > $oldRank) {
                $changes[] = [
                    'id'     => 'finding_resolved',
                    'params' => [
                        'finding' => self::findingId((string)$key),
                        // Der behobene Befund fehlt im neuen Lauf — sein Titel
                        // steht deshalb nur noch in der alten Momentaufnahme.
                        'title'   => (string)($old['findingTitles'][$key] ?? $new['findingTitles'][$key] ?? $key),
                    ] + self::deviceParams($old['findingDevices'][$key] ?? []),
                ];
            }
        }

        return self::withoutCoveredDevices($changes);
    }

    /**
     * Ein Gerät, das ein neuer oder behobener Befund beim Namen nennt, braucht keine
     * eigene Zeile mehr: „ist wieder zu sehen" und „Behoben: … nicht mehr erreichbar —
     * Shelly Plug S Gen3 (Id 7)" sagten dasselbe zweimal (Burkhard 26.09.2026). Bleibt
     * der Befund stehen, weil schon ein anderes Gerät fehlt, gibt es keine Befundzeile —
     * dann ist die Gerätezeile die einzige Meldung und bleibt. Nur gezählte Geräte
     * („und 2 weitere") gelten nicht als genannt.
     *
     * @param array<int, array{id: string, params: array<string, string>}> $changes
     * @return array<int, array{id: string, params: array<string, string>}>
     */
    private static function withoutCoveredDevices(array $changes): array
    {
        $named = [];
        foreach ($changes as $change) {
            if (!in_array($change['id'], ['finding_new', 'finding_resolved'], true) || !isset($change['params']['devices'])) {
                continue;
            }
            foreach (explode(', ', $change['params']['devices']) as $label) {
                if (preg_match('/\(Id (\d+)\)$/', $label, $match) === 1) {
                    $named[(int)$match[1]] = true;
                }
            }
        }

        return array_values(array_filter(
            $changes,
            static fn(array $change): bool => !in_array($change['id'], ['device_reappeared', 'device_disappeared'], true)
                || !isset($named[(int)$change['params']['node']])
        ));
    }

    /**
     * Was der Vorlauf über den Energiesparbetrieb der Geräte wusste: Node-ID => schläft.
     * Geräte ohne Angabe fehlen in der Liste.
     *
     * @param array<string, mixed>|null $snapshot
     * @return array<int, bool>
     */
    /**
     * Die Änderungen als Liste für die Statusvariable. Das Aufzählungszeichen ist kein
     * Schmuck: Ob eine Darstellung die Zeilenumbrüche zeigt, hängt an der Option
     * „Mehrere Zeilen" der Variablen — fehlt sie, klebten die Einträge bisher aneinander
     * („… ist wieder zu sehenGerät …", Rainer 18.09.2026). So bleiben sie in jeder
     * Ansicht getrennt.
     *
     * @param array<int, string> $lines
     */
    public static function bulletList(array $lines): string
    {
        $lines = array_values(array_filter(array_map('trim', $lines), static fn(string $line): bool => $line !== ''));

        return implode("\n", array_map(static fn(string $line): string => '• ' . $line, $lines));
    }

    public static function sleepyByNode(?array $snapshot): array
    {
        $result = [];
        foreach ($snapshot['devices'] ?? [] as $device) {
            if (isset($device['sleepy'])) {
                $result[(int)($device['nodeId'] ?? 0)] = (bool)$device['sleepy'];
            }
        }

        return $result;
    }

    /**
     * Zuletzt gemerkter mDNS-Host je Node-ID aus dem Vorlauf.
     *
     * @return array<int, string>
     */
    public static function hostByNode(?array $snapshot): array
    {
        $result = [];
        foreach ($snapshot['devices'] ?? [] as $device) {
            if (isset($device['host']) && $device['host'] !== '') {
                $result[(int)($device['nodeId'] ?? 0)] = (string)$device['host'];
            }
        }

        return $result;
    }

    /**
     * Seit wann sichtbare Geräte ohne Verbindung sind, aus dem Vorlauf (build 111). Liegt der
     * Vorlauf länger als $maxGap zurück, sagt er nichts über die Zeit dazwischen (build 112):
     * Die Einträge bleiben, zählen aber ab jetzt.
     *
     * @return array<string, int> SymconInventory::deviceKey => Zeitpunkt
     */
    public static function noConnectionSince(?array $snapshot, int $now = 0, int $maxGap = PHP_INT_MAX): array
    {
        $tooOld = $now - (int)($snapshot['time'] ?? 0) > $maxGap;

        return array_map(static fn($since): int => $tooOld ? $now : (int)$since, (array)($snapshot['noConnection'] ?? []));
    }

    /**
     * Zuletzt belegte IPv4-Adressen je Node-ID aus dem Vorlauf (build 63).
     *
     * @return array<int, array<int, string>>
     */
    public static function aliveAddressesByNode(?array $snapshot): array
    {
        $result = [];
        foreach ($snapshot['devices'] ?? [] as $device) {
            $addresses = self::ipv4Only($device['aliveAt'] ?? []);
            if ($addresses !== null) {
                $result[(int)($device['nodeId'] ?? 0)] = $addresses;
            }
        }

        return $result;
    }

    /**
     * @param mixed $addresses
     * @return array<int, string>|null null, wenn keine IPv4 dabei ist
     */
    private static function ipv4Only(mixed $addresses): ?array
    {
        if (!is_array($addresses)) {
            return null;
        }
        $ipv4 = array_values(array_unique(array_filter(
            array_map('strval', $addresses),
            static fn(string $address): bool => filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
        )));

        return $ipv4 === [] ? null : $ipv4;
    }

    /**
     * Die ersten Geräte beim Namen, die übrigen als Zahl — „2 gekoppelte Geräte …" allein
     * sagte nicht, welche (Burkhard 25.09.2026). Ohne Geräte keine Parameter.
     *
     * @param mixed $devices
     * @return array<string, string>
     */
    private static function deviceParams(mixed $devices): array
    {
        if (!is_array($devices) || $devices === []) {
            return [];
        }
        $devices = array_values(array_map('strval', $devices));

        return [
            'devices' => implode(', ', array_slice($devices, 0, self::NAMED_DEVICES)),
            'more'    => (string)max(0, count($devices) - self::NAMED_DEVICES),
        ];
    }

    /** Befund-ID ohne den Gegenstand ("thread_route_stale@fd89::" → "thread_route_stale"). */
    private static function findingId(string $key): string
    {
        return explode('@', $key, 2)[0];
    }
}
