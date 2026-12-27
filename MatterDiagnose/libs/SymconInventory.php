<?php

declare(strict_types=1);

/**
 * Bringt zusammen, was Symcon über seine Matter-Geräte weiß, und was das
 * Netzwerk über sie annonciert.
 *
 * Die Angaben aus Symcon stammen aus den Konfigurationsformularen der
 * Kernmodule (Matter Controller und Matter Konfigurator) — deren Aufbau ist
 * nicht dokumentiert, deshalb wertet diese Klasse defensiv aus und liefert
 * überall dort null/leere Listen, wo das erwartete Feld fehlt.
 *
 * Reine Funktionen ohne Symcon-Aufrufe: die Formulare werden als dekodiertes
 * Array übergeben, damit die Tests mit echten Mitschnitten arbeiten können
 * (tests/fixtures/symcon/).
 */
class SymconInventory
{
    /** Matter Controller (Splitter, hält die Fabric) */
    public const GUID_CONTROLLER = '{D94BC35A-38D8-5F72-6C49-F9D4AD95DE36}';

    /** Matter Konfigurator — listet die Geräte der Fabric */
    public const GUID_CONFIGURATOR = '{6740C65A-8DBA-E62B-25CE-52C855225B70}';

    /**
     * So jung müssen die Daten eines Geräts sein, damit sie belegen, dass es arbeitet
     * (build 84). Der Shelly Dimmer am nuc meldet seinen Energiezähler jede Minute, auch
     * ohne Matter-Ansage; 15 Minuten lassen Geräten mit seltenerem Bericht Luft.
     */
    public const FRESH_DATA_SECONDS = 900;

    /**
     * So lange muss ein sichtbares Gerät ohne Verbindung sein, bevor es ein Befund ist
     * (build 111). Nach einem Neustart von Symcon stehen die Abos für Minuten auf
     * „Verbinde...“.
     */
    public const NO_CONNECTION_SECONDS = 900;

    /** Zulässiger Vorlauf eines Zeitstempels gegenüber der eigenen Uhr */
    private const FRESH_DATA_SKEW = 60;

    /**
     * Node-IDs ab diesem Wert sind keine Geräte: Der Matter-Standard hält den
     * oberen Bereich für Sonderzwecke frei (Gruppen, temporäre IDs, CASE-Tags).
     * Beobachtet an der Annonce einer SymBox: …-FFFFFFEFFFFFFFFF.
     */
    private const NODE_RESERVED_FROM = 'FFFFFFEF00000000';

    /** Dienstname der betriebsbereiten Matter-Annonce (wie MatterDiscovery::SERVICE_MATTER). */
    private const SERVICE_MATTER = '_matter._tcp.local';

    /**
     * Liest die Compressed Fabric ID aus dem Formular des Matter Controllers
     * (Label "CompressedFabric", Beschriftung "Compressed Fabric ID: <16 Hex>").
     *
     * @param array<mixed> $form dekodiertes IPS_GetConfigurationForm des Controllers
     */
    public static function fabricIdFromControllerForm(array $form): ?string
    {
        $label = self::findNode(
            $form,
            static fn(array $node): bool => ($node['name'] ?? null) === 'CompressedFabric'
        );
        if ($label === null || !is_string($label['caption'] ?? null)) {
            return null;
        }
        if (preg_match('/\b([0-9A-Fa-f]{16})\b/', $label['caption'], $match) !== 1) {
            return null;
        }

        return strtoupper($match[1]);
    }

    /**
     * Liest die Geräte der Fabric aus dem Formular des Matter Konfigurators.
     * Nur die obersten Zeilen sind Geräte — Zeilen mit "parent" beschreiben
     * einzelne Endpunkte desselben Geräts.
     *
     * "instanceId" ist 0, wenn zu dem gekoppelten Gerät (noch) keine Instanz
     * angelegt wurde; "subscription" fehlt bei Geräten ohne Abonnement.
     *
     * Die beiden Ebenen tragen verschiedene Namensarten: Die Knotenzeile heißt
     * nach dem Produkt ("KLIPPBOK water leak sensor"), die vom Anwender
     * vergebenen Symcon-Namen ("Wasserleck Sensor") stehen an den
     * Endpunkt-Unterzeilen. Beide werden gebraucht — der Produktname, um die
     * Zeile im Konfigurator wiederzufinden, die Symcon-Namen, um das Gerät
     * überhaupt zu erkennen. Sie kommen als "endpointNames" mit.
     *
     * "nameInstance" ist die Instanz, deren Objektname für das Gerät steht (0 = keine,
     * siehe withObjectName): die Geräteinstanz an Endpunkt 0, sonst die Instanz an
     * Endpunkt 1 ("nameFromEndpoint"). Höhere Endpunkte zählen nicht, dort liegen bei einer
     * Bridge die gebrückten Geräte (DIRIGERA: 10, 12, 13).
     *
     * @param array<mixed> $form dekodiertes IPS_GetConfigurationForm des Konfigurators
     * @return array<int, array{nodeId: int, name: string, vendor: string, product: string, subscription: ?string, instanceId: int, endpointNames: array<int, string>, endpointInstances: array<int, int>, nameInstance: int, nameFromEndpoint: bool}>
     */
    public static function devicesFromConfiguratorForm(array $form): array
    {
        $list = self::findNode(
            $form,
            static fn(array $node): bool => ($node['name'] ?? null) === 'Configurator'
                && ($node['type'] ?? null) === 'Configurator'
        );
        if ($list === null || !is_array($list['values'] ?? null)) {
            return [];
        }

        // Endpunktnamen je Knotenzeile einsammeln ("parent" verweist auf die Id
        // der Knotenzeile, nicht auf die Node-ID).
        // Dazu die Instanz-IDs der Endpunkte: An ihnen hängen die Variablen des
        // PowerSource-Clusters, aus denen sich Batteriebetrieb ablesen lässt — auch
        // dann, wenn das Gerät sich gerade nicht annonciert (Forum t/144417).
        //
        // Eine Unterzeile ohne "Id" ist kein Endpunkt, sondern die vorhandene Instanz des
        // Knotens: Bei Abo „Nicht gefunden" fehlt der Knotenzeile die instanceID, der
        // Konfigurator hängt die Instanz dann mit ihrem Objektpfad als Name darunter
        // (nuc, 05.10.2026, Knoten 7 → "7_0" mit #30402).
        $endpointsByRowId  = [];
        $instancesByRowId  = [];
        $ownInstanceByRowId = [];
        $instanceByEndpoint = [];
        foreach ($list['values'] as $row) {
            if (!is_array($row) || !isset($row['parent'])) {
                continue;
            }
            // Den Endpunkt trägt die Zeilenkennung („8_1"), auch bei der Unterzeile ohne "Id"
            if ((int)($row['instanceID'] ?? 0) > 0 && preg_match('/_(\d+)$/', (string)($row['id'] ?? ''), $match) === 1) {
                $instanceByEndpoint[(string)$row['parent']][(int)$match[1]] ??= (int)$row['instanceID'];
            }
            if (!isset($row['Id'])) {
                $ownInstanceByRowId[(string)$row['parent']] ??= (int)($row['instanceID'] ?? 0);
                continue;
            }
            $name = (string)($row['Name'] ?? '');
            if ($name !== '') {
                $endpointsByRowId[(string)$row['parent']][] = $name;
            }
            $endpointInstance = (int)($row['instanceID'] ?? 0);
            if ($endpointInstance > 0) {
                $instancesByRowId[(string)$row['parent']][] = $endpointInstance;
            }
        }

        $devices = [];
        foreach ($list['values'] as $row) {
            if (!is_array($row) || isset($row['parent'])) {
                continue; // Endpunkt-Unterzeile, kein eigenes Gerät
            }
            $nodeId = $row['create']['configuration']['NodeId'] ?? $row['Id'] ?? null;
            if (!is_numeric($nodeId)) {
                continue;
            }
            $subscription   = $row['Subscription'] ?? null;
            $byEndpoint     = $instanceByEndpoint[(string)($row['Id'] ?? '')] ?? [];
            $deviceInstance = (int)($row['instanceID'] ?? 0) ?: ($byEndpoint[0] ?? 0);
            $devices[]      = [
                'nodeId'        => (int)$nodeId,
                'name'          => (string)($row['Name'] ?? ''),
                'vendor'        => (string)($row['VendorName'] ?? ''),
                'product'       => (string)($row['ProductName'] ?? ''),
                'subscription'  => is_string($subscription) && $subscription !== '' ? $subscription : null,
                'instanceId'    => (int)($row['instanceID'] ?? 0) ?: ($ownInstanceByRowId[(string)($row['Id'] ?? '')] ?? 0),
                'endpointNames'     => $endpointsByRowId[(string)($row['Id'] ?? '')] ?? [],
                'endpointInstances' => $instancesByRowId[(string)($row['Id'] ?? '')] ?? [],
                'nameInstance'      => $deviceInstance ?: ($byEndpoint[1] ?? 0),
                'nameFromEndpoint'  => $deviceInstance === 0 && isset($byEndpoint[1]),
            ];
        }

        return $devices;
    }

    /**
     * Benennt ein Gerät wie im Objektbaum. Der Konfigurator nennt die Knotenzeile nach dem
     * Produkt, bei mehreren gleichen Sensoren blieb nur die Id (Forum t/144417/88). Das
     * Produkt bleibt in "product" und steht in der Geräteliste beim Hersteller.
     *
     * Eine Endpunkt-Instanz heißt ab Werk „Kontakt Sensor", und ob der Anwender sie
     * umbenannt hat, verrät der Konfigurator nicht (create.name folgt dem Objektnamen).
     * In den Befunden steht dann das Produkt dahinter, "objectName" ist der Name allein.
     *
     * @param array<string, mixed> $device aus devicesFromConfiguratorForm
     * @return array<string, mixed>
     */
    public static function withObjectName(array $device, string $objectName): array
    {
        $objectName = trim($objectName);
        $product    = trim((string)($device['product'] ?? ''));
        $product    = $product !== '' ? $product : trim((string)($device['name'] ?? ''));
        if ($objectName === '' || strcasecmp($objectName, $product) === 0) {
            return $device;
        }
        $device['product']    = $product;
        $device['objectName'] = $objectName;
        $device['name']       = ($device['nameFromEndpoint'] ?? false) === true && $product !== ''
            ? sprintf('%s [%s]', $objectName, $product)
            : $objectName;

        return $device;
    }

    /**
     * Zählt je Gerät, in wie vielen Matter-Fabrics es steckt.
     *
     * Warum das zählt: Die Fabric-Tabelle eines Geräts ist begrenzt (der
     * Standard verlangt mindestens fünf Plätze, die meisten Geräte haben genau
     * fünf). Ist sie voll, schlägt jede weitere Kopplung fehl, ohne dass die
     * Fehlermeldung auf die Ursache zeigt.
     *
     * Verbindendes Merkmal über Fabrics hinweg ist der SRV-Host der Annonce —
     * die Node-ID wird je Fabric neu vergeben und taugt dafür nicht. Ohne eigene
     * Fabric-ID lässt sich das eigene Gerät nicht identifizieren; ohne SRV-Host
     * (Annonce ohne SRV-Datensatz) bleibt die Belegung unbekannt.
     *
     * Der gelieferte Wert ist eine Untergrenze: gezählt wird, was gerade
     * annonciert wird. Das ist für eine Warnung die richtige Richtung — sie
     * schlägt nie zu früh an.
     *
     * @param array<int, array{nodeId: int, ...}> $known
     * @param array<int, array{instance: string, host?: string, ...}> $operational
     * @return array<int, int|null> Node-ID => Zahl der Fabrics (null = unbekannt)
     */
    public static function fabricUsage(array $known, array $operational, ?string $ownFabric): array
    {
        if ($ownFabric === null) {
            return [];
        }
        $ownFabric = strtoupper($ownFabric);

        // Node-Hex der eigenen Fabric => Knoten, und Knoten => Menge der Fabrics. Ein Knoten
        // ist Host plus Port: Die DIRIGERA trägt auf 5541 ihren Controller neben der Bridge
        // (build 70) — dessen Fabric belegt keinen Platz in der Tabelle der Bridge.
        $ownHostByNode  = [];
        $fabricsByHost  = [];
        foreach ($operational as $announcement) {
            $parsed = self::parseOperationalName((string)($announcement['instance'] ?? ''));
            if ($parsed === null || ($announcement['controller'] ?? null) !== null) {
                continue;
            }
            $host = self::nodeKey($announcement);
            if ($host === '') {
                continue;
            }
            $fabricsByHost[$host][$parsed['fabric']] = true;
            if ($parsed['fabric'] === $ownFabric) {
                $ownHostByNode[$parsed['node']] ??= $host;
            }
        }

        $usage = [];
        foreach ($known as $device) {
            $nodeId = (int)($device['nodeId'] ?? 0);
            $host   = $ownHostByNode[self::nodeHex($nodeId)] ?? null;
            $usage[$nodeId] = $host === null ? null : count($fabricsByHost[$host]);
        }

        return $usage;
    }

    /**
     * Rückfallweg, wenn das Konfigurator-Formular nicht auswertbar ist: die
     * Geräteinstanzen selbst. Mehrere Endpunkt-Instanzen derselben Node werden
     * zu einer Zeile zusammengefasst (die mit der kleinsten Instanz-ID gewinnt,
     * damit das Ergebnis unabhängig von der Aufzählungsreihenfolge ist).
     *
     * @param array<int, array{instanceId: int, name: string, nodeId: int}> $instances
     * @return array<int, array{nodeId: int, name: string, vendor: string, product: string, subscription: ?string, instanceId: int}>
     */
    public static function devicesFromInstances(array $instances): array
    {
        $byNode = [];
        foreach ($instances as $instance) {
            $nodeId = (int)($instance['nodeId'] ?? 0);
            if ($nodeId <= 0) {
                continue;
            }
            $instanceId = (int)($instance['instanceId'] ?? 0);
            if (isset($byNode[$nodeId]) && $byNode[$nodeId]['instanceId'] <= $instanceId) {
                continue;
            }
            $byNode[$nodeId] = [
                'nodeId'       => $nodeId,
                'name'         => (string)($instance['name'] ?? ''),
                'vendor'       => '',
                'product'      => '',
                'subscription' => null,
                'instanceId'   => $instanceId,
            ];
        }
        ksort($byNode);

        return array_values($byNode);
    }

    /**
     * Instanznamen der eigenen, sichtbaren Geräte ohne Schlafangabe — für eine gezielte
     * TXT-Nachfrage. MYGGBETT und KLIPPBOK kamen im nuc-Dump (18.09.2026) ohne TXT an, und
     * Batteriewerte führt Symcon für sie nicht; nur die Annonce sagt, dass sie schlafen.
     *
     * @param array<int, array{nodeId: int, visible?: bool, sleepy?: bool|null}> $known
     * @param array<int, array{instance: string, sleepy?: bool|null}> $operational
     * @param array<int, string> $ownFabrics Compressed Fabric IDs der eigenen Controller
     * @return array<int, string>
     */
    public static function instancesWithoutSleepInfo(array $known, array $operational, array $ownFabrics): array
    {
        $fabrics = array_map('strtoupper', $ownFabrics);
        if ($fabrics === []) {
            return [];
        }
        $wanted = [];
        foreach ($known as $device) {
            if (($device['visible'] ?? false) === true && ($device['sleepy'] ?? null) === null) {
                $wanted[self::nodeHex((int)$device['nodeId'])] = true;
            }
        }
        $result = [];
        foreach ($operational as $announcement) {
            $parsed = self::parseOperationalName((string)($announcement['instance'] ?? ''));
            if ($parsed === null || !in_array($parsed['fabric'], $fabrics, true) || !isset($wanted[$parsed['node']])) {
                continue;
            }
            if (($announcement['sleepy'] ?? null) === null) {
                $result[] = (string)$announcement['instance'];
            }
        }

        return array_values(array_unique($result));
    }

    /**
     * Läuft das Gerät auf Batterie? Erkennbar an den Variablen des
     * PowerSource-Clusters: Ein Batteriegerät hat `PowerSource_Bat…`-Werte
     * (Ladezustand, Restkapazität, Wechsel nötig), eine Steckdose nicht.
     *
     * Das ist die belastbarere Quelle als die mDNS-Annonce, denn sie steht in
     * Symcon und gilt auch für ein Gerät, das sich gerade nicht meldet.
     *
     * Das Gesamtgerät stellt die Endpunktnummer voran (`E5_PowerSource_Bat…` am FP300),
     * eine Endpunkt-Instanz nicht. Ohne das Präfix fand die Erkennung bei Gesamtgeräten
     * nie etwas (Forum t/144417/78, build 107).
     *
     * @param array<int, string> $idents Idents der Variablen aller Endpunkte des Geräts
     */
    public static function batteryFromVariables(array $idents): bool
    {
        foreach ($idents as $ident) {
            if (preg_match('/^(?:E\d+_)?PowerSource_Bat/i', $ident) === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * Instanzen, an denen die Batteriewerte eines Geräts hängen können: das Gesamtgerät
     * und jede Endpunkt-Instanz. Beim BILRESA am nuc liegen sie am Gesamtgerät, die beiden
     * Tasten haben eigene Instanzen ohne Batteriewerte (build 107).
     *
     * @param array<string, mixed> $device Gerät aus devicesFromConfiguratorForm
     * @return array<int, int>
     */
    public static function batteryInstances(array $device): array
    {
        $instances = [(int)($device['instanceId'] ?? 0)];
        foreach ((array)($device['endpointInstances'] ?? []) as $instanceId) {
            $instances[] = (int)$instanceId;
        }

        return array_values(array_unique(array_filter($instances, static fn(int $id): bool => $id > 0)));
    }

    /**
     * Fasst Geräte zusammen, die mehrfach gelistet sind — etwa weil zwei
     * Konfiguratoren am selben Controller hängen. Die Zeile, zu der eine Instanz
     * angelegt ist, gewinnt (sie liefert das Alter der letzten Daten); sortiert
     * nach Node-ID, damit das Ergebnis nicht von der Reihenfolge abhängt.
     *
     * @param array<int, array{nodeId: int, instanceId?: int}> $devices
     * @return array<int, array{nodeId: int, instanceId?: int}>
     */
    public static function uniqueDevices(array $devices): array
    {
        $byNode = [];
        foreach ($devices as $device) {
            $nodeId = (int)$device['nodeId'];
            if (!isset($byNode[$nodeId]) || ((int)($byNode[$nodeId]['instanceId'] ?? 0) === 0 && (int)($device['instanceId'] ?? 0) > 0)) {
                $byNode[$nodeId] = $device;
            }
        }
        ksort($byNode);

        return array_values($byNode);
    }

    /**
     * Eigene Geräte, die sich zwar im Netz melden, aber nicht für Symcon: unsichtbar in
     * der eigenen Fabric, doch ihr (zuletzt gemerkter) Host annonciert unter fremden
     * Fabrics. Loerdys GRILLPLATS (t/144417): Apple Home und Home Assistant sahen sie,
     * nur die Ansage für Symcon fehlte — „melden sich nicht" konnte nicht sagen, ob das
     * Gerät tot ist oder nur die Symcon-Kopplung hakt.
     *
     * @param array<int, array{nodeId: int, visible?: bool, host?: ?string}> $known
     * @param array<int, array{instance: string, host?: string}> $operational
     * @param array<int, string> $ownFabrics Compressed Fabric IDs der eigenen Controller
     * @return array<int, int> Node-ID => Zahl der fremden Systeme, für die sich das Gerät meldet
     */
    public static function silentForSymcon(array $known, array $operational, array $ownFabrics): array
    {
        $own          = array_map('strtoupper', $ownFabrics);
        $fabricsByHost = [];
        foreach ($operational as $device) {
            $parsed = self::parseOperationalName((string)($device['instance'] ?? ''));
            $host   = strtolower(trim((string)($device['host'] ?? '')));
            if ($parsed === null || $parsed['reserved'] || $host === '' || in_array($parsed['fabric'], $own, true)
                || ($device['controller'] ?? null) !== null) {
                continue;
            }
            $fabricsByHost[$host][$parsed['fabric']] = true;
        }

        $result = [];
        foreach ($known as $device) {
            $host = strtolower(trim((string)($device['host'] ?? '')));
            if (($device['visible'] ?? false) === true || $host === '' || !isset($fabricsByHost[$host])) {
                continue;
            }
            $result[(int)$device['nodeId']] = count($fabricsByHost[$host]);
        }

        return $result;
    }

    /**
     * Eigene Geräte, die erst die Frage nach ihrem Namen sichtbar gemacht hat (build 98).
     *
     * CrushedBonez (Discord #matter, 10.11.2026): Auf die Suche nach `_matter._tcp` sagte
     * niemand seine 12 Thread-Geräte an, erst die namentliche Nachfrage brachte sie, alle
     * von einer Quelle. Symcon führte sie als „Nicht gefunden“, das Modul als sichtbar.
     * Wer so sichtbar wurde, trägt deshalb die Quelle der Antwort mit sich; die Bewertung
     * macht daraus einen Hinweis, wenn Symcon das Gerät nicht findet.
     *
     * @param array<int, array{nodeId: int, visible?: bool}> $before Abgleich vor der Nachfrage
     * @param array<int, array{nodeId: int, visible?: bool}> $after Abgleich danach
     * @param array<int, array{instance: string, source?: string}> $operational
     * @param array<int, string> $ownFabrics Compressed Fabric IDs der eigenen Controller
     * Schlüssel ist Fabric plus Knoten (deviceKey, build 102): Die Geräteliste ist die
     * Verkettung aller Matter Controller, und Node-IDs wiederholen sich je Fabric. Mit der
     * Node-ID allein bekam auch der gleichnamige Knoten des anderen Controllers die
     * Markierung (Code-Review 10.11.2026).
     *
     * @return array<string, string> deviceKey => Quelle der Ansage („?“, wenn sie sich nicht zuordnen lässt)
     */
    public static function foundByName(array $before, array $after, array $operational, array $ownFabrics): array
    {
        $own     = array_map('strtoupper', $ownFabrics);
        $sources = [];
        foreach ($operational as $device) {
            $parsed = self::parseOperationalName((string)($device['instance'] ?? ''));
            $source = trim((string)($device['source'] ?? ''));
            if ($parsed === null || $parsed['reserved'] || $source === '' || !in_array($parsed['fabric'], $own, true)) {
                continue;
            }
            $sources[$parsed['fabric'] . '-' . $parsed['node']] ??= $source;
            // Für Geräte ohne bekannte Fabric bleibt nur der Knoten
            $sources[$parsed['node']] ??= $source;
        }

        $invisible = [];
        foreach ($before as $device) {
            if (($device['visible'] ?? false) !== true) {
                $invisible[self::deviceKey($device)] = true;
            }
        }

        $result = [];
        foreach ($after as $device) {
            $key = self::deviceKey($device);
            if (!isset($invisible[$key]) || ($device['visible'] ?? false) !== true) {
                continue;
            }
            $result[$key] = $sources[$key] ?? '?';
        }

        return $result;
    }

    /**
     * Schlüssel eines gekoppelten Geräts über alle Controller hinweg (build 102):
     * `<Fabric>-<Knoten>` wie im Betriebsnamen, ohne bekannte Fabric nur der Knoten.
     *
     * @param array{nodeId?: int, fabric?: ?string} $device
     */
    public static function deviceKey(array $device): string
    {
        $fabric = strtoupper(trim((string)($device['fabric'] ?? '')));
        $node   = self::nodeHex((int)($device['nodeId'] ?? 0));

        return $fabric === '' ? $node : $fabric . '-' . $node;
    }

    /**
     * Was ein Wert der Abo-Spalte bedeutet (build 100): `ok` (Abo steht), `pending`
     * (Verbindungsaufbau läuft, ein Übergang ohne Urteil), `none` (leer oder „Unbekannt“:
     * zum Knoten gibt es keine Instanz, also kein Abo) und `failed` für jeden anderen Text.
     *
     * Die Spalte ist lokalisiert, nur `OK!` und `OK (ICD)` bleiben englisch. Belegt sind
     * „Nicht gefunden“, „Verbinde...“ und „Unbekannt“ von den Anlagen, `Connecting...` und
     * `Not found` aus dem String-Pool des Kernels. `Unknown` ist die vermutete englische
     * Fassung von „Unbekannt“ und unbelegt; als `none` führt sie zu keinem Befund.
     */
    public static function subscriptionState(?string $subscription): string
    {
        $text = strtolower(trim((string)$subscription));
        if ($text === '' || $text === 'unbekannt' || $text === 'unknown') {
            return 'none';
        }
        if (str_starts_with($text, 'ok')) {
            return 'ok';
        }
        if (str_starts_with($text, 'verbinde') || str_starts_with($text, 'connecting')) {
            return 'pending';
        }

        return 'failed';
    }

    /**
     * Seit wann ist ein Gerät im Netz sichtbar, ohne dass Symcon eine Verbindung hat
     * (build 111, Slummi t/142087/1235: Power Strip seit Tagen auf „Verbinde...“)? Der
     * Zeitpunkt des Vorlaufs bleibt, solange der Zustand anhält; sonst fällt der Eintrag weg.
     *
     * Nicht dabei sind Geräte mit frischen Daten, schlafende und solche ohne Schlafangabe
     * (sie dürfen auf sich warten lassen). Beginnen kann die Zählung nur bei einem sichtbaren
     * Gerät, das nicht schon in own_devices_found_by_name steht. Läuft sie, übersteht sie
     * eine Lücke in der Ansage (build 112): Das Abo hängt ja weiter. Ein Neustart von Symcon
     * stellt den Zeitpunkt auf jetzt, der Eintrag selbst bleibt.
     *
     * @param array<int, array<string, mixed>> $devices
     * @param array<string, int> $remembered deviceKey => Zeitpunkt aus dem Vorlauf
     * @return array<string, int> deviceKey => Zeitpunkt
     */
    public static function noConnectionSince(array $devices, array $remembered, int $now, int $kernelStart): array
    {
        $since = [];
        foreach ($devices as $device) {
            $state = self::subscriptionState($device['subscription'] ?? null);
            if (($device['sleepy'] ?? null) !== false
                || ($device['freshData'] ?? false) === true
                || !in_array($state, ['pending', 'failed'], true)) {
                continue;
            }
            $key       = self::deviceKey($device);
            $ownNotice = $state === 'failed' && trim((string)($device['foundByName'] ?? '')) !== '';
            if (!isset($remembered[$key]) && (($device['visible'] ?? false) !== true || $ownNotice)) {
                continue;
            }
            $earlier     = $remembered[$key] ?? $now;
            $since[$key] = $earlier > $now || $earlier < $kernelStart ? $now : $earlier;
        }

        return $since;
    }

    /** Hält der Zustand lange genug an, um kein Übergang mehr zu sein? */
    public static function connectionStuck(?int $since, int $now): bool
    {
        return $since !== null && $now - $since >= self::NO_CONNECTION_SECONDS;
    }

    /**
     * Was Symcons Abo-Spalte über Batteriebetrieb sagt: „OK (ICD)" ist ein
     * Energiesparknoten, „OK!"/„OK" keiner; jeder andere Zustand sagt nichts.
     * Verlässlicher als die SII-Schwelle aus dem TXT — Rainers Aqara-Wandschalter
     * (Netz) annonciert lange Intervalle, Symcon führt ihn ohne ICD (build 45).
     */
    public static function sleepyFromSubscription(?string $subscription): ?bool
    {
        $subscription = trim((string)$subscription);
        if (stripos($subscription, 'OK') !== 0) {
            return null;
        }

        return stripos($subscription, 'ICD') !== false;
    }

    /**
     * Zerlegt den Instanznamen einer betriebsbereiten Matter-Annonce:
     * "<Compressed Fabric ID>-<Node ID>._matter._tcp.local", beide 16-stellig hex.
     *
     * Node bleibt bewusst als Hex-String erhalten — 64-Bit-Node-IDs wie
     * FFFFFFEFFFFFFFFF überschreiten PHP_INT_MAX und würden als Float ungenau.
     *
     * @return array{fabric: string, node: string, reserved: bool}|null
     */
    public static function parseOperationalName(string $instance): ?array
    {
        if (preg_match('/^([0-9A-Fa-f]{16})-([0-9A-Fa-f]{16})\./', $instance, $match) !== 1) {
            return null;
        }
        $node = strtoupper($match[2]);

        return [
            'fabric'   => strtoupper($match[1]),
            'node'     => $node,
            'reserved' => strcmp($node, self::NODE_RESERVED_FROM) >= 0,
        ];
    }

    /**
     * Belegt der jüngste Zeitstempel unter den Variablen eines Geräts, dass es gerade Daten
     * an Symcon liefert (build 84)? 0 heißt „keine Variable“, ein Wert weit in der Zukunft
     * belegt nichts.
     */
    public static function freshData(int $updated, int $now): bool
    {
        return $updated > 0 && $updated <= $now + self::FRESH_DATA_SKEW && $now - $updated <= self::FRESH_DATA_SECONDS;
    }

    /**
     * Betriebsnamen der vermissten eigenen Geräte — für eine gezielte Nachfrage.
     *
     * Der Name eines Knotens steht fest: `<Compressed Fabric ID>-<Node ID>._matter._tcp`,
     * beides kennt Symcon. Statt sich darauf zu verlassen, dass der Dienst-Durchlauf
     * jede Annonce einsammelt, wird nach dem fehlenden Eintrag namentlich gefragt. Ein
     * Responder beantwortet das mit SRV, auch ohne PTR (20.09.2026 am nuc: Der Apple TV
     * antwortet stellvertretend für zwei Thread-Knoten). Damit fällt ein verlorenes
     * Paket als Erklärung aus — antwortet auch darauf niemand, fehlt die Ansage wirklich.
     *
     * Ohne Obergrenze (build 104, vorher 60, bis build 98 20): MdnsBrowser verteilt die
     * Fragen auf Pakete unter der Fragmentierungsgrenze, wie bei den Nachfragen seit
     * build 83. Mit einer Grenze gäbe es neben der Zeit einen zweiten Grund, aus dem nicht
     * gefragt wird, und der Befund own_devices_unasked nennt nur die Zeit.
     *
     * @param array<int, array{nodeId: int, visible?: bool}> $known
     * @param array<int, string> $ownFabrics Compressed Fabric IDs der eigenen Controller
     * @return array<int, string>
     */
    public static function instanceNamesForMissing(array $known, array $ownFabrics, int $limit = PHP_INT_MAX): array
    {
        $fabrics = array_values(array_unique(array_map('strtoupper', $ownFabrics)));
        if ($fabrics === [] || $limit < 1) {
            return [];
        }
        $names = [];
        foreach ($known as $device) {
            $nodeId = (int)($device['nodeId'] ?? 0);
            if (($device['visible'] ?? false) === true || $nodeId <= 0) {
                continue;
            }
            foreach ($fabrics as $fabric) {
                $names[] = sprintf('%s-%s.%s', $fabric, self::nodeHex($nodeId), self::SERVICE_MATTER);
                if (count($names) >= $limit) {
                    return $names;
                }
            }
        }

        return $names;
    }

    /**
     * Nach welchen Geräten die namentliche Nachfrage gefragt hat (build 99): die Node-IDs
     * aus den Betriebsnamen von instanceNamesForMissing. Ein Gerät, das hier fehlt und
     * unsichtbar blieb, wurde nicht gefragt; über seine Ansage ist dann nichts belegt.
     *
     * @param array<int, string> $names
     * @return array<int, int>
     */
    public static function nodesAskedByName(array $names): array
    {
        $nodes = [];
        foreach ($names as $name) {
            $parsed = self::parseOperationalName($name);
            if ($parsed !== null) {
                $nodes[(int)hexdec($parsed['node'])] = true;
            }
        }

        return array_keys($nodes);
    }

    /**
     * Schlüssel eines Matter-Knotens: Host plus Port der Ansage (build 70). Ein Host kann
     * mehrere Knoten tragen — die DIRIGERA Bridge auf 5540 und Controller auf 5541. Ohne
     * Port (SRV noch unbekannt) zählt der Host allein, ohne Host gibt es keinen Schlüssel.
     *
     * @param array{host?: string, port?: int} $announcement
     */
    public static function nodeKey(array $announcement): string
    {
        $host = strtolower(trim((string)($announcement['host'] ?? '')));
        $port = (int)($announcement['port'] ?? 0);
        if ($host === '') {
            return '';
        }

        return $port > 0 ? $host . ':' . $port : $host;
    }

    /** Node-ID aus Symcon (Integer) in die 16-stellige Hex-Schreibweise der Annonce. */
    public static function nodeHex(int $nodeId): string
    {
        return strtoupper(sprintf('%016x', $nodeId));
    }

    /**
     * Gleicht die in Symcon bekannten Geräte gegen die annoncierten Matter-Dienste ab.
     *
     * Ist die eigene Fabric bekannt, zählt nur eine Annonce in genau dieser Fabric.
     * Ohne Fabric-ID (Formular unlesbar) wird über alle Fabrics nach der Node-ID
     * gesucht; taucht dieselbe Node in mehreren Fabrics auf, ist die Zuordnung
     * mehrdeutig und wird als solche gemeldet.
     *
     * @param array<int, array{nodeId: int, name: string, vendor: string, product: string, subscription: ?string, instanceId: int}> $known
     * @param array<int, array{instance: string, host: string, addresses: array<int, string>, source: string, sleepy?: bool|null}> $operational
     * @return array{
     *     devices: array<int, array{nodeId: int, name: string, vendor: string, product: string, subscription: ?string, instanceId: int, visible: bool, ambiguous: bool, sleepy: bool|null}>,
     *     ambiguous: bool
     * }
     */
    public static function matchDevices(array $known, array $operational, ?string $ownFabric): array
    {
        $ownFabric = $ownFabric === null ? null : strtoupper($ownFabric);

        // Fabric => [Node-Hex => Schlafangabe]; reservierte Node-IDs sind keine Geräte.
        // Die Schlafangabe (aus SII/SAI/ICD der Annonce) wandert mit ans bekannte Gerät:
        // Fehlt es später, ist nur noch sie die Auskunft darüber, ob es stumm sein darf.
        $nodesByFabric = [];
        foreach ($operational as $device) {
            $parsed = self::parseOperationalName((string)($device['instance'] ?? ''));
            if ($parsed === null || $parsed['reserved']) {
                continue;
            }
            $nodesByFabric[$parsed['fabric']][$parsed['node']] = [
                'sleepy' => $device['sleepy'] ?? null,
                'host'   => trim((string)($device['host'] ?? '')),
            ];
        }

        $devices     = [];
        $anyAmbiguous = false;
        foreach ($known as $device) {
            $nodeHex   = self::nodeHex((int)$device['nodeId']);
            $visible   = false;
            $ambiguous = false;

            // Der Host der eigenen Annonce wandert mit ans Gerät: Fehlt die Annonce später,
            // verrät nur er, ob sich das Gerät noch für andere Systeme meldet (build 43).
            $sleepy = null;
            $host   = null;
            if ($ownFabric !== null) {
                $visible = array_key_exists($nodeHex, $nodesByFabric[$ownFabric] ?? []);
                $sleepy  = $nodesByFabric[$ownFabric][$nodeHex]['sleepy'] ?? null;
                $host    = $nodesByFabric[$ownFabric][$nodeHex]['host'] ?? null;
            } else {
                $hits = 0;
                foreach ($nodesByFabric as $nodes) {
                    if (array_key_exists($nodeHex, $nodes)) {
                        $hits++;
                        $sleepy ??= $nodes[$nodeHex]['sleepy'];
                        $host   ??= $nodes[$nodeHex]['host'];
                    }
                }
                $visible   = $hits > 0;
                $ambiguous = $hits > 1;
            }
            $anyAmbiguous = $anyAmbiguous || $ambiguous;

            $merged         = $device + ['visible' => $visible, 'ambiguous' => $ambiguous, 'sleepy' => $sleepy, 'fabric' => $ownFabric];
            $merged['host'] = $host !== null && $host !== '' ? $host : ($device['host'] ?? null);
            $devices[]      = $merged;
        }

        return [
            'devices'   => $devices,
            'ambiguous' => $anyAmbiguous,
        ];
    }

    /**
     * Sucht rekursiv den ersten Knoten (assoziatives Array), auf den das
     * Prädikat zutrifft.
     *
     * @param array<mixed> $node
     * @param callable(array<mixed>): bool $matches
     * @return array<mixed>|null
     */
    private static function findNode(array $node, callable $matches): ?array
    {
        if ($matches($node)) {
            return $node;
        }
        foreach ($node as $child) {
            if (is_array($child)) {
                $found = self::findNode($child, $matches);
                if ($found !== null) {
                    return $found;
                }
            }
        }

        return null;
    }
}
