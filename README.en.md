# Matter Diagnose

[![Checks](https://github.com/bumaas/MatterDiagnose/actions/workflows/check.yml/badge.svg)](https://github.com/bumaas/MatterDiagnose/actions/workflows/check.yml)

🇩🇪 [Deutsche Fassung](README.md)

A Symcon module that checks with one click why Matter devices will not pair or
suddenly fall silent, especially with **Matter over Thread**. It checks the
route into the Thread network, IPv6 and the border routers, and which paired
devices actually announce themselves in the network, also towards Apple Home or
Home Assistant. The result is a traffic-light list in plain language with
meaning and remedy. As a watchdog the module repeats the check in the background
and reports every change, such as a device that has disappeared. It changes
nothing on the system, commands that need administrator rights are only offered
for copying. Runs on Windows, Linux (including SymBox) and macOS.

![Example report](docs/bericht.png)

## When do I need this?

**Pairing ends with "Failed", and nothing else.**
Usually it fails in the last phase: the Symcon host cannot find the path into
the Thread radio network, has no IPv6, or the device is already connected to so
many systems that there is no room left. The diagnosis names the reason and,
where needed, the command that fixes it.

**A device shows "active" but no longer delivers values, while it keeps
working in the vendor app or in Home Assistant.**
Symcon does not show a lost connection on the instance: the status stays green,
the last value stays put. The diagnosis compares the devices paired in Symcon
with those actually announcing themselves on the network and tells you which one
is missing.

**After a restart or update, Thread devices are dead.**
Then the route into the Thread network is often missing, or the border router
has a new address. The diagnosis sees both.

## Installation and first run

1. Install the module: from the Module Store or via the module
   manager with `https://github.com/bumaas/MatterDiagnose.git`.
2. Create a **Matter Diagnose** instance (add instance → core instances).
3. Click **Start diagnosis** in the configuration form. A run takes up to
   30 seconds; the form shows the progress meanwhile.

The report appears as a list in the form and additionally as HTML in the
variable **Last report**, which can be embedded in any visualisation.

## How to read the report

Every finding carries a traffic light:

| Symbol | Meaning |
|---|---|
| ❌ | **Blocker**: no pairing will succeed and no device will run reliably like this. Always listed first. |
| ⚠️ | **Notice**: works right now, but will cause trouble (for example after the next restart), or evidence is missing. |
| ✅ | **OK**: with the detail that was checked. |

Below each finding you read what it means and, if something needs doing, the
recommendation. Commands that need administrator rights (setting a route, for
instance) are **never executed by the module**; they are collected in the field
**Commands to run** for copying.

A run without a blocker does not mean everything is perfect. Read the notices.
A run with a blocker does not mean everything is broken. Fix the blocker, run
again, and the notices often resolve themselves.

## Continuous operation: monitoring and notification

The form has a **monitoring interval in minutes** (default 60, 0 = off). With
monitoring switched on, the check repeats in the background and writes its
result to status variables. No device is pinged in those runs, so
battery-powered devices stay asleep.

> Instances created before version 0.4 show 0 here: monitoring stays off until
> you enter a value.

| Variable | Meaning |
|---|---|
| Matter network OK | false as soon as a finding counts as a blocker |
| Paired devices / Devices announcing | expected and actual count |
| Thread border routers | number of border routers found |
| Last check | time of the last run |
| Last changes | plain text of what changed since the previous run, one entry per event (**written only on a real change**) |
| Findings | short plain-text version of the last run: one line per finding that needs action, with its remedy, the others as a count |
| Last report | the full report as HTML |

**Notification in three steps:** create a script, add an event **"On variable
update"** on the variable **Last changes** of the diagnosis instance, and pass
the change on in the script, the way you send messages anyway (push, e-mail,
Telegram …):

```php
<?php
// replace 12345 with the ID of the Matter Diagnose instance
$ok      = GetValueBoolean(IPS_GetObjectIDByIdent('Healthy', 12345));
$changes = GetValueString(IPS_GetObjectIDByIdent('Changes', 12345));
$text    = ($ok ? 'Matter network OK. ' : 'Matter network degraded! ') . $changes;
// put your own notification here, e.g.
IPS_LogMessage('Matter Diagnose', $text);
```

The event fires when a device disappears or returns, a border router drops out,
or a finding appears or resolves. Only real changes are reported. A single
dropout, a run without the reachability test or an open pairing window does not
trigger a message. The first run reports nothing; it only records the baseline.

### Querying from a script or an AI assistant

Two functions return the result as text:

| Function | What it does |
|---|---|
| `MATD_RunSelfTest(int $InstanceID): string` | Findings of the last run with time and kind of run, plus the monitoring setting. Starts no check and changes nothing. |
| `MATD_RunDiagnosis(int $InstanceID, bool $pingDevices): string` | Runs a new check (10 to 30 seconds) and returns its findings. `true` also tests the way into the Thread network by ping, which wakes sleeping battery devices; `false` is the quiet check that monitoring uses. Updates the status variables like the button in the form. If a check is already running (for example the monitoring one), no second one starts; the answer says so. |

```php
<?php
echo MATD_RunSelfTest(12345);   // replace 12345 with the ID of the instance
```

For AI assistants that operate the installation through Symcon's MCP server, the same
information is stored as invisible hints in the form. Names that other devices spread
in the network are cut to 40 characters and stripped of control characters before
they reach the report, the changes or the findings.

## The findings at a glance

**Is my Symcon host set up correctly?**
<!-- findings: no_ipv6 no_ipv6_no_thread ipv6_ok mdns_silent mdns_ok sysctl_ra_ignored sysctl_forwarding sysctl_route_info sysctl_route_info_unsupported sysctl_ok -->
- IPv6 present or not. VPN adapters such as Tailscale or WireGuard do not count,
  Matter needs IPv6 on the home network. If IPv6 is missing and there is a border
  router or Thread devices, that is a blocker. Without them it is only a notice,
  because Matter over LAN or WLAN works without IPv6.
- Does multicast get through? If not a single Matter service answers, the module
  sends a general query to tell "multicast blocked" from "no Matter on this
  network" (typical case: Docker without `--network host`). Answers from the
  host itself do not count.
- Does the system accept the announcements of the border router? When Symcon runs
  on Linux and Thread is involved, the module reads three IPv6 settings of the
  system. If they do not fit, Linux silently discards the route announcement of
  the border router, and Thread devices stay unreachable although everything else
  is in order. Symcon offers the correction itself: the Matter configurator then
  shows a warning with a "Fix Settings" button. On the SymBox
  the values are correct out of the box; this mainly affects self-installed Linux
  systems and Docker hosts.
- If the Linux kernel does not know the setting for route announcements at all
  (observed on a Synology), it never learns the path into the Thread network by
  itself, and "Fix Settings" does not help either. The module says so and gives
  the command for setting the route by hand, matching the current address range.

**What is visible on the network?**
<!-- findings: no_border_router border_router_found operational_found operational_found_unresolved commissionable_found no_commissionable no_commissionable_closed_only -->
- Thread border routers: the devices that connect the Thread radio network to
  the home network (Apple TV/HomePod, DIRIGERA, Google Nest, Home Assistant
  with OpenThread …). No border router, no Matter over Thread.
- Matter devices announcing themselves, and whether one is currently **open
  for pairing**. Devices that are visible but whose pairing window is closed
  are named separately. Then the device is alive, only the pairing window is
  closed. Paired devices are left out of this list, a closed window is
  normal for them.
- Announcements whose device name was not resolved during the run cannot be
  assigned to a device. The report gives their number, the device list leaves
  them out.

**Which devices are there at all?**
- Below the findings there is one row per device: name (for your own devices the
  name from the object tree with Id, otherwise the host name), manufacturer with
  model, connection (LAN/WLAN, or Thread plus the border router announcing the
  device, labelled as in the finding "Thread border router found"), power (battery, mains or unknown; battery applies to every Thread device for
  which Symcon keeps battery values, even if it never sleeps, like a door
  lock), one column per system with a tick ("Symcon"
  is this installation, "A", "B" … are the other systems in the network, whose ID
  and device count the line below gives) and its address.
- The name from the object tree is that of the device instance. If you only created
  instances for the individual endpoints of a device, the list shows the name of the
  instance on endpoint 1, and the findings add the product ("Bathroom window
  [MYGGBETT door/window sensor]"). Without an instance the name from the Matter
  configurator remains. After renaming, the new name applies from the next check on.
- Other systems carry no name in their announcement; which one is Apple Home or
  DIRIGERA shows in which devices tick that column. Once recognised, name the
  system in the configuration under **"Names for other systems"**. Once applied, its
  column reads "Apple Home (A)" instead of "A", without a new run. A device Symcon knows but that has no
  tick under "Symcon" announces itself only for other systems. In that case Symcon
  may not find it again after a restart.
- The "Manufacturer" column draws on three sources: Symcon for
  your own devices; for LAN/WLAN devices other services of the same device (Shelly,
  Philips Hue, Google Cast, HomeKit and ESPHome announce manufacturer and model);
  or the MAC address (vendor prefix, e.g. "Espressif" for an ESP chip), either from
  the host name or, when that one is random, from the device's IPv6 address.
- Other people's devices on the LAN also carry the name your router knows them by.
  "3D59C51D251F" becomes "EchoDot-Kueche", provided the device
  announced a name when it got its address. Thread devices have no such entry. Other people's Thread devices stay numbers: their ID is random and the
  Matter announcement says nothing about the device.
- A hub that translates devices of other radio standards into Matter (the Aqara Hub
  M3 with its ZigBee devices, for one) announces each of them under its own name but
  with the hub's own address. Such devices carry the suffix "(via Aqara Hub M3)" and
  inherit its manufacturer. They stay a row of their own, because
  to Matter they are separate devices. The direction is only stated when it is proven,
  otherwise the field stays empty.
- Controllers announce themselves too: the Home Assistant Matter server in its own
  system, the DIRIGERA for its IKEA system in addition to its bridge. Such rows carry
  the suffix "(controller of the system)" and count neither as a device nor as an
  occupied slot of a device.
- The list is not a finding. It shows what is visible on the network, including
  devices of other systems, and which border router a device is behind.

**My Thread network uses public addresses. Is it recognised?**
- Yes. If your router delegates a public IPv6 prefix, some
  border routers (the Aqara hub, for one) take an address range for the Thread
  network from it. The module recognises it when the border router names it in
  its announcement or announces the Thread devices on their behalf; a range
  without such evidence still does not count as a Thread network.

**Do my paired devices get through?**
<!-- findings: no_matter_controller no_own_devices fabric_unknown own_devices_visible own_devices_missing own_devices_missing_battery own_devices_silent_for_symcon own_devices_found_by_name own_devices_no_connection own_devices_unasked own_devices_unsubscribed own_devices_unsubscribed_ping own_devices_announce_missing own_devices_visible_data own_devices_ambiguous device_fabrics_full -->
- If a device does announce itself on the network, but only for other systems
  (Apple Home, Home Assistant) and not for Symcon, the report says so. The device
  is alive, only the pairing with Symcon is stuck.
  What to do comes with it: check "Connected Systems" in the Matter configurator
  to see whether Symcon is still listed, otherwise pair again. This is recognised
  by the network name the module remembered from the last run in which the device
  was visible; a device that was never visible cannot be matched this way.
- If a device does not show up in the search on the network and is only announced
  once the module asks for its name, the report says so as a notice as soon as
  Symcon lists the device as not found. The notice names the address the answer
  came from, with the name of the border router or the manufacturer where it can
  be matched. For Thread devices that is a border router which did not answer
  the general search in that run. It only needs checking if that stays the same
  over several runs.
- If a device announces itself on the network and Symcon still reports no connection
  (in the Matter configurator, for example, it stays on "Connecting..."), the report
  says so as a notice. It only appears once two runs at least 15 minutes apart found
  the same state and no fresh values arrived. After a restart of Symcon the time
  starts again, and also when the last run was more than a day ago. Devices that
  sleep are left out, and so are those where this is not known. The notice only
  counts as resolved once the connection is up or values arrive again.
- If a run has no time left to ask for a missing device by name, the report says
  so as a notice and passes no verdict on the device. A second run asks the
  question. If the device was already missing in the run before, the notice
  only appears in the report; the "Last changes" variable reports neither the notice
  nor the earlier finding as resolved.
- Every device paired in Symcon is looked up on the network. If one does not
  announce itself, the finding names its connection state as Symcon sees it: if
  that says "OK", values keep coming in. A device can stop announcing itself
  without losing an established connection. A successful query in the Matter
  configurator runs over that same connection and therefore does not refute the
  finding. This is not urgent. Symcon does need the announcement, though, to find
  a device again after a restart or with a new address. In a field test a silent
  device kept delivering values after a restart; better not to rely on it.
- If Symcon reports no connection at all for a device, the module first looks at
  the variables of its instance. If the device delivered data within the last 15
  minutes, it is working, even though it does not announce itself. Then there is
  no finding, the good finding just counts such devices separately. Otherwise the
  module asks twice before believing it: once for the device's Matter entry by
  name, and once whether the same device answers under another service (Shelly,
  Apple HomeKit, Philips Hue, Google Cast, ESPHome). If that answer is missing, it
  asks the device directly at the address it last answered from, up to three
  times, because Wi-Fi devices often drop out for a second or two. If it answers,
  it is powered on and on the network, and the report says that only the Matter
  announcement is missing. Only the device itself can fix that, so the report
  suggests reporting it to the manufacturer. If the device only answers a ping at
  its last address, it is powered on and on the network, but Symcon cannot find
  it. That stays a red finding, just without the advice to check power and range.
  Only when the ping yields nothing either does the report call the device
  unreachable.
- So that it is clear which device is meant, the report names the address a missing
  device last answered from and, for Wi-Fi devices, its MAC address, e.g. "Shelly
  Plug S Gen3 (Id 7, 192.168.178.176, MAC D0:CF:13:CA:74:30)". With two devices of
  the same model, that is the only way to tell which one is meant. The Symcon
  instance is added as well ("Id 7, #30402, …"), also for
  devices whose connection the Matter configurator lists as "Not found" and to which it
  assigns no instance itself.
- Battery-powered devices that sleep in between are marked with 🔋 in the list:
  they are allowed to stay silent most of the time, while a device on mains power
  or a battery device that stays awake should report in. Whether a device sleeps
  is told by Symcon's subscription column ("OK (ICD)"), otherwise by the device's
  last announcement and finally by the battery values Symcon keeps for it.
- If there is no Matter controller yet or no paired device, the report says so
  instead of staying silent; if the module could not read your system's
  identifier or the mapping was ambiguous, that is stated as well.
- If a device's table of connected systems is full (five for most devices),
  every further pairing fails without a visible reason. The module warns
  beforehand.

**Is the path into the Thread network right?**
<!-- findings: thread_prefix_reachable thread_prefix_unreachable thread_prefix_no_reply thread_prefix_route_ok thread_prefix_untested thread_prefix_untested_budget thread_prefix_untested_no_device thread_prefix_untested_quick thread_prefix_untested_no_ping os_unsupported shell_disabled thread_route_learned thread_route_learned_with_persistent thread_route_not_persistent thread_route_stale thread_route_gateway_unknown -->
- Is the Thread network reachable? A short ping to device addresses, gentle to
  sleeping devices: one failed attempt is "inconclusive", not an outage; in
  monitoring runs and runs without the reachability test there is no ping at all,
  only the route counts.
- If the test could not run, the note says why: no time left in the run, no
  device address to ping, unreadable ping output, or (without the reachability
  test) an unreadable routing table.
- If Symcon runs in a container without `ping` or `ip` (slim Docker images), the
  module reads the routes straight from the kernel and says when the
  reachability test could not run for lack of `ping`, with the command to run
  it on the host instead.
- Routes and reachability are checked on Windows, Linux and macOS, where the
  module knows the commands. On another system (BSD, say), or when `shell_exec` is
  blocked in `php.ini`, the report says so in a note and makes no statement
  about the path into the Thread network; the search for border routers and
  devices and the comparison with Symcon still run.
- If a border router announces a device with an address from a range it does not
  offer itself, the module neither tests nor reports that range: a route to it
  would have no effect. It recognises this by the host having learned routes to
  other ranges from that border router. The debug window shows the range and the
  reason.
- Where does the host get its route? On Windows the module reports whether it
  is **learned automatically** (nothing to do then) or only set by hand and
  gone after the next restart, including the command that makes it permanent.
  On Linux and macOS it recognises learned routes as well and leaves them alone.
- Outdated routes after the address range changed, and routes to border
  routers that no longer exist, are named with a delete command. The module only
  calls a route outdated when it knows which address ranges are in use. If not
  every device reports in completely during a run, the route is left unjudged
  rather than wrongly deleted.

**Is the Thread network healthy?**
<!-- findings: thread_network_ok thread_single_border_router thread_networks_split thread_partitions thread_dataset_mismatch thread_router_data_missing -->
- Only one border router (if it fails, the whole network is gone), two
  separate Thread networks (typical when Apple and Google each opened their
  own), a network split into partitions, or border routers with different
  settings.
- The module only reports "in good shape" when every border router it found
  has sent its network data. If one stays silent (Apple devices often do
  within a single run), the diagnosis says so instead of judging. Then repeat
  the check a few minutes later.

## Limits

- The diagnosis is **read-only**. Recommended commands are not executed.
- In Docker without `--network host` no multicast arrives. The diagnosis
  reports that as a finding, but cannot fix it.
- It says nothing about the **radio quality** inside the Thread network; that
  would need the interface of your own border router, which Apple and Google do
  not offer. A device counts as visible as soon as it announces itself.
- Matching the paired devices reads the configuration forms of the Matter core
  modules. If Symcon changes their layout, the module falls back to mapping via
  the device instances and tells you it could not read the fabric ID.
- Windows output is understood in German and English; for other languages the
  module reads the routing table by position. This is not verified for every
  language.
- Routes and the reachability test exist on Windows, Linux and macOS only. On
  other systems and with `shell_exec` blocked, the diagnosis sticks to what mDNS
  tells it and says so in the report.
- The macOS commands are verified against the output of a single Mac mini.
- On macOS a run with the reachability test takes up to 30 seconds, because `ping6`
  waits a fixed ten seconds for a device that does not answer.

## Terms

| Term | Meaning |
|---|---|
| **Fabric** | A Matter system with its devices: Symcon is one, the Apple Home world another. A device can belong to several, but only to a limited number. |
| **Pairing window** | The period (usually 15 minutes) during which a device accepts new systems. Opened by button or app. |
| **Border router** | The device that connects Thread radio to the home network. Without it, Thread devices are unreachable. |
| **Subscription** | Symcon's standing connection to a device through which values arrive. If it is lost, the instance still shows "active". |
| **Route** | The entry telling the host that the Thread network's addresses are reached via the border router. |

---

## Appendix for the curious

### How the check works

The module queries the way Symcon itself does: from UDP port 5353, which it shares
with Bonjour (Windows) or Avahi (Linux), over IPv4 and IPv6.
Some devices only answer over IPv6, in one forum case an Apple TV, which until
then was missing together with all its Thread devices. It queries three mDNS/DNS-SD services: `_meshcop._udp` (border
routers), `_matter._tcp` (commissioned devices) and `_matterc._udp`
(commissionable devices). Missing details (host names, IPv6 addresses, the
network data of the border routers, the TXT data on the commissioning mode) are
requested in up to three further rounds,
border routers first; a question once asked is not repeated. The total budget
of a run is 24 seconds, the reachability test gets the remainder, with as many
ping attempts as still fit without an answer. Readiness for
pairing is in the TXT key `CM` (0 = window closed, 1/2 = open). Some devices
announce with `CM=0` for minutes after booting, which is not a pairing window.

Only a device without an IPv4 address counts as a Thread device: Thread devices
reach the home network solely via IPv6 and the border router. A device with IPv4
(a Shelly, a Hue bridge, a device from a mirrored neighbouring segment) sits on the
LAN, and its address range is not a Thread network even if it looks like one.
Conversely, not every device without IPv4 is a Thread device: a device that answers
on the network itself sits on the LAN or Wi-Fi. A Thread device's records are always
announced by a border router. In addition to the multicast query, the module asks
each border router directly for the devices it announces on their behalf.

The module identifies its own fabric from the configuration forms of the Matter
core modules (fabric ID of the controller, node IDs of the devices) and looks
for the matching `<FabricID>-<NodeID>` announcements on the network. With several
controllers, each is matched against its own fabric and its own configurators.

### Thread details

The border routers reveal more in their `_meshcop` TXT records than pairing
needs: `xp` (extended PAN ID) and `nn` (network name) identify the Thread
network, `pt` the partition, `at` the active dataset, `sb` the backbone router
role, `tv` the Thread version. The network-health findings derive from these.
Vendors encode the partition ID in different byte orders, and OpenThread (in the
SLZB-MR5U, for example) writes the dataset timestamp without the 16-bit shift
Apple uses. The comparison tolerates both.

### Windows and the Thread route

The border router distributes the route into the Thread network via router
advertisements (route information option). Windows adopts it as long as the
home router allows foreign prefixes (FRITZ!Box: "Also allow IPv6 prefixes
announced by other IPv6 routers on the home network", effective after a reboot
of the box). In the routing table such routes look like manually set ones; only
their lifetime (`netsh interface ipv6 show route level=verbose`) tells them
apart: finite and continuously renewed for learned routes, "Infinite" for manual
ones. The module reads this and reports learned routes as OK. An
additional persistent entry counts as a reserve for the time after a restart.
If Windows does not learn the route, the suggested command with
`store=persistent` helps; without that suffix it would be gone after the next
restart. On Linux the router advertisement renews the route itself; the module
recognises such routes by `proto ra`, or by `expires` on the SymBox, and never
calls them outdated.

### Not checked, and why

The controller's own announcement and the occupation of UDP port 5353 (after
consulting Symcon): as a Matter controller Symcon is a pure consumer and does
not announce itself; the mDNS port is held by Bonjour (Windows) or Avahi
(Linux), without which Symcon does not even start. The module shares the port,
but it only asks and never answers. Likewise not checked: the
number of foreign Matter systems on the network. No action follows from it.

### When asking for help: the debug window

If the report says something that does not match your setup, open the instance's
debug window in the console and run the diagnosis again. It shows everything the
module collected: which devices and border routers answered with which
addresses, what remained open after the follow-up queries, the routing table with
its assessment, the ping results, and the devices paired in Symcon with their
subscription and battery state. That excerpt is what helps when asking in the
forum.

It also works without an open window: run `IPS_EnableDebugFile(<InstanceID>)` in a
script, start the diagnosis, then `IPS_DisableDebugFile(<InstanceID>)`. The excerpt
is then in Symcon's log folder as `debug_<InstanceID>.log`.

### Tests

```
php tests/run_tests.php
php tests/check_locale.php
```

The unit tests run without Symcon: mDNS parser, route assessment and finding
logic are checked against real packet captures, real system output and scenario
fixtures (`tests/fixtures/`). One test also holds this README and the German
version against the finding catalogue: each group of findings carries a
`<!-- findings: … -->` comment for that purpose. `tests/capture_fixtures.php`
collects fresh captures from your own LAN when needed.
