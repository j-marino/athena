# Recon: network discovery on your own network

Built on 2026-12-09: `athena recon network`, which finds the devices on a network you added yourself and says what they probably are. This replaces decision 55's "not in this version" with decision 81 in `docs/recon-plan.md`, after the owner asked for "more of a deep dive: IoT devices, other devices" and said "This is all on my home network, so go ahead with anything you need to." The branch is `worktree-agent-a0882b47d04c08f6b`, made from `recon` at `a327e72`, with `recon` merged in afterwards.

## Commands

```sh
athena recon network                      # your scope, and the range you're on as a command to copy
athena recon network scope add 192.168.1.0/24 [--interface NAME]
athena recon network scope list [--json]
athena recon network scope remove RANGE   # also forgets that range's devices
athena recon network scan [RANGE] [--yes] [--rate 50] [--time-limit 120] [--json] [--graph] [--details] [--brief]
athena recon network devices [--json]     # what's remembered. Sends nothing
athena recon network name MAC "Living room TV"
athena recon network forget MAC | RANGE | --all
```

## The scope

`~/.config/athena/network-scope.json`, `{"schema": "athena.recon-network-scope/1", "ranges": [{"range", "interface"}]}`, like the web scope. `domains/recon/network.check_range` refuses:

- anything outside 10/8, 172.16/12, 192.168/16, 169.254/16, fc00::/7 and fe80::/10 (so 100.64/10 and documentation ranges too);
- an IPv4 range bigger than a /22;
- a range that isn't inside a network on one of this machine's interfaces, read through two new probes, `ip -j addr show` and `ip -j route show` (in `probe.RECON`). Container and VM bridges (`docker*`, `br-*`, `veth*`, `virbr*`, `podman*`, `cni*`, `lxcbr*`) count only when named with `--interface`.

Nothing is added automatically. `athena recon network`, `scope list` and an empty-scope `scan` print the current range as a command to copy. `scan` checks the range against the interfaces again before asking.

**Known limit:** a range can't tell your home from a café that also uses 192.168.1.0/24, since Athena keeps no network identity (no SSID, no router address). The question before each scan says so in bold. Any fix would have to store something that identifies the network, which the privacy rule forbids.

## What a scan sends, and how fast

Only after a yes that time (or `--yes`). With no terminal and no `--yes`, it exits 2 and sends nothing. All in `tools/recon/lan_scan.py`; packets are built and answers read in `tools/recon/lan_wire.py`, which has no sockets.

1. An unprivileged ICMP echo to every address in the range except this machine's (a /24 is 253). IPv6 ranges get one ping to `ff02::1` instead, since they're too big to sweep.
2. `ip -j neigh`, for hardware addresses. Addresses the kernel marked `FAILED` or `INCOMPLETE` are absent.
3. TCP connects to 80 and 443 for addresses that neither answered nor appear in the table at all (usually none, sometimes a dozen).
4. mDNS: three one-shot queries to 224.0.0.251:5353 (`_services._dns-sd._udp` plus 21 common types: printers, AirPlay, RAOP, Chromecast, HomeKit, Spotify Connect, Sonos, SMB, AFP, SSH, HTTP, device-info, companion-link, Hue, RTSP, ESPHome, Matter, Fire TV), then one more for types devices listed that aren't common. They're sent from an ephemeral port (so responders answer unicast), and a second socket bound to 224.0.0.251:5353 listens too, because Android phones answer to the group. Bound to the group address, it never sees unicast meant for avahi.
5. SSDP: two `M-SEARCH ssdp:all` to 239.255.255.250:1900, TTL 1.
6. TCP connect, then close, to 16 ports on each device found: 22, 23, 53, 80, 443, 445, 554, 631, 1883, 5000, 8000, 8009, 8080, 8443, 9100, 62078. No data is sent and no banner read.
7. A NetBIOS node status query (UDP 137) to each device.
8. HTTP GETs: up to 3 UPnP description URLs per device, and `/` on each open 80, 8000, 8080 (http) and 443, 8443 (https, unverified, since devices use self-made certificates and nothing secret is sent). Bodies are capped at 64 KB. `check_url` allows only http/https to an address literal inside the range with no userinfo, before every request and every redirect (at most 3), and again in an httpx request hook. No cookies, `trust_env=False`.

**Rate:** every packet waits on one `Pacer`: at most `--rate` a second (default 50, max 200), thread-safe across the 32-worker port check, and a total deadline (`--time-limit`, default 120 s, max 300). At the deadline or on Ctrl+C it stops sending, closes its sockets, reads the neighbour table once more and shows what it found, marked by a failed `recon.network.time` check. A stopped scan is not remembered. No root anywhere.

**nmap or sockets:** sockets. The sandbox has no network-allowed variant, and adding one would weaken "recipes have no network". nmap outside it would be another parser of hostile answers with nothing around it. Python sockets need no root here (`ping_group_range` is `0 2147483647`), and give one rate limiter and capped readers for everything. Findings still offer `nmap -sT -Pn -p ...` to copy.

**Untrusted text:** DNS names follow at most 20 pointers and stop at 255 bytes; records are capped at 200; only a few TXT keys are kept (`md`, `model`, `fn`, `ty`, `product`, `usb_mfg`, `usb_mdl`, `mf`, `am`, `manufacturer`, `rpmd`). UPnP XML is refused if it has a DTD, an entity or a NUL (which would mean UTF-16 hiding a DTD), uses `defusedxml` if installed (it isn't here) and `xml.etree` otherwise. Every string goes through `strip_ansi`, `sanitize`, one line and a length cap, then again in the domain, and is shown with `Text(...)`. Names never reach a command: commands hold only `ipaddress`-checked addresses. Names that look generated (UUIDs, `_!@#$%_...`) are shown after readable ones, and a device's address is taken out of its own name.

## Judging (`domains/recon/network.py`, pure)

`classify(device)` scores evidence: default router (always router), mDNS service types, models from TXT and UPnP, maker words, open ports, UPnP device types, IGD, a random hardware address (phone), a NetBIOS name (computer). 3 or more points is `likely`, less is `possible`, none is `unknown`. Kinds: router, phone, computer, tv, speaker, camera, printer, smart_home, nas, console, unknown.

Findings, each as Saw / Means / Do, with copy-only commands (`needs_network=True` where they'd contact a device):

| Rule | When | Severity |
|---|---|---|
| `recon.network.device` | One per device, in a section per kind | info |
| `recon.network.devices` | Counts of each kind | info |
| `recon.network.camera_open` | A camera with telnet (high) or RTSP (medium) open. `ffprobe rtsp://...`, `nmap` | high / medium |
| `recon.network.telnet` | Any other device with 23 open | medium |
| `recon.network.plain_web` | A web page answered over plain HTTP, saying whether HTTPS exists. `curl -sI` | low |
| `recon.network.upnp_igd` | The router offers UPnP port forwarding. `xdg-open`, `upnpc -l` | low |
| `recon.network.mqtt` | 1883 open. `mosquitto_sub -h ADDR -t '#' -v -C 5 -W 5` | medium |
| `recon.network.unknown_maker` | A real hardware address not in hwdata's list | low |
| `recon.network.private_address` | Random hardware addresses (phones) | info |
| `recon.network.new_device` | A hardware address not in earlier scans of this range | low |
| `recon.network.sent` | Counts of everything sent, the rate and the time, and anything refused | info |

Checks `recon.network.{ping,neighbours,tcp,mdns,ssdp,upnp,netbios,ports,web,makers,time}`, with names in `network.CHECK_NAMES`.

Output uses `core/report_view.py` (`cli_network.view`): sections per kind ("Routers", "Phones or tablets", ...), then "What to look at". `--json` is an `athena.report/1` Report with command `network scan`.

## Remembering

`~/.local/share/athena/recon/network.json`, mode 0600 in a 0700 folder, written atomically:

```json
{"schema": "athena.recon-network/1",
 "ranges": {"192.168.1.0/24": {"scans": 3, "last_scan": "ISO time",
   "devices": {"aa:bb:cc:dd:ee:ff": {"maker": "", "names": [], "kind": "phone", "label": "",
     "first_seen": "", "last_seen": "", "scans": 3}}}}}
```

Keyed by scope range only. No SSID, BSSID, IP address or location. Loading drops anything malformed and any range no longer in the scope, and saving writes only scope ranges. Only finished scans are remembered.

## The graph, for the map

`network.graph(data)` takes the same data as `judge` (what `lan_scan.scan` returns, plus `known` and `previous_scans`) and returns:

```json
{"schema": "athena.recon-network-graph/1",
 "range": "192.168.1.0/24",
 "nodes": [
  {"id": "self", "role": "this machine", "kind": "computer", "label": "This machine", "address": "192.168.1.159"},
  {"id": "device:192.168.1.254", "role": "router", "kind": "router", "confidence": "likely",
   "label": "Home router", "address": "192.168.1.254", "mac": "..", "maker": "..",
   "services": ["_usp-agt-mqtt._tcp"], "ports": [53, 80, 443, 5000], "new": false},
  {"id": "device:192.168.1.70", "role": "device", "kind": "tv", "...": "same fields"}
 ],
 "edges": [
  {"from": "self", "to": "device:192.168.1.254", "kind": "gateway"},
  {"from": "device:192.168.1.254", "to": "device:192.168.1.70", "kind": "same network"}
 ]}
```

Devices are in address order. Without a router found, every device joins `self`. `athena recon network scan --graph` prints it. `label` is the person's label, else the best name the device gave, else its address. For a map of what's remembered without scanning, build `data` from memory (no ports or services there), or add a small `graph_from_memory`.

## The real run

On the owner's 192.168.1.0/24, from 192.168.1.159 on `wlp2s0`, with `--yes`, after `scope add`. Three runs while fixing mDNS (the first showed phones only answer to the multicast group); the last:

- **6 devices besides this machine:** 1 router (likely), 3 phones or tablets (1 likely from Android's `_nearbypresence._tcp`, 2 possible from random addresses), 1 computer (possible, from its maker), 1 TV or streamer (likely, from maker and UPnP MediaRenderer).
- **Findings:** 2 NOTE: the router's settings page also answers over plain HTTP (it has HTTPS too), and the router offers UPnP port forwarding (IGD). INFO: the counts, 3 devices with private addresses, and what was sent. Nothing to fix: no telnet, RTSP, MQTT or unknown makers.
- **Sent:** 253 pings, 110 connection attempts, 4 mDNS queries, 2 SSDP searches, 6 NetBIOS queries, 5 web requests: 380 in all, in 20.6 seconds at 50 a second.
- The real `network.json` is outside the repo and isn't committed.

## Files

Owned: `domains/recon/network.py`, `tools/recon/{lan_scan,lan_wire,lan_store,cli_network}.py`, `tests/recon/test_network.py` (55 tests, fake sockets on a fake clock and `httpx.MockTransport`; a fixture makes any real socket fail).

Shared lines: `src/athena/safety/probe.py` (two `RECON` probes), `tools/recon/cli.py` (register line and epilog), `tests/test_architecture.py` (`NETWORK_IN_RECON` allows sockets in `public.py` and `lan_scan.py` only, with why), `tests/cli_tree.json`, `CLAUDE.md` (the rule beside the web scope's), `README.md` (feature paragraph, "Recon only listens", Privacy: Network and Your files), `docs/recon-plan.md` (tier A row, row 55 pointing to 81, row 81).

## Not done

- **No Recon page card or key.** `pane.py` was being edited by another agent. A key would need the same ConfirmDialog as `p`, naming the range, and a worker thread; `lan_scan.scan(progress=...)` is ready for it.
- **LLMNR** isn't asked; NetBIOS covers Windows names cheaply.
- **IPv6 ranges** get only an all-nodes ping and the neighbour table; mDNS, SSDP and NetBIOS are IPv4 only, and their checks say `skipped`.
- **Classification word lists** (`_SERVICES`, `_MODELS`, `_MAKERS`, `_PORT_KINDS`, `_SSDP_TYPES`) are the first thing to tune. Two phones here show only "possible", since they offered nothing but a random address.
- No `lessons.json` entries for `iot`.
