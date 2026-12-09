# Recon R3: connections and owners

R3 from `docs/recon-plan.md` (section 5) is built: `athena recon connections`, its `--watch` live view, a standard-library MMDB reader for owner names, the VPN and DNS rules, the Connections card, and unit names in the overview's open ports. Branch: `worktree-agent-a2db3006595322142`, made from `recon` at `f1e9bb2`.

## What it does

`connections.collect()` runs these through `probe.run`, eight at a time, firewall first since `firewall-cmd` takes about 0.4 s to start (the rest take about 0.02 s). A full read takes about 0.75 s here.

| Source | What it gives |
|---|---|
| `ss -H -tunae` | Every socket, its owning account (`uid:`, none printed means root) and its systemd unit from `cgroup:`. No root needed |
| `ss -H -tunap` | Process names for your own sockets, joined on protocol, state and both addresses |
| `ip -j route show default`, `ip -j -6 ...` | Default routes, so the gateway and any VPN or USB link they use |
| `ip -d -j link show` | VPN links: `wireguard`, `tun`, `tap`, `ipip`, `gre`, `ip6tnl`, `vti`, `xfrm`, `sit` |
| `ip -j neigh` | The gateway's hardware address, turned into its maker with `/usr/share/hwdata/oui.txt` and then dropped |
| `resolvectl status` | DNS servers, DNS over TLS and DNSSEC, for the default-route link |
| `getent passwd` | uid to account name |
| `firewall-cmd --state`, `--list-services`, `--list-ports` | Which ports the default zone lets in. Service names are mapped to ports from `/etc/firewalld/services` then `/usr/lib/firewalld/services` |

**New probe commands,** added to `probe.RECON`: `("ss", "-H", "-tulne")` for the overview (listeners only, so it never sees a remote address) and `("firewall-cmd", "--list-ports")`. The second matters: Fedora Workstation's default zone opens every port from 1025 up, so `--list-services` alone would have said Valkey's 6379 was blocked when it isn't.

**Grouping** is by program, then owner (plan 5.2). A program is the `-p` name, else the unit's plain name (`app-org.mozilla.firefox@....service` becomes `org.mozilla.firefox`), and a terminal's tab shows as `claude (in org.kde.konsole)`. Each other end is a kind of place, named without any data: `this machine`, `your router` (a gateway from the routes), `your local network` (RFC 1918, link-local, ULA, or this machine's own IPv6 /64, which is how the router's global IPv6 DNS address is recognised), `your internet provider's network` (100.64/10) or `the internet`, which gets an owner name. `ipaddress.is_private` isn't used, because it counts the documentation ranges as private, which would hide every peer in the fixtures. TIME-WAIT sockets and others with inode 0 are counted as closing and not judged.

**Rules**, all through `section.finding(...)`, each detail written as Saw, Means, Do:

| Rule | When | Severity |
|---|---|---|
| `recon.net.programs` | Always: the grouped table, counts and the DB-IP credit | info. `likely` with owner names, `certain` without |
| `recon.net.listens_everywhere` | One per unit or program with TCP `LISTEN` or UDP `UNCONN` below 32768 on `0.0.0.0`, `::` or `*`. Says the account, IPv4/IPv6, the ports, and whether the firewall's default zone lets each in | medium for a database (Valkey, Redis, Postgres, MariaDB, MySQL, MongoDB, memcached, Ollama, Elasticsearch) the firewall lets in, low if it blocks it. info for services meant for it (sshd, avahi, KDE Connect, Passim, cups-browsed, chronyd). low for LLMNR (`systemd-resolved` on 5355), with `LLMNR=no`. Others low, or info if blocked |
| `recon.net.unknown_owner` | Sockets with no unit and no process. Never guesses: points to `sudo ss -tunaep` | low |
| `recon.net.plain_text` | Established TCP to 21, 23, 80, 110 or 143 | low, `possible` |
| `recon.net.new_route` | A default route through a USB network card (`/sys/class/net/DEV/device/subsystem` is `usb`), or IPv4 default routes on two links. Mentions `recon.usb.adds_network` | medium, `possible` |
| `recon.net.owner_data` | No owner database, or it couldn't be read. With the install command | info |
| `recon.vpn.off`, `recon.vpn.on` | No VPN link up; a VPN that carries both defaults | info |
| `recon.vpn.ipv6_outside` | IPv4's default goes through the VPN and an IPv6 default goes around it | high, `likely` |
| `recon.dns.router` | The current DNS server is the router, the local network or the carrier | info |
| `recon.dns.provider` | It's on the internet: names the owner | info |
| `recon.dns.unencrypted` | DNS over TLS off or opportunistic. Says DNSSEC too, how to turn it on, that most routers can't, and how to undo | info |

The Valkey fix to copy: `sudoedit /etc/valkey/valkey.conf`, set `bind 127.0.0.1 -::1`, `sudo systemctl restart valkey.service`, or `sudo systemctl disable --now valkey.service` (with its undo). Every unit name in a command comes from `parsing.systemd_unit`, which accepts only `[A-Za-z0-9:_.@\-]` names ending in `.service`, `.scope`, `.socket` or `.mount`. Process names never reach a command.

**Checks** (`recon.connections.*`): `sockets`, `programs`, `owners` (`skipped` with `sudo dnf install dbip-lite-asn` when the file is missing), `firewall` (`skipped` without firewalld), `routes`, `vpn`, `ipv6` (only if IPv6 routes failed), `dns`, and `dns_over_tls` (`unsupported` if resolved doesn't say). `vpn` is `unsupported` when a VPN link is up but the main table's IPv4 default doesn't use it, since WireGuard tools route through their own table, which Athena doesn't read. `dns` is `unsupported` without `resolvectl`. If `ss` fails, the section has one `failed` check, no findings, and the card says "Couldn't read connections".

**The card:** `9 connections from 3 programs, to 2 organisations` / `6 listen on every address, 1 worth fixing` / `No VPN. DNS: your router`.

## What's kept, and what isn't

Decided for `--save-snapshot`: **counts, programs, units, accounts, ports, kinds of place and owner names. Never a remote address, and never this machine's own** (its public IPv6 /64 says which network you're on). The DNS servers are kept as kind and owner only, and a DNS-over-TLS server name (`#dns.example`) is dropped. The gateway's hardware address is turned into a maker name and dropped. The README bullet says so.

`collect(addresses=True)` adds `peer.address` for the live view only. It reads just `ss`, routes and accounts, so refreshing every 5 s doesn't start firewall-cmd each time. `--watch` refuses `--json`, `--save-snapshot` and `--from-snapshot` (exit 2). The page and `athena recon` never pass it, and the background job doesn't read recon at all.

`tests/recon/test_connections.py::test_a_remote_address_is_never_written_anywhere` plants an address in the recorded `ss` output, runs `connections --save-snapshot`, `connections --json --save-snapshot`, `recon --save-snapshot` and `--watch`, checks the address shows only in `--watch`'s output, then searches every file under the test's HOME and XDG folders and its temporary folder for it.

## The owner database (decisions 52, 53)

`domains/recon/asn.py`, standard library only. It reads **`/usr/share/GeoIP/dbip-asn-lite.mmdb`** (`rpm -ql dbip-lite-asn`: package `dbip-lite-asn-2026.11-1.fc45`, built 2026-11-01, `DBIP-ASN-Lite (compat=GeoLite2-ASN)`, IPv6 tree, 24-bit records, 1,162,869 nodes, 9.6 MB). Lookups work: `1.1.1.1` gives 13335 Cloudflare, `8.8.8.8` 15169 Google, about 0.04 ms each. The file is read once and cached by size and modification time. Only a database whose type contains `ASN` is accepted, so the city files beside it, including the 2019 GeoLite2 one, are never used.

It treats the file as untrusted: every read is checked against its section's bounds, the tree walk takes at most one step per address bit (so a looping tree ends), nesting is limited to 16, each lookup may decode at most 4,096 values (pointers included, which stops a pointer to itself and fan-out), a container can't claim more items than bytes left, and integer, float and boolean sizes are checked. Metadata values must be real `int`s. Anything wrong raises `MMDBError`, and `open_database` turns that into a reason. Names are capped at 200 characters and shown through `sanitize`.

Names are `likely`. "Owner names from DB-IP.com" is in the summary finding's detail and confidence basis (so the CLI, the page and `--json` all show it), in `--watch`'s header, and in the README. The owner data's age is kept, and over 120 days the summary says to update it.

Tests (`tests/recon/test_asn.py`) build tiny MMDB files in the test (`build_mmdb` in `tests/recon/conftest.py`, with 24, 28 and 32-bit records, IPv4 and IPv6 trees), check lookups and misses, cut the file at every length, flip random bytes 4,500 times, and craft a pointer to itself, a map claiming 16 million entries, 20-deep nesting and a tree pointing back at its root. Each must work or raise `MMDBError` within a second. A last test reads the real file when it's installed.

## The overview

`overview/collect.py` gained one source, `listening_owners: ("ss", "-H", "-tulne")`, and `rules.ports` names the unit of each open port with `parsing.ss_sockets`: "Owned by: sshd (TCP 22); valkey (TCP 6379)." The "needs root" hint shows only when that source is missing (an older snapshot) or empty. `background.py` is untouched: its tick reads only its own fixed list.

`core/parsing.py` gained `ss_address`, `systemd_unit`, `ss_sockets` and `every_address`, used by both.

## Files

Owned: `domains/recon/connections.py`, `domains/recon/asn.py`, `tools/recon/cli_connections.py`, `tests/recon/test_connections.py`, `tests/recon/test_asn.py`.

Shared lines touched:
- `src/athena/safety/probe.py`: two `RECON` entries at the end.
- `src/athena/core/parsing.py`: the `ss` helpers, appended. Tests appended to `tests/core/test_parsing.py`.
- `packages/linux/.../overview/collect.py`: the one `listening_owners` line. `rules.py`: only `ports` and a new `_port_owners` beside it. One test appended to `tests/domains/test_overview.py`.
- `tests/recon/conftest.py`: `build_mmdb`, and the `mmdb` and `owner_db` fixtures, appended.
- `tests/recon/test_skeleton.py`: a `BUILT = {"connections"}` set, so its "not built" test skips built sections (R1, R4 and R5 add theirs), and two page tests stub `connections.collect`, since the real read takes most of a second and longer on a busy test machine.
- `tests/cli_tree.json`: regenerated for `--watch`.
- `README.md`: the `connections` bullet.

Not touched, though out of date: `tools/recon/cli.py`'s epilog still says "Not built yet: every section". Whoever merges last should fix that one line.

## Real output, redacted

`uv run athena recon connections` on this laptop, 2026-12-09. Nothing in the one-shot view needed redacting, since it holds no addresses. The order is `render.py`'s, by severity then rule, so the summary sits in the middle. Shortened with `...`:

```text
Connections
valkey listens on every address, at TCP 6379
  Saw: valkey.service, running as valkey, listens on every address (IPv4 and IPv6) at TCP 6379. Your
firewall's default zone lets in TCP 6379, so other devices on your network can reach it.
  Means: anything on the same network can try to talk to it. valkey stores or serves data, and
services like it are rarely meant for other machines. Many have no password until you set one.
  Do: if only this machine uses it, make it listen on loopback (127.0.0.1) only: in
/etc/valkey/valkey.conf, set `bind 127.0.0.1 -::1`, then restart it. If you don't use it at all, turn it off.
  sudoedit /etc/valkey/valkey.conf
  sudo systemctl restart valkey.service
  sudo systemctl disable --now valkey.service
  ss -tlne
systemd-resolved listens on every address, at TCP 5355, UDP 5355
  ...
Your name lookups go to your router
  ...
Your name lookups aren't encrypted
  Saw: DNS over TLS is off. DNSSEC, which checks answers aren't forged, is no/unsupported.
  ...
passim listens on every address, at TCP 27500
org.kde.kdeconnect.daemon listens on every address, at TCP 1716, UDP 1716, UDP 5353
avahi-daemon listens on every address, at UDP 5353
sshd listens on every address, at TCP 33001
  ...
16 connections from 3 programs, to 5 organisations
  Saw: these programs are talking to other machines right now:
    claude (in org.kde.konsole): 10 connections, to Anthropic, PBC (9); Google LLC
    firefox: 5 connections, to Google LLC (2); Cloudflare, Inc.; Fastly, Inc.; GitHub, Inc.
    NetworkManager: 1 connection, to your router
  Means: each line is a program and who runs the machines at the other end. Big names like
Cloudflare, Google or Amazon are normal: most websites and apps run on them.
  Owner names from DB-IP.com, so a name is likely, not certain.
  Do: if a program surprises you, find out what it is before anything else. Watch connections come
and go with `athena recon connections --watch`, which shows the addresses too and keeps none of them.
  athena recon connections --watch
  ss -tunap
No VPN is on
  ...
```

`--watch`, with remote addresses replaced by documentation addresses (RFC 5737 and 3849) as the fixtures do. The router's private address is kept, as in the fixtures:

```text
Watching, every 5 seconds. It only reads, and keeps nothing: the addresses below
are never saved. Owner names from DB-IP.com. Ctrl+C stops.
claude (in org.kde.konsole): 10 to Anthropic, PBC; Google LLC
firefox: 4 to Cloudflare, Inc.; Fastly, Inc.; GitHub, Inc.; Google LLC
NetworkManager: 1 to your router
NetworkManager: your router, 192.168.1.254 udp/67
claude (in org.kde.konsole): Anthropic, PBC, 203.0.113.1 tcp/443
claude (in org.kde.konsole): Anthropic, PBC, 2001:db8:ff00::1 tcp/443
claude (in org.kde.konsole): Google LLC, 2001:db8:ff01::2 tcp/443
firefox: Cloudflare, Inc., 2001:db8:ff02::3 tcp/443
firefox: Fastly, Inc., 2001:db8:ff03::4 tcp/443
firefox: GitHub, Inc., 203.0.113.2 tcp/443
firefox: Google LLC, 203.0.113.3 tcp/443
Stopped. Nothing was kept.
```

The overview's ports section now ends: "Owned by: NetworkManager (UDP 546); app-org.kde.kdeconnect.daemon@autostart (TCP 1716, UDP 1716, UDP 5353, ...); avahi-daemon (UDP 5353); passim (TCP 27500); sshd (TCP 33001); systemd-resolved (TCP 5355, UDP 5355); valkey (TCP 6379)."

## Not done

- **The page's `w` live view** (plan 8.3) needs `pane.py`, which phases don't edit. `connections.live()` and `changes()` are ready for it. Connections has no `REFRESH_SECONDS`, since a full read takes 0.75 s for the firewall.
- **No `questions.json`** entries: recon has no answers provider, so `athena ask` couldn't answer them yet.
- **No fixture from a real VPN.** The VPN rules are tested with made-up `ip` output (WireGuard with and without IPv6 through it, and the own-table case). A recording from a VPN that really leaks IPv6 is still worth getting, as the plan says.
- **IPsec VPNs** without their own link can't be seen. The `vpn` check's reason says so.
- **Only firewalld** is read. With ufw or plain nftables, the `firewall` check is `skipped`, and listeners say Athena couldn't tell. The zone read is the default zone, which may not be the one on the Wi-Fi link.
- **Other distros' ASN files.** Only Fedora's path is in `asn.PATHS`, and only `dnf` is in the install command.
- **The summary sorts mid-list** in the CLI, because `render.py` orders by severity then rule. A small change there could put each section's `programs`-style summary first.
