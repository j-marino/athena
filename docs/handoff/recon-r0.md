# Recon R0: the skeleton, and how R1 to R5 split it

R0 from `docs/recon-plan.md` is built: the `recon` part, `athena recon` with stub sections, the Recon dashboard page, `core/parsing.py`, the probe commands, and redacted fixtures from this machine. Every section says "isn't built yet" through a `skipped` check, and nothing claims a check it didn't do.

**Branch:** recon work goes on the `recon` branch, made from `linux-poweruser` at `2162164`. Start your worktree from `recon`, and merge `recon` to pick up later changes, never `linux-poweruser` or `main`.

## Layout

```text
packages/recon/pyproject.toml                    athena-recon. Add httpx here in R5, not before
packages/recon/src/athena/parts/recon/__init__.py     PART, tools=("recon",)
packages/recon/src/athena/domains/recon/
    section.py      the shape every section follows, Card, not_built(), state(), finding()
    sections.py     SECTIONS (hardware, connections, radio, public) and DEFAULT
    report.py       collect() → snapshot (athena.recon-snapshot/0), judge(), cards(), build()
    render.py       Rich Text for CLI and TUI: finding_lines(), unchecked_lines(), renderables()
    hardware.py     R1   collect(sys_root=SYS_ROOT), judge(data), card(findings, checks)
    connections.py  R3
    radio.py        R4   collect(names=False)
    public.py       R5   pure. Judges what tools/recon/public.py fetched
packages/recon/src/athena/tools/recon/
    __init__.py     TOOL, title "Recon dashboard"
    cli.py          athena recon, and one register() line per section file
    output.py       shared options (--json, --stable, --save-snapshot, --from-snapshot) and show()
    cli_usb.py      R1   athena recon usb
    cli_found.py    R2   athena recon usb found, usb image FILE
    cli_connections.py  R3
    cli_radio.py    R4
    cli_public.py   R5
    pane.py         the page: four cards over the findings list
    guide.py        R2   open_guide(page), on the page's u key
    public_page.py  R5   ask(page), on the page's p key
src/athena/core/parsing.py   nmcli_fields, nmcli_unescape, json_or, ss_listening
tests/recon/                 conftest.py fixtures, test_fixtures.py, test_skeleton.py
tests/recon/fixtures/        recorded and redacted. See below
scripts/record_recon_fixtures.py   records them again, redacting as it goes
```

**A section's contract** (`section.py`): `NAME`, `TITLE`, `collect() -> dict` (probe and file reads only, plain JSON, other people's identifiers dropped here), `judge(data) -> (findings, checks)` (pure), `card(findings, checks) -> list[str]` (pure, a few short lines). Optional: `REFRESH_SECONDS`, which makes the page re-read only that section while it's open (R1 sets it to 2 for sysfs). The page and the CLI find everything through `sections.SECTIONS`, so **no phase edits `pane.py`, `report.py`, `render.py`, `output.py` or `cli.py`**. If you need a change there, keep it small and say so in your note.

**Check ids** are `recon.<section>` today. Replace your section's `not_built` check with real ones named `recon.<section>.<what>`, like `recon.hardware.usb_devices`, so the card's state (`checked`, `partly checked`, `couldn't check`) comes out right. **Rule ids** keep the plan's names (`recon.usb.*`, `recon.hw.*`, `recon.net.*`, `recon.vpn.*`, `recon.dns.*`, `recon.wifi.*`, `recon.image.*`). Findings stay grouped by the section that judged them, so a rule's prefix doesn't have to match its section. Use `section.finding(...)`, and write each detail as Saw, Means, Do.

**Probes:** every command from plan 9.4 is already in `safety/probe.py`, in `RECON` with a timeout each (10 s, and 15 s for the journal). `probe.run(argv)` uses that timeout when you don't pass one. Each was run here as a normal user and took under 0.1 s. `usbguard list-devices` and `list-rules` are in `ROOT_ALLOWED`. `bluetoothctl` is not on any list, and `tests/recon/test_skeleton.py` checks it stays off. If you need a command that isn't there, add it to `RECON` and say so in your note, since that's the one file you may all touch.

## Who owns what

Each phase owns its files outright. "Shared" lists the only lines outside them it should touch.

**R1, USB inventory and rules** (plan section 3, without the baseline)
- Owns: `domains/recon/hardware.py`, `tools/recon/cli_usb.py`, any new `domains/recon/usb_*.py` helpers (like a `usb.ids` reader), `tests/recon/test_hardware.py`, `tests/recon/test_cli_usb.py`.
- Shared: the README's `usb` bullet under "Still to come" in the Recon section, moved into what it does. Regenerate `tests/cli_tree.json` if you add options (`UPDATE_CLI_TREE=1 uv run pytest tests/test_cli_compat.py`).
- Set `REFRESH_SECONDS = 2` in `hardware.py` for the live sysfs view. Point `collect(sys_root=...)` at the `sys_root` fixture in tests.

**R2, the found-USB guide and image recipes** (plan section 4)
- Owns: `tools/recon/cli_found.py`, `tools/recon/guide.py`, a new `domains/recon/image.py`, `packages/recon/src/athena/parts/recon/recipes/usb/*.sh`, `tests/recon/test_found.py`, `tests/recon/test_image.py`.
- Shared: the README's `usb found` bullet. The `usb` recipes section needs no registration: a folder under the part's `recipes/` is a section. Reading devices for the guide's checks goes through `hardware.collect`, so ask R1 for a function rather than editing `hardware.py`.

**R3, connections and owners** (plan section 5)
- Owns: `domains/recon/connections.py`, a new `domains/recon/asn.py` (the MMDB reader, decision 52), `tools/recon/cli_connections.py`, `tests/recon/test_connections.py`, `tests/recon/test_asn.py`.
- Shared: the README's `connections` bullet, and the DB-IP credit line. If `--watch` makes `athena recon connections` run until stopped, no `NO_JSON` entry is needed, since it's an option, not a command. Overview gaining unit names (plan R3) means editing `packages/linux/.../overview/rules.py`: keep it to the `ports` section, and use `core/parsing.py` for anything both read.

**R4, radio** (plan section 6)
- Owns: `domains/recon/radio.py`, `tools/recon/cli_radio.py`, `tests/recon/test_radio.py`.
- Shared: the README's `radio` bullet. `--names` goes on `cli_radio.py`'s command, and reaches `radio.collect(names=True)` through `output.show(..., options={"radio": {"names": True}})`. Drop names in `collect`, so a saved snapshot can't hold them.

**R5, public lookup** (plan section 7). Can run beside the others, since it touches none of their files.
- Owns: `domains/recon/public.py` (pure judging only), a new `tools/recon/public.py` (the only network code: fixed hosts, checked on every request and redirect), `tools/recon/cli_public.py`, `tools/recon/public_page.py`, `tests/recon/test_public.py`.
- Shared: `httpx` in `packages/recon/pyproject.toml`'s dependencies, the README's `public` bullet and its Privacy line about recon, and the commercial-use note. `tests/test_architecture.py` already allows network modules only in `tools/recon/public.py`. The `p` key's status text in `pane.py` should name the host. That one line is the only edit to `pane.py`.

## Fixtures

Recorded on 2026-12-09 from this Fedora 45 KDE laptop, as a normal user: no root, no Wi-Fi rescan, no network traffic. Every command went through `probe.run`, so only listed commands could run. `tests/recon/conftest.py` gives them as pytest fixtures: `command_output(name)`, `probe_source(name, argv)`, `sys_root` and `recon_fixtures`.

| File | From |
|---|---|
| `commands/ss-tunae.txt`, `ss-tunap.txt`, `ss-tuln.txt` | `ss -H -tunae`, `-tunap`, `-tuln`. 9 established, 15 TCP listeners, including Valkey on every address at 6379 |
| `commands/ip-route-default.json`, `ip-6-route-default.json` | `ip -j route show default`, `ip -j -6 route show default` |
| `commands/ip-link.json` | `ip -d -j link show`: Wi-Fi with a random address, Docker bridges, no VPN |
| `commands/ip-neigh.json` | `ip -j neigh`: the gateway, over IPv4 and IPv6 |
| `commands/resolvectl-status.txt`, `resolvectl-dns.txt` | DNS over TLS off, DNSSEC unsupported, the router as resolver |
| `commands/nmcli-wifi.txt` | The Wi-Fi list with `--rescan no`: 13 entries, 3 of them hidden, the one in use is `Home-Network` |
| `commands/nmcli-connections.txt` | `TYPE,AUTOCONNECT` only: 11 saved Wi-Fi profiles, one not autoconnecting, plus loopback and bridges |
| `commands/boltctl-list.txt` | Empty: no Thunderbolt devices |
| `commands/usbguard-active.txt`, `usbguard-enabled.txt` | `inactive` and `not-found` (exit 4): not installed |
| `commands/gsettings-*.txt` | All `true`. This is KDE, so these are GNOME's defaults, not anything in use |
| `commands/journal-usb.txt` | The kernel's USB lines this boot: the Bluetooth radio only |
| `commands/rfkill.json` | Bluetooth and Wi-Fi unblocked |
| `sys/` | The sysfs USB tree: `bus/usb/devices/*` as links into `devices/...`, each device's and interface's attributes, raw `descriptors`, `driver` links, hub ports' `connect_type`, `class/bluetooth/hci0`, `class/iommu/ivhd0`. 4 root hubs and the Intel AX200 Bluetooth radio (`8087:0029`, two class `e0` interfaces, `btusb`, `removable=fixed`), every controller with `authorized_default=1` |
| `files/proc-bus-input-devices.txt` | `/proc/bus/input/devices`: 14 input devices, none on USB |

Each `NAME.exit` holds the exit code.

**How they were redacted** (`scripts/record_recon_fixtures.py`), with each value mapped the same way in every file, so a gateway's address in `ip neigh` matches the one in the routes:
- Hardware addresses, BSSIDs, and the `wlx...` name built from the real one: `00:00:5e:00:53:NN`, RFC 7042's documentation range, or `02:00:5e:00:53:NN` if the original was locally administered, so "is the address random" still reads right.
- Public IPv4: `203.0.113.N` (RFC 5737). Public IPv6: `2001:db8:0:1::HOST` for this machine's own /64, keeping the host part, and `2001:db8:ffNN::N` for remote peers. Link-local IPv6: `fe80::5e:N`. Private addresses (192.168.1.x, 172.x, 127.x) are kept, since they're the same on most home networks.
- Wi-Fi names: `Home-Network` for the one in use, `Nearby-NN` for the rest, with the same name always getting the same placeholder (so the twin rule can still be tested). Hidden networks stay empty.
- The username, hostname and machine id are replaced if found. None appeared.

`tests/recon/test_fixtures.py` fails on any hardware address outside the placeholder ranges, in any separator form, and on any public IPv4 address outside the documentation ranges. **Re-recording overwrites the whole folder**: read every file before committing.

**Still needed, from real devices** (plan section 10): a plain stick, a security key (keyboard and FIDO, which must not trip `storage_and_keyboard`), a phone tethering (a real network adapter) and a hub. A BadUSB-style composite can be faked as a sysfs tree. To add one, plug it in and run the script again, or copy its device folder from a new recording into a separate fixture folder.

## What else R0 did

- `core/parsing.py`: the overview's `nmcli -t` splitting and unescaping, its JSON helper and its `ss` listener parser, moved unchanged. `overview/rules.py` and `overview/bundle.py` use it, and `rules._listening` and `rules._json` are kept as thin names so `background.py` still works.
- `probe.run(argv, timeout=None)`: with no timeout, it uses the command's own from `TIMEOUTS`, or 30 s.
- `tests/test_architecture.py`: recon's domain may not import `subprocess`, `socket`, `httpx`, `requests`, `urllib`, `http` or `ssl`, and the tool may only in `public.py`. Recon is in the "no parts" block list, and a new test runs `athena recon --json` with recon as the only part.
- The page title is "Recon dashboard", because `tests/tui/test_sidebar.py` requires a page's title to differ from its part's ("Recon"). It's a single-page part, so the sidebar shows it without a heading.
- `tests/cli_tree.json` was regenerated. It also picked up the overview's `--brief`, which was missing from it before.

## Not done

- No `lessons.json`, `learning.json` or `questions.json` for recon yet. Each phase adds its own entries. With several of you adding to one file, add `questions.json` entries at the end of the list, so merges are simple.
- `athena ask` doesn't know recon questions yet.
- No `--format ndjson` (plan phase 4 covers this for every tool).
