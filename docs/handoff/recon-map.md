# Recon: a terminal map of the network, Bluetooth and the internet

Built on 2026-12-09, on top of `recon` at `095fffc`. The owner asked: "I want to be able to visualise network relationships, including Bluetooth devices, so I can view it in the terminal." Branch: `worktree-agent-ace3e94256e588e31`.

## Commands and keys

```sh
athena recon map              # what's already known. Sends nothing
athena recon map --scan       # network scan, then Bluetooth search, each asking first (--yes for one run)
athena recon map --names      # names devices gave. Your own labels always show
athena recon map --json       # the merged graph, in data_envelope("recon", "map", ...)
athena recon map --ascii      # plain ASCII even on a terminal
```

On the Recon page: `m` toggles the findings and the map (the cards hide while the map shows, to give it room). In the map, up and down move between lines, the panel under it shows the focused line's details and findings, `c` copies the line with its details, and the mouse selects as everywhere else. `s` scans the network after a `ConfirmDialog` naming the range. All of these are `show=False`; the status line names them, and `q Quit` stays in the footer at 100 columns (tested).

## How it's built

- **`domains/recon/netmap.py`** (pure). `merge(networks, bluetooth_graph, connections_graph, findings=, seen=, scope=, bluetooth_state=, names=, hints=)` returns `{"schema": "athena.recon-map/1", "nodes", "edges", "notes", "sources"}`. Node types: `machine`, `router`, `device` (home network), `adapter`, `bluetooth`, `internet`, `organisation`, `place` (this machine's connections to the router or local network). Each node has `label`, `under` (the groups it's drawn in, like `["Only nearby", "Phones and tablets"]`), `facts` (short words for its line), `marks` (findings on it: `sign`, `text`, `severity`, `title`, `rule`) and `details` (lines for the page's panel). `rows(graph, unicode)` gives the tree as `Row(first, rest, body, node, depth)`, `row_lines(row, width)` wraps one row under its guides, `lines(graph, width, unicode)` is the whole printed map, and `details(graph, node)` is what the panel shows, for group headings too.
- **The three graphs:**
  - `network.graph(data)` after a scan, or the new `network.graph_from_memory(range, entry, names)` from `network.json`. Both now carry `own_label` (the person's label). Memory has no ports, services or addresses, so a remembered map says so.
  - `radio.bluetooth_graph(data)` after a search (also gained `own_label`), or the new `radio.bluetooth_memory_graph(summary, names)` from the Bluetooth memory, with link `"remembered"`, since the memory doesn't know what's paired.
  - The new `connections.graph(data)`: places and owner names with connection counts and programs, plus the default route's link (`Wi-Fi`, `wired`, `USB`, `VPN`, from the interface name and the route's flags). It reads the snapshot, which never holds a remote address.
- **Findings on nodes.** Network findings are matched to devices by their subject (hardware or network address), using only the rules in `NETWORK_MARKS` (UPnP, camera open, telnet, plain HTTP, MQTT, maker not listed), and only when not `info`. Connections findings: listeners worth fixing go on this machine ("reachable from your network: valkey"), `recon.vpn.ipv6_outside` and `recon.net.plain_text` on the internet node. Radio: `recon.wifi.twin` and a weak `recon.wifi.yours` on the router, a discoverable adapter on Bluetooth. `!` for low and medium, `!!` for high. Marks come straight after the name, so a narrow line keeps them.
- **No addresses.** Hardware addresses are only used to match findings, then left out of every node. `clean()` also replaces any MAC-shaped text that slipped into a finding's words, and finding commands holding one are dropped from details. LAN addresses show only for devices from a scan made in that run. Tests check the JSON and text for both kinds.
- **Names.** Without `--names` (or `n` on the page) a device shows as its kind; the person's own labels always show, in quotes. A note says names are hidden and how to show them.
- **Layout.** A tree with 3-column guides (`├─ `, `│  `, `└─ `, or `|- `, `|  `, `` `- `` in ASCII), grouped by kind, so 30+ devices stay readable: one line each, and over 30 in one group ends with "and N more: athena recon network devices". Long lines wrap under their guides. Colour by type and group (router cyan, phones magenta, media yellow, computers blue, IoT green), marks red or yellow, but the words always say it, and the legend says so.
- **Missing data, in words:** "No network scan yet: your scope is empty...", "No network scan yet: run athena recon network scan, or athena recon map --scan", "Network devices are from your earlier scans (3 so far, the last on ...)", "Bluetooth memory is off, and there was no search this time...", "Bluetooth memory is on, but holds no devices yet", "Couldn't read this machine's connections (...)", "No default route...", "No Bluetooth radio was found", "Owner names need the DB-IP owner database". The page passes `netmap.PAGE_HINTS`, so its notes say "press s" and "press b" instead of the CLI's options.
- **`tools/recon/map_data.read(...)`** gathers it all: scope and memory from `lan_store`, the Bluetooth memory summary only if remembering is on, `connections.collect()` and `radio.collect()` unless the page passes what it already read. It sends nothing.
- **`tools/recon/cli_map.py`**: `--scan` calls `cli_network.run_scan` (split out of `scan`, so the question is the same) and `cli_radio.bluetooth_scan`. A "no" or a refusal for one still draws the map from what's known; Ctrl+C (exit 130) stops.
- **`lan_store.judge_and_remember(data, range)`**: judging against earlier scans and remembering a finished one, shared by the CLI and the page.
- **`tools/recon/map_page.py`**: `MapView` (rows, notes, legend, details panel), `MapRow` (focusable `Selectable`, wraps itself on resize with `netmap.row_lines`, so its guides continue), and `ask_scan` for `s`: it reads the scope and `network.local()` in a worker, refuses an empty scope or several ranges with a notification naming the command, re-checks the range against the interfaces, asks with `network.what_is_sent` and the "only scan your own" line, then scans in a worker and calls `page.show_network`.

## The page

- **Cards.** Card height is now `auto` with a minimum of 6, since the Connections card's first line already wrapped at 100 columns and its last line was cut off. The Connections card gains `Network: 5 remembered. s: scan` (or `Network: N devices, M to look at` after a scan, or `Network: no scope yet`), and the Radio card `Remembering: N devices, M seen more than once` or `Bluetooth memory: off`. These lines come from the map worker (`_card_lines`), not the sections' pure `card()`s.
- **Findings.** After `s`, the scan's findings join the list as "Your network" (`render.build(judged, extra=...)`; `render.CHECK_NAMES` now includes `network.CHECK_NAMES`). The scan lives on the page only, as the public lookup does.
- **Bluetooth search (`b`)** now passes its radio data to the page, so the map shows what it heard, connected or paired versus only nearby.

## The flaky tests: the causes

1. **`test_skeleton.py::test_a_section_can_ask_to_be_read_again_while_the_page_is_open` (`NoMatches '#recon-card-hardware'`).** The page read every section in one worker, including Radio's real `nmcli` and BlueZ reads (that test stubs only Connections and Hardware). The test closes the app after 0.6 s; on a busy machine the worker was still running, and its `call_from_thread(self._show)` landed after the cards had been removed, so `query_one` raised. A second race was there too: `exclusive=True` marks an older thread worker cancelled but can't stop it, so an older read could land after a newer one and replace it. **Fix:** one worker per section, each read with a ticket. `_landed_one` drops a result older than one already shown, and `_show`, `_fill_findings` and the map do nothing once the cards or the list are gone (`_alive`). Workers also check `is_cancelled` before calling back.
2. **`test_connections.py::test_the_page_shows_the_connections_card`.** Same root: the stubbed Connections card waited for the real Radio read, because all cards were filled at once from the single worker. Under load that took longer than the test's 3 seconds. With a worker per section, the Connections card shows as soon as its own read is done (`test_a_slow_section_never_holds_back_another_card` holds Radio back on purpose). The findings list still waits until every section it shows has landed, so its counts never jump about, and sections are always listed in their fixed order.
3. **`test_shell.py::test_sidebar_switches_tools_and_enter_moves_into_the_tool`.** Not the Recon page: since `916e142` the sidebar shows a page only after the highlight rests for `SETTLE_SECONDS` (0.1 s). The test checked the page straight after `pilot.press("down")`, which takes about 0.143 s here, only 43 ms longer than the timer plus the page's mount. A new `rested()` helper waits for the page to change (bounded at 3 s), and replaces the two other tests' fixed `pause(SETTLE_SECONDS + 0.1)`.

## Tests

`tests/recon/test_map.py` (22): the layout at 80 columns with 32 network and 25 Bluetooth devices, wrapping under the guides, "and N more", ASCII when piped and with `NO_COLOR`, box drawing and colour on a terminal, no hardware or remote address in the text or JSON, the JSON envelope, untrusted text staying plain (CLI and page), names only with `--names`, every missing-data note, the map from memory, the Bluetooth memory, `--scan` asking for each with a "no" still drawing the map, the page's `m` toggle with keyboard moves, `c` copy and mouse selection, `q Quit` at 100 columns, `s` with no scope sending nothing, `s` asking with the range and scanning only on yes (then remembered, carded and listed), the Radio card's memory line, a slow section not holding back another card, an older read not replacing a newer one, and a read landing after the page closed.

## Real run

On the owner's machine, with the scope 192.168.1.0/24 and three remembered scans, `uv run athena recon map` (piped, so ASCII) drew: 5 remembered devices (3 phones or tablets, 1 TV or streamer, 1 computer) under the router, reached over Wi-Fi, 5 organisations on the internet, Bluetooth on with 1 paired, and `! reachable from your network: valkey` on this machine. The notes said the devices came from earlier scans and that Bluetooth memory is off. No names were shown and nothing was committed. Saved as `recon-map.txt` and `recon-map.svg` in the session's scratchpad.

## Not done

- `CLAUDE.md`'s network rule still says a scan runs "never from ... the page". The page's `s` (the owner's request) and `map --scan` both ask first, through the same code. That rule's one line should be updated by the owner.
- No `--width` option; the map uses the terminal's width (80 when piped).
- A map can't show which network device is which Bluetooth device: nothing links them without keeping addresses.
- The page's map rebuilds the whole tree when anything changes; at hundreds of remembered Bluetooth devices, the "and N more" cap keeps that small.
