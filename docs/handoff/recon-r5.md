# Recon R5: the public lookup

R5 from `docs/recon-plan.md` section 7 is built: `athena recon public`, the `p` key on the Recon page, the network code with its fixed host, and the judging. It's on top of `recon` at `f1e9bb2`.

## Files

```text
packages/recon/pyproject.toml                     httpx>=0.28 added (uv.lock updated)
packages/recon/src/athena/tools/recon/public.py   the only network code: fixed host, every request and redirect checked
packages/recon/src/athena/domains/recon/public.py pure judging, plus one local probe (ip -d -j link show) for tunnels
packages/recon/src/athena/tools/recon/cli_public.py   athena recon public [--yes] [--json] [--stable]
packages/recon/src/athena/tools/recon/public_page.py  p: a ConfirmDialog naming the host, then a worker thread
packages/recon/src/athena/parts/recon/questions.json  new file, one entry (recon.public)
tests/recon/test_public.py                        49 tests, all with httpx.MockTransport
```

Shared edits: the `pane.py` status line now reads "p: public lookup (asks stat.ripe.net, after you say yes)", the README's `public` paragraph and Privacy line, and `tests/cli_tree.json` (the new `--yes`). In `tests/recon/test_skeleton.py` I dropped the `public` row from the "every section is skipped" test, since `athena recon public --json` now refuses without a terminal, and the `p` key test now answers `n` and expects "Nothing was sent". Whoever merges should expect small conflicts there and in `cli_tree.json`.

## What a lookup sends, and to whom

Only after a person says yes, every time. Per address family (IPv4, then IPv6, each forced by binding the local side to `0.0.0.0` or `::`), at most three HTTPS GETs, all to `stat.ripe.net:443`:

1. `/data/whats-my-ip/data.json?sourceapp=athena`
2. `/data/network-info/data.json?resource=<your public address>&sourceapp=athena`
3. `/data/prefix-overview/data.json?resource=<the prefix from 2>&sourceapp=athena`

So six at most. Headers are httpx's defaults with `User-Agent: athena` and `Accept: application/json`. No cookies (a jar that refuses all, and the hook strips any `Cookie` header), no proxy, no `.netrc` (`trust_env=False`), no body. Then one reverse DNS (PTR) query per address that answered, through the system resolver (`socket.getnameinfo`), so your DNS server sees it. Nothing is written to disk. The CLI has no `--save-snapshot`, and on the page F5 drops the answer.

## The guards

- `allowed(url)`: HTTPS, host in `HOSTS` (`stat.ripe.net` only), port 443 or none, no userinfo. It's checked before every step in `get()` and again by an httpx request event hook, so even a request built by hand is refused before it's sent.
- Redirects: `follow_redirects=False`. Each `Location` is joined and checked, so one to another host, to `http://`, or to another port is refused. At most 3 hops.
- Timeouts: 5 s to connect, 8 s for the rest, 30 s for the whole lookup, 5 s for reverse DNS (in a daemon thread, since the resolver has no timeout).
- Responses are capped at 256 KB, decoded. They must be JSON with a `data` object and `status` "ok". Addresses and prefixes go through `ipaddress`: the address must be the family asked for, and the prefix must contain it. AS numbers are range-checked, and names are `sanitize`d, `strip_ansi`d and cut to 200 characters. `judge` checks it all again, so a bad or hand-made answer gives `failed` checks, never a wrong finding.

## Rules and checks

- Checks: `recon.public.ipv4`, `.ipv6`, `.ipv4_owner`, `.ipv6_owner`, `.ipv4_reverse_dns`, `.ipv6_reverse_dns`, `.vpn`. When not looked up, it's one `recon.public` check, `skipped`. No IPv6 is a `failed` check that says it's often normal, so the card reads "partly checked" on IPv4-only networks. That's honest, but say if you'd prefer `skipped`.
- Findings: `recon.public.address` (what sites see), `recon.public.owner` (prefix and AS holder), `recon.public.reverse_dns`, `recon.public.hosting` (the owner's name sounds like a data centre, cloud or VPN, "possible"), `recon.vpn.not_used` (medium, "possible": a WireGuard or tun interface is up, but the owner looks like a normal provider, per family, so IPv6 going around the VPN gets named), and `recon.public.sent` (what was sent, plus the commercial-use note).
- "Looks hosted" is a word list in `domains/recon/public.py` (`_HOSTING`). It's a guess, and it's the first thing to tune if you see false alarms. A virtual machine's `tap` device doesn't count as a VPN.

## How to test it on your own network

None of this has contacted RIPEstat yet. I never sent a real request.

1. `uv sync --extra snip`
2. Refusal with no terminal: `uv run athena recon public < /dev/null`. It should print "Not looked up... no terminal to ask on" and exit 2, sending nothing.
3. Saying no: `uv run athena recon public`, then answer `n` (or just Enter). It should print "Nothing was sent." and exit 1.
4. The real lookup: `uv run athena recon public`, then answer `y`. Check:
   - "Websites see your IPv4 address as ..." matches what your router or `curl -4 https://stat.ripe.net/data/whats-my-ip/data.json` says.
   - The owner line names your provider and an AS number.
   - On IPv6, you get either an address and owner or a failed check saying no IPv6 is often normal.
   - The last finding says how many requests were made (6 with IPv6, about 4 without).
5. JSON: `uv run athena recon public --yes --json | python -m json.tool | less`. `--yes` should skip the question this run only. Run it again without `--yes` and it should ask again.
6. With a VPN connected (WireGuard or OpenVPN): run step 4 again. Expect "looks like a VPN or hosting network". With the VPN interface up but traffic not going through it (split tunnel, or a Tailscale interface with no exit node), expect "Your VPN may not be carrying your ... traffic".
7. If you want to watch what's sent: `sudo tcpdump -n -i any 'port 443 or port 53'` in another terminal during step 4. You should see stat.ripe.net's addresses on 443, your resolver on 53 for `stat.ripe.net` and the PTR names, and nothing else.
8. TUI: `uv run athena`, open the Recon dashboard, and press `p`. A dialog naming stat.ripe.net should appear. `n` sends nothing, and `y` fills the Public card. F5 should drop it again ("Not looked at").
9. `uv run athena recon` and `uv run athena background ...` should never contact stat.ripe.net (tcpdump again).

If RIPEstat has changed its answers, you'll see `failed` checks naming what didn't fit. The response shapes I assumed are in `ripe()` in `tests/recon/test_public.py`: `whats-my-ip` → `data.ip`, `network-info` → `data.prefix` and `data.asns`, `prefix-overview` → `data.asns[].asn/holder` and `data.block.desc`. If a real answer differs, fix the parsing in `owner()`, then the stand-in.

## Not done, or left for others

- The Public card shows R0's "Not looked at" until the first lookup, from `report.cards`, which I didn't edit. `public.card` already has the "Not looked up / p: look up (asks stat.ripe.net)" lines, if `report.cards` is changed to call a section's `card` with an empty result.
- No link to what internet scanners know (plan 7.1, last row). The obvious ones (Shodan, Censys) now want an account, and I didn't make requests to check any link. Pick one and check it loads before adding it.
- The README's "Only the skeleton is built so far" line and `cli.py`'s "Not built yet: every section." epilog are shared. Whoever merges last should update them.
- The VPN check reads tunnel interfaces itself, not R3's VPN state. Once R3 lands, `_vpn` could use its view instead.
- No `lessons.json` or `learning.json` entries for the `privacy` category yet.
