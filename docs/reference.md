# Athena Reference

Details that `athena --help` and each command's `--help` don't cover.

## Recipes

Recipes are small bash scripts that run analysis tools on challenge files. CTF and Steg come with some, like `binwalk`, `exiftool`, `steghide` with no passphrase, and `pngcheck`. Their output is checked for flags, and appears in the findings as "ran". They run alongside Athena's own checks, several at once.

Press `r` on a page to see its recipes. `e` edits one, `n` adds one, `t` turns one on or off, and `x` removes one of yours. Yours are kept in `~/.config/athena/recipes/<section>/`, and editing one of Athena's makes your own copy there, which replaces it.

A recipe looks like this. `{file}` is the challenge file:

```sh
# athena: title = Look for embedded files
# athena: about = binwalk lists files hidden inside this one.
# athena: when = image archive .bin
# athena: needs = binwalk
# athena: timeout = 60
# athena: clue = ^[1-9][0-9]*\s+0x => Something is embedded after the start
binwalk {file}
```

- `{context}` is a file of likely passwords from the challenge: the file's name, phrases in its metadata, and its README. The built-in `steghide-guesses` recipe uses it.
- `category` (like `pwn` or `rev`) says which kind of challenge its clues are about.
- `when` limits it to some kinds of file: `image`, `audio`, `video`, `media`, `archive`, `text`, `binary`, `elf`, `pdf`, `capture`, a format like `png` or `zip`, or an extension like `.bin`. Without it, the recipe runs on every file.
- `needs` skips it when a program isn't installed.
- `clue` turns output lines matching a regex into clues. `show = clues` lists only the flags and clues, and keeps the rest of the output in the history. That suits noisy recipes like `strings`.
- `replaces` names a check of Athena's own that the recipe does instead. The built-in `flags` recipe has `replaces = flags`, so the flag search through files over 1 MB is done by `strings` and `grep`, which are much faster. If that recipe is off or can't run, Athena does the search itself again.

On the command line, `athena ctf analyze` and `athena steg analyze` run the recipes too, unless you add `--no-recipes`. `athena recipes` manages them: `list`, `show`, `run SECTION PATH`, `history SECTION`, `new SECTION NAME`, `enable`, `disable` and `where`.

**Add a section** by making a new folder, like `~/.config/athena/recipes/forensics/`, with recipes in it. It appears in the sidebar the next time you open Athena.

**History.** Press `h` to see every recipe that ran in a section, with its output. Enter runs one again on the same file. It's kept in `~/.local/share/athena/history/`.

**The sandbox.** Recipes only run inside [bubblewrap](https://github.com/containers/bubblewrap), in case a malicious file exploits a bug in a tool. Inside, there's no network and no home folder. The system is read-only, and the challenge file is the only one of yours, also read-only. Work happens in a scratch folder that's thrown away. Each recipe has time, CPU, memory and file size limits, and everything stops when Athena does. Athena also refuses any recipe that would run the challenge file itself, like `bash {file}`. Without bubblewrap, recipes are only shown as commands to try.

## Colour schemes

Press `T` to choose a colour scheme. Moving through the list previews each one, Enter keeps it, and Esc goes back. Your choice is remembered. `athena --theme nord` uses one just for that time.

To make your own, add a TOML file to `~/.config/athena/themes/`, like `midnight.toml`:

```toml
primary = "#7aa2f7"
secondary = "#bb9af7"
accent = "#ff9e64"
background = "#1a1b26"
surface = "#24283b"
foreground = "#c0caf5"
success = "#9ece6a"   # flags
warning = "#e0af68"   # clues
error = "#f7768e"
dark = true
```

Only `primary` is needed. The colours of flags, clues and tips come from the theme too.

## Privacy

Athena has no accounts or telemetry, and it doesn't use any AI service.

**Clipboard**
- Only watched while the assistant is on, and recognised entirely on your machine.
- Only the latest item is kept, in memory, and it's cleared when you turn the assistant off.
- Anything a password manager marks as secret is skipped. **This relies on the manager setting that marker**, so a password copied any other way is treated as normal text and shown in the panel. Turn the assistant off if that's a concern.

**AI agents**
- Each `--format agent` answer adds a line to `~/.local/state/athena/agent-events.jsonl`: when, which command and option names, which agent, and sizes. Never values, paths or anything that was read.
- The task board keeps what you and your agents write on it, and the project's path, in `~/.local/share/athena/boards/`. Only you can read it, and it's never sent anywhere.

**Network**
- CTF, Steg, Decode, Links & IPs and Screen make no network requests of their own, and recipes have no network.
- Recon transmits on a radio only for a Bluetooth search you asked for and said yes to. It sends nothing over the internet unless you run `athena recon public` (or press `p` on its page) and say yes. That sends up to six HTTPS requests to `stat.ripe.net` only: which address am I, which network is it in, and who announces that network, once over IPv4 and once over IPv6. They hold only your address and its network, plus `sourceapp=athena`, with no cookies. The RIPE NCC then knows that address used Athena. Your DNS server is also asked for each address's reverse name. Nothing is kept: the answer is shown and dropped.
- `athena recon network scan` sends packets only to the range you added with `athena recon network scope add`, and to mDNS's and SSDP's local multicast groups. Adding a range and each scan ask for your sudo password, because an agent could type yes; `--yes` skips nothing. Athena never sees the password, and runs nothing as root. It needs a sudo that asks for one. This guards Athena's own commands: a program running as you could still send packets without Athena. Athena keeps nothing about your router or Wi-Fi, so it can't tell your home from another network with the same range. You're the one who says it's yours, and a finished scan's devices are remembered under that range. Devices on your network see the packets.
- The Web tool only contacts hosts in your scope, and only when you start an inspection or discovery. Those sites see your IP address.
- Learning resources are only links. They open in your browser when you choose one.
- Wordlists are only downloaded when you ask, from GitHub.
- A username lookup sends one request to each of about 700 sites from your IP address, and only after you press Enter.
- Your first lookup also downloads the site lists from GitHub.
- Links and searches open in your normal browser, where you may be logged in. Some sites, like LinkedIn, may show people that you viewed their profile.
- Athena never contacts platforms that ban automated access, like LinkedIn and Instagram. It gives you a link to open yourself.

**Terminal**
- The shell hook sends nothing unless an assistant is running, and only on this machine. `athena assist hook` prints the code it adds.

- Only the command you ran, its exit code and its folder, after it finishes. Never what you type before pressing Enter, and never output. If you've turned on tips (`athena tips on`), it also writes commands to a separate private file in memory, until that terminal closes. When it closes, the hook also writes that terminal's aliases and function names there, for Athena to read and delete. Apart from that, it only sends anything while an assistant is running, to a file in your private runtime folder (`$XDG_RUNTIME_DIR`, kept in memory and cleared when you log out), which Athena deletes when the last assistant stops. A command that starts with a space isn't sent, the same as for shell history. Passwords, tokens and keys in commands are hidden before Athena looks at them. `athena assist status` shows whether it's installed and watching, and `athena assist uninstall` removes it.

**Your files**
- People profiles, saved progress and recipe history are stored in `~/.local/share/athena/`, readable only by you. Recipe history includes each recipe's output and the paths of the files it ran on.
- If you turn on remembering Bluetooth devices, `~/.local/share/athena/recon/bluetooth.json` holds the devices your searches heard, yours and other people's, with their addresses and names, but never where you were. `athena recon radio forget --all` deletes it.
- Your network scope is in `~/.config/athena/network-scope.json`. After each finished scan, `~/.local/share/athena/recon/network.json`, readable only by you, remembers the devices on that range: hardware address, maker, the names they gave, kind, your label, when first and last seen, and how many scans saw them. It's keyed by the range only, so it never records which Wi-Fi network or place you scanned from, and holds no addresses. A stopped scan isn't remembered. `athena recon network devices` lists them, `name MAC "Living room TV"` labels one, `forget MAC`, `forget RANGE` or `forget --all` deletes them, and removing a range from the scope forgets its devices too.
- Screenshots are held in memory. KDE briefly saves each one to `~/Pictures`, and Athena deletes it straight away, though a crash could leave one behind.
