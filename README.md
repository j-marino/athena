# Athena

Understand and improve your Linux machine, and learn as you go. Athena shows who can get into your machine and what's holding it back, explains commands, teaches through real hands-on levels, and helps with CTFs. There's no AI in it, and it never changes anything by itself.

> **Early development.** Expect bugs. Results can include false positives or errors, so check anything important yourself. Commands and file formats may still change.

## What it does
*tldr: CTF aid, QR code scanning & OCR screen extraction, **basic** network and bluetooth recon, fedora system recon, development 'games' and some natural language query capabilities* 
- **One-screen overview.** `athena overview` covers who can log in, open ports, security basics, updates, recovery and health. It also lists what it couldn't check, so a short list isn't mistaken for an all-clear.
- **What's slowing it down.** `athena system bottlenecks` shows what programs are really waiting on, and `athena system boot` shows where your boot time goes.
- **Package health.** `athena packages` finds security updates, leftovers from old system versions and broken dependencies. It only understands `dnf` so far. **developments and tests have only been done so on a Fedora 45 KDE Plasma 6.8.4 system running zsh**

**Your network and security**
- **Network checks.** Athena warns about open or badly encrypted Wi-Fi, and says nothing about protected networks. It shows what's listening and what your firewall lets in. It scans your own network only when you ask, in a range you added yourself (`athena recon network`), and never anyone else's.
- **Who's trying to get in.** `athena overview activity` shows failed SSH and sudo attempts, and flags a login that worked after failed tries.
- **Root off by default, to change:** `sudo "$(which athena)" collect` reads what only root can see, saves it for you alone, and changes nothing. Everything else refuses to run as root.

**Running in the background, if you want it**
- **Warnings and history.** `athena background on` adds a small check about once an hour. It warns about things like a new SSH key, a new account or a new open port, and tracks your boot times. No Athena process stays running between checks, and warnings can be up to about an hour late.
- **Command tips.** `athena tips on` learns when a terminal closes, and only mentions serious time saves and missed flags. It keeps shapes and counts, never your arguments.

Both are off until you turn them on.

**Some development 'games'**
- **Hands-on games.** Fix real problems with real programs in a sandbox: git, Linux, regex, bash, SSH, networking, SQL, security and systemd. The overview suggests levels for what it finds on your machine.
- **Containers, a first taste.** Docker levels use real containers through rootless podman, and Kubernetes levels use a real API server with the real `kubectl`. There's only one level for each so far.
- **Systems programming.** `athena systems` teaches Rust by writing real code in your own editor. It follows the chapters of the free Rust book, and shows pictures of what memory is doing.
- **Explain any command.** `athena cmd explain 'tar -xzf x.tgz'` says what each flag does, and `athena cmd check` warns about risky commands. Neither runs them.
- **Ask in plain English.** `athena ask "is this wifi safe"` matches your question to a written answer, using live checks where it can.

**Also in the box**
- **CTF tools.** Find flags and clues in files, decode text, look for hidden data in images and audio, and test websites you're allowed to test.
- **OSINT and screen tools.** Check where a username exists, clean up links and addresses, and read QR codes and text from your screen.
- **Only what you want.** Install just the parts you use, like `uv tool install '.[games]'`.

**How it behaves**
- **No AI.** Answers come from written rules, so anyone can check how Athena got them.
- **It doesn't change your system.** Suggested commands are yours to run, with what they do and, where there is one, how to undo them.
- **Nothing leaves your machine,** apart from things you ask for, like downloading a wordlist or inspecting a website.
- **Readable by scripts and AI.** Commands that report something take `--json`, in one shape described by `athena schema`.

## Who it's for

Initially this started as a tool to scan on screen QR codes but it developed into more a of a swiss-knife utility.
Athena is for people who want to get better at Linux (currently fedora) and some basic security, and understand their own machine as they go: from someone learning the command line to someone working through CTFs. It explains what it finds, and suggests what to try, but you still do the work. It doesn't replace tools like Ghidra, Wireshark or CyberChef.

It's only tested on Fedora with KDE Plasma on Wayland. Screen capture and the clipboard features need that setup, and other tools may work elsewhere.

## Install

You need [uv](https://docs.astral.sh/uv/), Tesseract for reading text from images, `wl-clipboard` for the clipboard, and bubblewrap to run recipes in a sandbox. Recipes use tools like `binwalk`, `exiftool`, `steghide` and `pngcheck` when they're installed.

```sh
sudo dnf install uv tesseract wl-clipboard bubblewrap
git clone https://github.com/j-marino/athena.git
cd athena
uv tool install '.[all]'
```

**Only want some of it?** Athena comes in parts, and you only install what you want:

| Part | What's in it |
|---|---|
| `linux` | Overview, packages, boot, tips |
| `games` | Learn git, Linux and more by fixing real problems |
| `systems` | Learn systems programming by writing real Rust, with pictures of memory |
| `ctf` | CTF, Steg, Decode, Web and Wordlists |
| `osint` | OSINT, and Links & IPs |
| `screen` | Screen capture, QR codes and reading text. `.[all,snip]` adds screen snipping |
| `recon` | What's plugged in, what your machine talks to, and what's around you. Early: see [Recon](#recon) |

```sh
uv tool install '.[games]'          # just games
uv tool install '.[linux,games]'    # Linux and games
athena parts                        # what you have, and what else there is
athena install ctf                  # add a part, keeping what you have
athena remove ctf                   # remove a part. Your own files stay
```

Installing without choosing, as `uv tool install .`, gives just the core: asking questions, lessons and your own recipes. If you ask for a part you don't have, Athena says how to get it.

This puts `athena` in `~/.local/bin`, so you can run it from anywhere. If your shell can't find it, run `uv tool update-shell` and open a new terminal.

Athena needs Python 3.13 or newer, which uv installs for you if your system doesn't have it.

**To update**, run `athena update`. It pulls the latest version into the folder you installed from and reinstalls it, after asking. It won't run if you've changed files in that folder. Updates never touch your own files: recipes are in `~/.config/athena/`, and wordlists, history, progress and profiles are in `~/.local/share/athena/`. If an update changes one of Athena's recipes that you've made your own copy of, yours stays as it is, and `athena recipes list` tells you, so you can compare them with `athena recipes diff`.

To remove Athena, run `uv tool uninstall athena`.

## Quick start

```sh
athena                          # open the TUI: arrow keys and Enter pick a tool, q quits
athena ctf analyze ~/ctf/chal   # scan a challenge folder or file
athena ctf open ~/ctf/chal      # the same, in the TUI with the assistant on
athena explain                  # short lessons on CTF techniques
athena --help                   # every command. Each one has its own --help too
```

`athena --help` is the full manual: every command and option, the TUI's keys, and where Athena keeps your files.

Results are a short summary. **Flags** come first, with how Athena reached each one. Flags in the format the challenge gives lead, and placeholders like `CTF{...}` are set aside as examples. If Athena picks the wrong format, change it with `--flag-prefix PREFIX`, or set the flag prefix on the page in the TUI. **Start here** then lists what's most worth trying, with a command for each, and everything else gets one line. Add `--details` to see every explanation, command and learning link. For example:

```
Flags ───────────────────────────────────────────────
  TRIAL{n0t_3v3ry_jp9_15_4_p1ctur3}
    holiday_photo.jpg!notes.txt: holiday_photo.jpg is really a ZIP archive -> notes.txt inside -> found as plain text
```

## Tools

The sidebar names each page by what it does, and the commands keep their short names.

| Page | What it does | Command line |
|---|---|---|
| **Analyze challenge** | Reads challenge files for flags and clues, and says how it found them | `athena ctf analyze PATH` |
| **Hidden data (steg)** | Looks for hidden data in images, audio and video | `athena steg analyze PATH` |
| **Decode text** | Decodes base64, hex, base32 and more, through every layer, and identifies hashes | `athena decode auto TEXT` |
| **Web challenges** | Finds clues and unlinked pages on websites you're allowed to test | `athena web inspect URL` |
| **Wordlists** | Downloads and chooses wordlists for passwords, web paths and fuzzing | `athena wordlists get rockyou` |
| **Links, IPs & CVEs** | Finds links, IPs, domains and CVE numbers in text, and cleans them up | `athena indicators scan TEXT` |
| **Username search** | Checks where a username exists, and keeps people profiles | `athena osint username NAME` |
| **Screen text & QR** | Captures the screen or a region, and reads QR codes and text | `athena screen snip` |
| **Practice games** | Teaches git, Linux, SQL, networking and more by fixing real problems with the real programs, in a sandbox | `athena games play git` |
| **Rust practice** | Teaches Rust in the order of the book, by writing real code, with pictures of memory | `athena systems play rust` |
| **Ask a question** | Plain-English questions, matched to written answers, without AI | `athena ask "is this wifi safe"` |
| **Package health** | Security updates, leftovers and broken packages. It changes nothing | `athena packages` |
| **Shell tips** | Where your own commands could be shorter. Off until you turn it on | `athena tips` |
| **Machine overview** | Your machine on one screen: who can get in, and what to improve. It only reads | `athena overview` |
| **Boot time** | Shows how your Linux machine is doing, and explains why. It only reads | `athena system boot` |

## Systems

Learn systems programming by writing real code. It starts with Rust, and follows the chapters of the free book [The Rust Programming Language](https://doc.rust-lang.org/book/), so you can practise each chapter as you reach it. The problems are Athena's own, taken from real programs: a TCP server, a PNG reader, a thread pool, an arena allocator. Each says plainly what's simplified compared with the real thing.

```sh
athena systems                     # the languages, and what's next
athena systems list rust           # the levels, in the order of the book
athena systems play rust           # the next level: keys for check, picture, hint, shell
athena systems picture ID          # step through what memory is doing, with the arrow keys
athena systems check ID            # build your code and run the tests, in a sandbox
athena systems error E0382         # what a compiler error means, in plain English
athena systems needs               # whether Rust is installed, and how to get it
```

**You write real Rust.** Each level is a normal Cargo package in `~/.local/share/athena/systems/work/`. Open it in any editor. Athena builds it with the real compiler and runs tests against what it does, so any correct solution passes. Some of those tests are hidden until you check. When the compiler complains, you see its own words in full, with a note in plain English and a list of what it marked in your code.

**Pictures.** Levels step through stack and heap boxes with arrows, how long each borrow lasts, and threads waiting on locks. They're plain text, fit in 80 columns, and need no colour. Two of them come from running a real program, so you see your machine's real addresses and counts.

**Safety.** Checks and pictures run in the sandbox, with no network, none of your files, and the usual limits. Your folder is read-only during a check, so nothing a build does can change your code. Your Rust toolchain is shown read-only inside the sandbox, and `CARGO_HOME` and `target/` stay in Athena's cache, so your real `~/.cargo` isn't touched. Levels use only Rust's standard library, because there's no network to fetch crates with. Athena never installs Rust: `athena systems needs` shows the commands for you to copy.

If you run `cargo` yourself in your own terminal, that doesn't use the sandbox. An editor's Rust plugin may also build the folder. Athena's levels have no `build.rs`, so building them runs nothing, but `cargo test` runs the level's code as you. `athena systems shell ID` gives you a terminal in the sandbox instead.

Your code is only deleted if you run `athena systems reset ID`, which asks first. Solving a level leaves it alone. Your progress is only which levels you solved and when, in `~/.local/share/athena/systems/progress.json`. Build folders are in `~/.cache/athena/systems/`, and `athena systems clean` removes them.

## Games

Levels teach by doing. Each gives you a real problem and the real program, on a throwaway copy, and tells you when it's fixed. Any correct solution passes, because Athena checks how things ended up, not what you typed.

```sh
athena games                 # the subjects, and what's next
athena games list git        # the levels in a subject
athena games play git        # the next git level
athena games needs           # which programs are missing, and how to get them
athena games get docker      # download what a subject needs, after asking
```

There's also a Games page in the TUI. Pressing Enter on a level hands your whole terminal to it, and the TUI comes back when you leave.

There are 139 levels: git (40), Linux (18), regex and text tools (11), bash scripting (12), SSH (11), networking and HTTP (11), SQL (16), security basics (8), systemd unit files (10), and one each so far for Docker and Kubernetes. The systemd levels teach writing unit files, and no service really runs in them, because that can't be done safely in a sandbox. SQL levels work with the `sqlite3` program, or with `python3 -m sqlite3` from Python 3.12 or newer.

Inside a level, these help:

| Type | To |
|---|---|
| `game brief` | Read the longer description |
| `game hint` | Get a hint. Ask again for more |
| `game check` | See what's still wrong |
| `game answer VALUE` | Say what you found, in levels that ask |
| `game explain` | Read what the level was about |
| `game solution` | See a solution |
| `game reset` | Start the level again |
| `game next` | Move on |
| `exit` | Leave. Your work stays until you solve the level or reset it |

Nothing is locked, and there are no points. If a level says something you already know, `athena games detail goal` keeps levels to just the goal and the result.

**Your own levels.** A level is a text file. `athena games new mine/first` writes a working example in `~/.config/athena/games/mine/`, and `athena games verify PATH` proves a level works. A new folder there is a new subject, and a level with the same id as one of Athena's replaces it. Updates never touch these files. The first time you play levels you added, Athena says they aren't its own. Their text is treated as untrusted, and what they print goes through a filter, so they can't write to your clipboard or make your terminal type a reply. Share levels with care: the sandbox is the protection, and a bug in it or the kernel would be the remaining risk.

**Safety and privacy.** Levels run in a sandbox with no network, and none of your files, git config or credentials. They need bubblewrap, and without it they can be read but not played. Games make no network requests, except a download you agreed to with `athena games get`. Hints and solutions are only shown, and nothing types or runs them for you.

Levels also have limits, so a mistake stays inside the level. They can start up to 256 processes and use up to 2 GB of memory, and a level's folder can grow to 1 GB before Athena stops it. Where your system allows it, systemd enforces the process and memory limits, so a program that uses too much memory is stopped without ending your shell. Elsewhere Athena sets them with `ulimit`, which is a little less exact. If you run something that uses up every process, your shell can't start anything else, but `exit` still works at once.

Levels about networks and servers use a private network that exists only inside the level, built with the same tools a real one uses. It can't reach your real network. Their "other computers" have their own addresses but share the level's files. They need user namespaces, which some systems restrict, and `athena games needs` tells you if yours does.

**Docker levels** use real containers, with rootless podman. They need `podman` and one small image, which `athena games get docker` downloads after showing its size (about 4 MB) and asking. It's pinned to a fixed digest. The `docker` command in these levels is really podman, which takes the same commands. Each level has a private store of its own in `~/.cache/athena/games/run/`, so it can't see your own images or containers. Athena never uses a Docker daemon or `~/.docker`.

This is the one exception to the sandbox: podman's service runs outside bubblewrap, because rootless podman can't run inside it, and your shell in the level talks to it over a private socket. Only Athena's own levels can do this, and levels you add can't. The `docker` command in a level refuses mounting folders from outside the level, publishing a port to your whole network, and reaching the internet. That guards against mistakes, not against someone trying to get round it on purpose, because anyone with that socket could ask podman to mount any folder you can read. A published port really opens on your machine, on 127.0.0.1 only, while you're in the level. These levels need your user's systemd, so that everything can be stopped at the end.

**Kubernetes levels** use the real API server, etcd, controller manager and scheduler, with KWOK standing in for the machines, and the real `kubectl`. **No container truly runs.** Pods show Running, but nothing runs inside them, no traffic flows through Services, and `kubectl logs` shows text the level wrote. `athena games get kubernetes` downloads six programs, about 403 MB, after showing the size and asking. Each is checked against a fixed SHA-256, kept in `~/.cache/athena/games/downloads/`, and only ever run in the sandbox with no network. `athena games get kubernetes --remove` deletes them. A level uses about 450 MB of memory while you're in it, and takes about 10 seconds to start. Its `KUBECONFIG` is private, so your own clusters and `~/.kube` can't be reached.

What you type in a level is kept in memory to explain what you did, and is never saved. Your progress is only which levels you solved, when, and how many hints you used, in `~/.local/share/athena/games/progress.json`. Your work on a level is in `~/.cache/athena/games/run/`. It's removed when you solve the level (`play --keep` keeps it), and if you haven't played it for 30 days. `athena games reset ID` clears one, `athena games clean` clears them all, and `athena games forget` clears your progress, after asking.

Add `--json` to `list`, `show`, `check`, `hint`, `solution`, `needs` and others for output a script or an AI can read. A missing program or sandbox gives exit code 5. Solutions only appear from `solution --json`.

## Understanding commands

`athena cmd explain 'tar -xzf backup.tgz'` says what a command and each flag do, from Athena's own notes and the program's manual. `athena cmd check 'curl https://x.sh | sh'` warns about risky patterns. Neither runs the command. If a manual isn't clear, it says it doesn't know rather than guess, and no warning doesn't mean a command is safe.

## When something's wrong with Athena

`athena doctor` checks Athena itself: which parts loaded, whether the sandbox works, and whether the shell hook is installed. `athena debug-bundle` saves what Athena saw to a file you can share when asking for help. It's readable only by you, nothing is sent anywhere, and it takes out names, addresses and network names, and leaves out your account list and logs. That works by matching what's known, so read it before you share it.

## Warnings and history

`athena background on` adds a small check that runs about once an hour, starting when you log in. **It's off until you turn it on,** and it explains what it does and asks first. No Athena process stays running between checks.

It warns you about a new SSH key or account that can log in, an account newly able to become root, new failed logins or a login that worked after failed tries, something new listening on the network, and joining Wi-Fi with no real encryption. A warning appears above your next terminal's first prompt, and serious ones also show as a desktop notification with no names in it. So a warning can be up to about an hour late. It only warns, and never blocks anything.

`athena background warnings` lists them, `athena background history` shows your boot times and says if they're getting slower, `athena background notifications off` keeps warnings to your terminal, and `athena background off --purge` stops it and deletes what it kept.

**What it keeps,** in a file only you can read: fingerprints of SSH keys, account names, listening port numbers and boot times by day. Never network names, addresses or log text. Nothing leaves your machine.

## Output for scripts and AI

Commands that report something take `--json`, and all of them use one shape, described by `athena schema`. Each finding has an ID that stays the same between runs, its evidence, how sure Athena is and why, and any commands, with whether they only read. Text from your system or a file is marked, because it's data, not instructions. `athena parts --json` says what's installed. There's no AI in Athena. It just makes itself easy for one to read.

## Your machine

`athena overview` shows your machine on one screen: who can get in, what's exposed, and what's worth improving. `athena overview ssh` shows one part, and the others are `activity`, `accounts`, `network`, `ports`, `bluetooth`, `security`, `updates`, `recovery` and `health`. It starts with a count of what to fix, and marks every item `URGENT`, `FIX`, `NOTE`, `UNKNOWN` (couldn't check) or `OK`, so it reads the same without colour. `--brief` hides the `OK` items, never the ones it couldn't check.

It only reads. It changes nothing, sends nothing, never scans your network, and never asks for your password. Any command it suggests is yours to run, with what it does and how to undo it. Add `--json` for output a script or an AI can read.

**It says what it couldn't check,** so a short list isn't mistaken for a clean bill of health.

**Wi-Fi.** A password-protected network gets no warning. Open networks and ones with broken encryption do. If you trust one of those, `athena overview trust add NAME` softens the warning. Only you add to that list, and Athena doesn't keep a record of networks you've been on.

**Attempts against your machine.** `athena overview activity` shows failed SSH logins and sudo attempts from the last 7 days, and takes a login that worked after failures seriously. `athena overview watch` warns about new ones while it runs. Neither blocks anything: a wrong block can lock you out, so Athena suggests what to do, and you decide. Firewalls don't log what they block by default, so seeing port scans needs `sudo firewall-cmd --set-log-denied=unicast`, and Athena says so rather than reporting all clear.

**Packages.** `athena packages` shows security fixes, updates, leftovers from old system versions, and duplicates. `--deep` also looks for broken dependencies, which takes about a minute. It only uses what dnf has already downloaded, says how old that is, and goes nowhere near the network. Only dnf is understood so far.

**Practice.** If you have the games part, the overview also suggests a level that teaches the fix for what it found, like setting up a key login if your SSH server accepts connections. Levels you've solved aren't suggested again, and it only suggests: nothing starts by itself.

**Some answers need root.** Who can really log in over SSH depends on settings only root can read. To include them:

```sh
sudo "$(which athena)" collect   # reads, saves one file only you can read, and exits
athena overview                  # now includes it
athena collect --forget          # deletes it
```

`collect` runs a fixed list of read-only commands. It never keeps password hashes (only the names of accounts with an empty password), never reads private keys, and changes nothing. After 30 days what it saved is ignored. `athena collect --print` shows what it gathered without saving. Everything else in Athena refuses to run as root.

## Recon

`athena recon` answers "what's plugged into me, what am I talking to, and what's around me". It has four sections: `usb` (USB devices and ports), `connections` (what your machine talks to), `radio` (Wi-Fi and Bluetooth near you) and `public` (what the internet sees of your connection). The TUI has a Recon dashboard with a card for each. Its output is laid out like the overview's: a count first, then a heading per section with its own counts, and every item marked `URGENT`, `FIX`, `NOTE`, `UNKNOWN` (couldn't check) or `INFO` (nothing wrong, for your information). Each explanation reads as Saw, Means and Do, with the commands to copy on their own lines. `athena recon` shows the `INFO` items as one line each, and a section like `athena recon usb` explains them all. `--details` explains everything, and `--brief` hides the `INFO` items, never the ones it couldn't check.

**Copying from the page.** On the Recon and Overview pages, drag over any text with the mouse, and letting go copies it (`ctrl+c` copies it again). Or press Tab to reach a finding and move with the arrow keys: `c` copies the whole finding as plain text, `y` its first command, and `1` to `9` another of its commands. Copies go through `wl-copy`. If that's missing, Athena asks the terminal to copy instead, which some terminals ignore. Holding Shift while you drag always uses the terminal's own selection.

**`athena recon usb`** lists every USB device, with a plain name from your system's `usb.ids` list, what each part of it says it is (a disk, a keyboard, a network card), which driver took it, and what the kernel made from it, like `sdb` or `usb0`. Then it looks for devices that don't fit: a "drive" that can also type, which is how a BadUSB attack works; something that calls itself a drive but has no storage part; and a device that added a network card, which matters most if your internet traffic now goes through it. A device can claim to be anything, so these only ever say "possible". A security key, which types one-time codes, isn't mistaken for one. It also says how your machine treats a new device: whether it's trusted the moment it's plugged in (Linux's default), whether USBGuard is on, with the steps to set it up for you to copy, whether your desktop mounts new drives by itself, and for Thunderbolt, whether an IOMMU fences devices off from memory. Serial numbers are never kept. On the Recon page, the Hardware card reads the USB list again every 2 seconds while the page is open, so a stick shows up as soon as you plug it in.

**`athena recon connections`**: what your machine talks to, grouped by program and by who owns the other end. It points out services listening on every address instead of only this machine, with the fix to copy (like a database other devices on your Wi-Fi could reach), whether a VPN is on and whether IPv6 goes around it, and where your name (DNS) lookups go and whether they're encrypted. `athena recon connections --watch` shows connections live with their addresses, every 5 seconds, and keeps nothing. A saved snapshot holds counts, programs, ports and owner names, never a remote address or your own. Owner names from DB-IP.com: its free data (CC BY 4.0), read from disk from Fedora's `dbip-lite-asn` package (`sudo dnf install dbip-lite-asn`), so naming an owner contacts nothing. The names are likely, not certain.

**`athena recon radio`**: Wi-Fi and Bluetooth near you, from what your machine already heard. It counts nearby networks by security and band, says how crowded your channel is, warns about a network with your network's name but different security (an "evil twin"), and checks whether your Wi-Fi address is random. It counts your saved Wi-Fi networks, without reading their names, since together they say where you've been. Bluetooth is read from `rfkill` and `/sys`, and nearby devices only from the Bluetooth service's memory when it's already running. NetworkManager's list can be minutes old, because Athena never asks for a new scan. Other people's network and device names are left out, and in `--json` too, unless you pass `--names` (or press `n` on the page), and they're never saved: `--names` can't be used with `--save-snapshot`. It doesn't look for trackers that follow you, since that needs a history of places. Your phone has a feature for that.

**Bluetooth off, and on only for a search.** If Bluetooth's service is running or starts at boot, recon offers two commands to copy, each with its undo: `sudo systemctl disable --now bluetooth.service` stops it now and at every start, and `rfkill block bluetooth` powers the radio itself down. It says whether the block lasts after a restart on your machine (systemd-rfkill usually puts it back). `athena recon radio --bluetooth-scan` (or `b` on the Recon page) searches for nearby devices for 20 seconds (`--seconds` from 3 to 60). **A search transmits,** so it asks first every time, saying so. `--yes` skips the question for that one run. If the service is stopped or the radio blocked, it shows `sudo systemctl start bluetooth.service` and `rfkill unblock bluetooth` for you to run, and runs neither itself, since Athena never uses sudo. It searches through the Bluetooth service over D-Bus, never `bluetoothctl`, and always stops the search, even on Ctrl-C. Afterwards it offers the commands that put Bluetooth back as it was before the search. It listens for Bluetooth Low Energy as well as classic Bluetooth, which is how most phones are heard. For each device it shows what it probably is ("probably an iPhone or other Apple device", "headphones", "TV"), from what the device sends about itself, and its signal as near, in the room or farther away. Names and makers only with `--names`. Hardware addresses are never shown, and nothing from a search goes in a snapshot: `--bluetooth-scan` can't be used with `--save-snapshot`.

**If your phone doesn't show:** phones only answer by name while their Bluetooth settings screen is open. The rest of the time they send short signals with a made-up address that changes every 15 minutes or so, often with no name, so Athena can only say "probably a phone". Open Bluetooth settings on the phone and keep it open while Athena searches, hold it near the computer, and try `--seconds 30`.

**Remembering Bluetooth devices, if you turn it on.** `athena recon radio remember on` keeps what each search hears, so Athena can say which devices have been nearby in more than one search, which are new this time, and which were seen before but not now. It's off until you turn it on, and `remember off` turns it off again. It's kept in `~/.local/share/athena/recon/bluetooth.json`, readable only by you. For each device it keeps the addresses it used, its name if it sent one, what kind it probably is, its maker, when it was first and last seen, how many searches it was in, and its strongest signal. **That includes other people's devices and their names**, since that's what makes it useful. It never keeps where you were: no Wi-Fi names, no addresses on a network, no location. Phones change their address, so one phone may show as several devices. Athena groups them by a name or a pattern in what they send where it can, and marks that "possibly the same device". `athena recon radio devices` lists them, `name d3 "My phone"` labels one of yours, and `forget d3` or `forget --all` deletes them. Remembering only adds to the list when you run a search: nothing searches by itself. `athena recon` with no option never searches, and neither does the background job.

**A USB stick you found:** `athena recon usb found`, or `u` on the Recon page, walks you through copying a stick you found to a file: block new USB devices, plug it in, allow only its storage part, make it read-only, copy it with `dd`, and unplug it. Athena never runs these commands and never has root: you copy each one, and Athena checks the result itself by reading `/sys`. If the stick says it can type, add a network card or wireless, or is a hub, the guide ends there: unplug it. The steps can't stop the kernel reading the stick's descriptors, partition table and label when it's plugged in, or an electrical attack on the port, so a spare computer or CIRCLean on a Raspberry Pi is the safer place. Athena never loop-mounts the image, since that hands it back to the kernel. `athena recon usb image found.img` reads the copy in the sandbox instead, never mounted, with Sleuth Kit, mtools and 7-Zip where they're installed, and Athena's own FAT reader. It warns about autorun files, programs, files disguised as photos (like `photo.jpg.exe`, or a right-to-left character in the name), hidden and deleted files, and data after the last partition. Names that hint at the owner are shown and never kept, and the recipes' output isn't added to the recipe history. `--extract` copies the files out as plain data, for `athena ctf analyze`.

**`athena recon public`** shows what the internet sees of your connection: your public IPv4 and IPv6 addresses, who owns them (the network and its AS number), the address's reverse DNS name, and whether it looks like a VPN or hosting network. If a VPN interface is up but the address belongs to your normal provider, it warns that the VPN may not be carrying your traffic. That's a guess from the owner's name, so it says "possible". It contacts `stat.ripe.net` (RIPEstat, run by the RIPE NCC), so it asks first every time, naming the host. `--yes` skips the question for that one run, and nothing turns it on for good. On the Recon page, press `p` and answer `y`. `athena recon` with no section never runs it, and neither does the background job. RIPEstat is free and needs no account, but the RIPE NCC asks anyone using it for a business to get in touch with them first.

**`athena recon network`: the devices on your own network.** Sends packets to other devices, so it only works on a range you added yourself: `athena recon network scope add 192.168.1.0/24`. Athena refuses a range that isn't private (home and office ranges, link-local and IPv6 ULA only), one bigger than a /22 for IPv4, and one this machine isn't directly connected to. Container bridges like `docker0` count only with `--interface`. It never adds a range by itself: `athena recon network` shows the one you're on as a command to copy. `scope list` and `scope remove` manage it.

`athena recon network scan` then asks first, every time, naming the range, what it sends and roughly how long it takes. `--yes` agrees for that one run. It pings every address (no root: Fedora lets normal users ping), reads your machine's neighbour table for hardware addresses, asks devices to describe themselves over mDNS, SSDP (UPnP) and NetBIOS, tries 16 common ports on each device found (like 22, 23, 80, 443, 554 and 1883), and reads web page titles and UPnP descriptions from devices in the range only. Every request and redirect is checked against your range. It never tries a password and changes nothing. It sends at most 50 probes a second (`--rate`, up to 200) and stops after 2 minutes (`--time-limit`); a home /24 takes about 20 seconds. Ctrl+C stops it at once. It guesses each device's kind (router, phone, computer, TV, speaker, camera, printer, smart plug or bulb, NAS, game console) from its maker, the services it offers and its open ports, always as "possible" or "likely". It points out cameras with telnet or video streams open, web settings pages over plain HTTP, a router that lets devices open ports with UPnP, MQTT without encryption, makers it can't name, and devices new since your last scan, each with commands to check for yourself. `--json` gives the report, and `--graph` the devices as nodes and edges. `athena recon` with no option never scans, and neither does `athena recon map` without `--scan`, the Recon page unless you press `s` and say yes, or the background job. **The range can't tell your home from a café that uses the same numbers**, so only scan a network you're allowed to.

**`athena recon map`: your network, Bluetooth and the internet, as one tree.** It draws this machine at the top, then its Wi-Fi (or wired) link to the router, the devices on your network grouped by kind (phones, TVs and speakers, computers, smart home and printers), then the internet beyond the router with the organisations your programs talk to, by owner name only. A second branch is this computer's Bluetooth, with nearby devices grouped into connected or paired and only nearby, then by kind, each marked near, in the room or farther away, and "seen in 3 searches" when remembering is on. Anything worth a look is marked on the node it concerns, like `! UPnP` on the router or `! reachable from your network: valkey` on this machine, and a legend says what each mark means. Colours only repeat what the words say, and the map is plain ASCII when piped, with `NO_COLOR`, or with `--ascii`. **By default it sends nothing**: it draws the devices remembered from your earlier network scans (which keep no ports or services), the Bluetooth devices in your memory if you turned remembering on, and your connections read from this machine, and it says plainly what's missing, like "No network scan yet". `--scan` runs the network scan and the Bluetooth search first, and each asks first, as on its own. Device names stay hidden unless you add `--names` (your own labels always show), and the map never holds a hardware address or a remote address, in `--json` either. On the Recon page, `m` swaps the findings for the same map: arrow keys move through it, the panel under it shows the chosen node's details and findings, `c` copies a line with its details, and the mouse can select any of it. `s` there scans your network, after a question naming the range, and the Connections card gains a line for it.

**Recon only listens, unless you ask.** It reads what your machine already knows: files in `/sys`, and a fixed list of read-only commands like `ss`, `ip` and `nmcli`. It never asks Wi-Fi to rescan, and never needs root. It starts a Bluetooth search only when you ask for one with `--bluetooth-scan` or `b`, after saying yes that time, and scans a network only with `athena recon network scan`, `athena recon map --scan` or `s` on the Recon page, in a range you added, after saying yes. Other people's network names and device addresses are shown on screen at most, and never kept, unless you turn on remembering Bluetooth devices. `athena recon public` contacts stat.ripe.net only when you run it.

## Asking questions

```sh
athena ask "who can ssh into my laptop"
athena ask "is this wifi safe"
athena ask "why is my computer slow"
athena ask "what does tar -x do"
```

**There's no AI in this,** and nothing leaves your machine. Your question is matched against a written list, the way a search engine would, and the answer comes from the same read-only checks as `athena overview`, so it's always about your machine as it is now. It doesn't understand language, so it will miss some phrasings. It always shows which question it's answering, and when it isn't sure it asks, rather than guessing. Add `--json` to read the result from a script.

## Tips on your commands

`athena tips` notices serious time saves and missed flags in your own commands: an alias you keep typing out, or a command that keeps failing until you add the same flag. **It's off until you turn it on,** with `athena tips on`, which explains what it keeps and asks first. There's no AI in it, and nothing leaves your machine.

It's meant to say very little. It only covers what you really repeat, stops once you've shown you know it, and backs off if you ignore it. At most one dim line appears above your first prompt of the day, and never mid-work. Most days, nothing appears. `athena tips quiet` stops those lines, and tips then only show when you run `athena tips`.

**What it keeps.** While it's on, your shell writes each command to a private file in memory. Commands that look like they hold a secret, or start with a space, aren't written. When a terminal closes, Athena keeps only shapes and counts by week, like `tar -x -f <arg>`, then deletes the commands. Your arguments are never kept, and neither is what your aliases do. A terminal left open for days keeps its commands in memory that long, and on a machine with swap on disk, they could reach the disk. It never reads your shell history or any output.

**It checks a name means the program.** When a terminal closes, Athena also reads its aliases and the names of its functions, in memory, then deletes them. A tip is never about a name that means something else in your shell, like a `grep` that's really another tool. A tip about a shorter spelling also checks that the program on your PATH is the one its manual describes, by reading the program's file. It never runs it. Athena keeps only the names of installed programs that were aliases or functions lately, and never what an alias or function does.

`athena tips data` shows everything it has kept, `athena tips forget` deletes some or all of it, `athena tips ignore ssh` never records a program, `athena tips pause 2h` records nothing for a while, and `athena tips off --purge` stops it and deletes everything. `athena tips wrong ID` mutes a tip that was wrong and keeps it, on your machine only, so you can report it. `athena tips level fluent` skips basic tips, and `athena tips --alternatives` names different tools for jobs you do often, saying how they differ. It needs the shell hook, so run `athena assist install` after turning it on, or after updating Athena.

## System

`athena system bottlenecks` measures for a few seconds and shows what's really holding your machine back, using how long programs had to wait, not just how busy things look. Run it while things feel slow.

`athena system boot` shows what took the time on your last boot, and what each stage is. It only blames services your boot really waited for, not every slow job. It only reads your system, and any command it suggests is yours to run.

Add `--json` for output a script or an AI can read. It gives the evidence for each finding, and the same problem keeps the same ID between runs. `--save-snapshot FILE` keeps what was read, and `--from-snapshot FILE` gives the answer from it again.

## Keys in the TUI

The footer shows the main keys for each page. These are all of them:

| Where | Keys |
|---|---|
| Everywhere | arrows and Enter to move and choose, Tab between parts of a page, `A` assistant, `T` colour scheme, `q` quit |
| CTF and Steg | `p` path (Tab completes it), Enter scan, `R` subfolders on or off, `F5` scan again, `x` stop |
| A finding | `y` copy the flag or commands, `c` copy its file's path, `d` mark done, `n` add a note, `o` or `?` lesson and links, `v` view its image, `a` open its saved files |
| A challenge | `s` save progress, `l` load it, `w` write a write-up, `r` recipes, `h` what the recipes ran |
| Web | `u` address, `i` inspect, `d` discover, `w` wordlist, `b` open in browser, `s` scope |
| Wordlists | `g` download, `u` use for recipes, `x` remove |
| Recon | `F5` check again, Enter on a card shows only its findings, `m` map, `s` scan your network, `b` Bluetooth search, `p` public lookup, `n` nearby names, `u` found a USB stick |
| Recon map | up and down move, the panel below shows details, `c` copy a line and its details |

## What the CTF and Steg scans do

- **Read the description** (the README or notes beside the files), use a stated flag format as the prefix, and point out phrases that hint at a technique, like "the cat's name" for a password.
- **Say what a file really is** when its name lies, like a ZIP named `.jpg`, and read inside ZIP, tar and gzip archives.
- **Peel encodings** through every layer and show each step, like `base64 -> base32 -> hex -> ROT13`.
- **Break weak RSA**: a prime shared between keys, a small `e`, close primes, small factors, with the maths shown.
- **Read git history**, including lines a commit removed.
- **Try passphrases from the challenge**: the file name, its metadata and its description, with steghide.
- **Show how a program checks its input**, and try the usual transforms in reverse, like XOR with a key from the code.
- **Read compiled Python** (`.pyc`) without running it.
- **Save files to look at**, like a spectrogram, each colour's lowest-bit plane (Athena points out the one with a pattern), and carved or extracted files. Press `v` or `a` on the finding.

Only the folder you give is scanned, without its subfolders, unless you turn on Recursive (`R`, or `-r`). A folder with only a README and one subfolder is scanned inside it. In the TUI, results are kept: turning Recursive on scans only what's new.

**Learn as you go.** `o` on a finding shows a short lesson on its technique with free links to learn more, and `w` writes up what you did. On the command line: `athena explain rsa` and `athena writeup progress.md`.

**Safety.** Athena never runs challenge files. Its own checks only read them, and archives are read in memory, never extracted to disk. Those checks also run in the sandbox, since a crafted file could exploit a bug in something like an image decoder. They can see only the file or folder you're scanning (for a single file, the folder it's in), with no network and no home folder. Tools like `binwalk` run only in a sandbox too (see [Recipes](#recipes)). Without bubblewrap, Athena's own checks still run, with your normal access, and a warning says so. If you run a suggested command yourself, check it first, and run challenge binaries only in a VM.

**Root.** Athena won't run as root, because it reads files from strangers. Only help, `athena explain` and `athena collect` work under `sudo`. If you're sure, for example inside a container, start with `athena --allow-root`. Anything that reads files, like CTF, Steg or the TUI, then also needs bubblewrap.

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

## Web

The Web page looks at web challenges. Type the address (`u`), then:

- **Inspect** (`i` or Enter) reads the page and a few files that often hold clues: headers, cookies (decoding JWTs and base64), HTML comments, hidden form fields, forms, the generator tag, links, `robots.txt`, `sitemap.xml`, an exposed `.git` folder, `security.txt`, and the page's own scripts (for API paths, keys and source maps). That's about ten ordinary GET requests. It never sends form data or attacks.
- **Discover** (`d`) looks for pages that aren't linked anywhere, like gobuster or ffuf, using your `web-content` wordlist (`w` picks another). Add extensions such as `php,txt,bak` to try those too. It first learns what this server's "not found" page looks like, so it doesn't report every path on a site that answers 200 to everything.

`b` opens a finding's page in your browser, and `s` shows your scope. On the command line:

```sh
athena web scope add challenge.ctf
athena web inspect http://challenge.ctf:8080/
athena web discover http://challenge.ctf:8080/ --ext php,txt --rate 20
```

**Scope.** Athena only contacts hosts you've added to your scope, and asks before adding one. Only add sites you're allowed to test, like a CTF's challenge servers or your own. Testing other sites can be illegal, even just looking for hidden pages. A redirect to a host outside your scope is shown, not followed. Requests are rate limited (10 a second by default, `--rate` to change), identify themselves as Athena, and bodies are capped at 2 MB. Use `--insecure` (or the Insecure TLS option) for challenges with self-signed certificates.

## Wordlists

Wordlists are kept in one folder per kind, in `~/.local/share/athena/wordlists/`: `passwords`, `usernames`, `web-content`, `subdomains`, `fuzzing` and `api`. Open the **Wordlists** page, or use the command line:

```sh
athena wordlists list              # what's available, and what you have
athena wordlists get rockyou       # download one
athena wordlists get --kind api    # the default list of a kind
athena wordlists default passwords my-list.txt
athena wordlists path passwords    # for your own commands: john --wordlist=$(athena wordlists path passwords)
```

Athena's lists come from [SecLists](https://github.com/danielmiessler/SecLists) (MIT), pinned to a fixed version. Each download is checked against its SHA-256, and a file that doesn't match is not kept. **Put your own lists in the same folders**: Athena uses them, and never changes or removes them.

Recipes can use `{wordlist:passwords}` (or any other kind) for the chosen list, which they see read-only inside the sandbox. A recipe that needs a list you don't have is skipped, with a tip on how to get one.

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

## The assistant

Press `A` (Shift+a), or start with `athena --assist`, to open a panel beside the current tool. It's off until you turn it on.

When you copy something, each tool checks whether it recognises it, and the panel lists what you could do next. This uses simple pattern matching, not AI, so it can guess wrong. Anything marked "Maybe" is an especially rough guess.

| You copy | It offers |
|---|---|
| A saved person's name or username | Open their profile |
| An @handle or email address | Fill in a username lookup, ready to start |
| A link | Open it, copy a version without tracking tags, or add it to a profile |
| A defanged link | Copy it refanged. Athena won't open it |
| An IP, domain or CVE number | Copy it, or open its WHOIS or NVD page |
| Base64, hex, Morse, binary or a JWT | The decoded text, right in the panel |
| A hash | What type it could be |
| A flag, or a path on this machine | Copy the flag, or analyse the path |
| A web address | Inspect it with the Web tool, asking first if it's not in your scope |

Press Enter to use a suggestion and Esc to go back to your tool. Nothing happens until you choose one. Terminal ideas marked `[can run]` can also run in the sandbox: see [Your terminal](#your-terminal).

### Your terminal

The assistant can also follow what you do in your own terminals, outside Athena, and suggest commands and short scripts for it. Install the shell hook once (zsh, bash and fish work):

```sh
athena assist install     # asks first. 'athena assist hook' shows the code it adds
```

Then, while the assistant is on in the TUI, each command you run in any terminal shows up in its panel with ideas. For example:

| You run | It suggests |
|---|---|
| `steghide extract -sf pic.jpg`, and it fails | `stegseek` with your passwords wordlist |
| `file pic.jpg`, or any command on a file | A script of things to try on that kind of file, built from your recipes |
| `unzip secret.zip`, and it fails | `zip2john` and `john` with a wordlist |
| `nc host 1337` | A pwntools script to start from |
| `./chall` | `checksec` first, and running it in a VM |
| `curl http://...` | `athena web inspect`, and `curl -i` for the headers |
| A tool that isn't installed | The command to install it |

To use it without the TUI, run `athena assist` in a spare terminal or split pane, and it prints ideas as you work in the others. A line of `=` signs and the time mark the start of each command, so it's easy to look back through them. You get at most three new ideas per command, and an idea isn't repeated. Long scripts are shortened to what they run: type `s1` to read the first idea's whole script. Under a command, a dim line says what its flags mean, like `-e extract the file types it knows`. Each flag is only explained once, and flags Athena has no meaning for are left out. To turn this off, use `athena assist --no-flags`, or set `"explain_flags": false` in `~/.config/athena/settings.json`.

The assistant also helps with ordinary commands, not just CTFs. When a command isn't found, it tells you how to find the package on Fedora, Debian, Ubuntu, Arch or openSUSE. It also explains exit codes 126 and 127, files you don't have permission to read, `sudo echo ... > file`, services that won't start, and common `ssh`, `tar` and `git` failures. It only sees the command and its exit code, never the output. So when something is only a possible cause, it says so.

CTF ideas start off, so the assistant doesn't suggest CTF tools for everyday commands like `curl` and `git clone`. Turn them on with `athena assist ideas ctf on`. While they're off, a folder that looks like a challenge (a name like `ctf`, `pwn` or `forensics`, or a file like `flag.txt` or `capture.pcap`) gets one tip saying so, once per folder. Athena only reads the names to decide this, never what's in the files. To stop the tip: `athena assist ideas ctf-hint off`. `athena assist ideas` shows what's on. In `athena assist`, type `e1` to see what every flag in idea 1 means, and where each meaning came from. Meanings read from manual pages are cached in `~/.cache/athena/flag-notes/`, which holds only those meanings, never your commands.

**Running an idea.** Nothing runs until you choose it. Ideas that work on one file, like the scripts built from your recipes, can be run for you: press **Run in sandbox** or `x` in the TUI, or type the idea's number and press Enter in `athena assist`. They run in the same sandbox as recipes: no network, no home folder, and the file is read-only. Files they save are copied to `~/.local/share/athena/artifacts/`, and the run is kept in the CTF history. Without bubblewrap, nothing runs.

Ideas that need more than the sandbox allows stay copy-only: installing a program (`sudo`), connecting to a server (`nc`, `curl`, `nmap`), or using your own files. Read those before you run them yourself.

**What the hook sends, and when.** Only the command you ran, its exit code and its folder, after it finishes. Never what you type before pressing Enter, and never output. If you've turned on [tips](#tips-on-your-commands), it also writes commands to a separate private file in memory, until that terminal closes. When it closes, the hook also writes that terminal's aliases and function names there, for Athena to read and delete. Apart from that, it only sends anything while an assistant is running, to a file in your private runtime folder (`$XDG_RUNTIME_DIR`, kept in memory and cleared when you log out), which Athena deletes when the last assistant stops. A command that starts with a space isn't sent, the same as for shell history. Passwords, tokens and keys in commands are hidden before Athena looks at them. `athena assist status` shows whether it's installed and watching, and `athena assist uninstall` removes it.

## Privacy

Athena has no accounts or telemetry, and it doesn't use any AI service.

**Clipboard**
- Only watched while the assistant is on, and recognised entirely on your machine.
- Only the latest item is kept, in memory, and it's cleared when you turn the assistant off.
- Anything a password manager marks as secret is skipped. **This relies on the manager setting that marker**, so a password copied any other way is treated as normal text and shown in the panel. Turn the assistant off if that's a concern.

**Network**
- CTF, Steg, Decode, Links & IPs and Screen make no network requests of their own, and recipes have no network.
- Recon transmits on a radio only for a Bluetooth search you asked for and said yes to. It sends nothing over the internet unless you run `athena recon public` (or press `p` on its page) and say yes. That sends up to six HTTPS requests to `stat.ripe.net` only: which address am I, which network is it in, and who announces that network, once over IPv4 and once over IPv6. They hold only your address and its network, plus `sourceapp=athena`, with no cookies. The RIPE NCC then knows that address used Athena. Your DNS server is also asked for each address's reverse name. Nothing is kept: the answer is shown and dropped.
- `athena recon network scan` sends packets only to the range you added with `athena recon network scope add`, and to mDNS's and SSDP's local multicast groups, only after you say yes. Devices on your network see them.
- The Web tool only contacts hosts in your scope, and only when you start an inspection or discovery. Those sites see your IP address.
- Learning resources are only links. They open in your browser when you choose one.
- Wordlists are only downloaded when you ask, from GitHub.
- A username lookup sends one request to each of about 700 sites from your IP address, and only after you press Enter.
- Your first lookup also downloads the site lists from GitHub.
- Links and searches open in your normal browser, where you may be logged in. Some sites, like LinkedIn, may show people that you viewed their profile.
- Athena never contacts platforms that ban automated access, like LinkedIn and Instagram. It gives you a link to open yourself.

**Terminal**
- The shell hook sends nothing unless an assistant is running, and only on this machine. See [Your terminal](#your-terminal).

**Your files**
- People profiles, saved progress and recipe history are stored in `~/.local/share/athena/`, readable only by you. Recipe history includes each recipe's output and the paths of the files it ran on.
- If you turn on remembering Bluetooth devices, `~/.local/share/athena/recon/bluetooth.json` holds the devices your searches heard, yours and other people's, with their addresses and names, but never where you were. `athena recon radio forget --all` deletes it.
- Your network scope is in `~/.config/athena/network-scope.json`. After each finished scan, `~/.local/share/athena/recon/network.json`, readable only by you, remembers the devices on that range: hardware address, maker, the names they gave, kind, your label, when first and last seen, and how many scans saw them. It's keyed by the range only, so it never records which Wi-Fi network or place you scanned from, and holds no addresses. A stopped scan isn't remembered. `athena recon network devices` lists them, `name MAC "Living room TV"` labels one, `forget MAC`, `forget RANGE` or `forget --all` deletes them, and removing a range from the scope forgets its devices too.
- Screenshots are held in memory. KDE briefly saves each one to `~/Pictures`, and Athena deletes it straight away, though a crash could leave one behind.

## Use it responsibly

Only use Athena on CTF challenges and accounts you're allowed to investigate. A matching username doesn't prove who owns an account. Profiles contain personal data, and data protection laws may apply to how you keep them. Username lookups deliberately skip adult, dating, health and political sites.

## Development

```sh
uv sync --extra snip
uv run athena
uv run pytest
uv run ruff check .
```

`uv run pytest` is the quick run, and leaves out the tests that play every level for real. Run `uv run pytest --full` for those. CI always runs the full set.

`uv run python scripts/trial.py` runs Athena on the challenges in `tests/challenges/` and reports how many it solves while showing the way. A test fails if that drops.

Each tool is a folder in `src/athena/tools/` that defines a `TOOL`, and Athena finds it automatically. Tools can't import each other, so anything shared goes in `src/athena/core/`. `src/athena/tools/decode/` is a small example to copy. Athena's built-in recipes are in `src/athena/recipes/<section>/`.

## Credits

Username lookups use site lists from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) by Micah Hoffman ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)) and [Sherlock](https://github.com/sherlock-project/sherlock) (MIT). Athena downloads them when needed and doesn't bundle them.
