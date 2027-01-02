# Athena

![The agent task board](docs/images/agents.svg)

A Linux toolkit for you and your AI agents: check a machine's health and security, see what's on your network, and work through CTF and OSINT challenges. It has a terminal interface and a command line, and there's no AI inside. Answers come from written rules, so anyone can check them.

> **Early development.** Expect bugs and false positives, and check anything important yourself.

## Install

Athena needs Linux, [uv](https://docs.astral.sh/uv/getting-started/installation/) and Python 3.13 or newer, which uv can install for you. It's built on Fedora and also tested on Debian 13.

```sh
sudo dnf install bubblewrap wl-clipboard tesseract        # Fedora
sudo apt install bubblewrap wl-clipboard tesseract-ocr    # Debian, Ubuntu

git clone https://github.com/j-marino/athena.git && cd athena
uv tool install '.[all]'
```

Or pick the parts you want, like `'.[linux,recon]'`:

| Part | What it does | Start with |
|---|---|---|
| `linux` | Health, security, packages, logs and boot time | `athena overview` |
| `recon` | USB devices, connections, nearby radios and your own network. On a strange network, `athena recon here` checks for VPN leaks and other risks without sending anything, and `--outside` finds where a broken connection stops. `athena recon network scan --deep` asks smart devices what they are and points out the risky ones, and `listen` hears them without asking. `athena recon packets FILE` explains a packet capture and can draw who talked to whom (`--save talk.html`), and `athena recon map --save home.html` draws your network | `athena recon` |
| `fleet` | Your own machines on Tailscale | `athena fleet status` |
| `library` | Notes your AI agents keep, which you check | `athena lib status` |
| `ctf` | Flags, hidden data, decoding, web challenges and wordlists | `athena ctf analyze PATH` |
| `osint` | Usernames, links, IPs and CVEs | `athena osint username NAME` |
| `screen` | Screen capture, QR codes and text. Needs KDE Plasma on Wayland | `athena screen snip` |

`athena parts` lists what you have, `athena install PART` adds one, and `athena update` updates Athena. Your own files are never touched.

## Use

```sh
athena                       # the terminal interface. q quits
athena overview              # who can get in, what's exposed, what to fix
athena system bottlenecks    # what's holding the machine back right now
athena system journal        # this boot's warnings, grouped
athena system storage        # disk health, space, RAID and swap
athena system services       # why services fail, and what needs a restart
athena system changes        # what changed lately, and just before a failure
athena packages              # updates, leftovers and broken packages (dnf and apt)
athena ask "is this wifi safe"
athena cmd explain 'tar -xzf x.tgz'
athena --help                # every command and key
```

Reports list what couldn't be checked, so a short one isn't mistaken for an all-clear. A few SSH and account checks need root: `sudo "$(which athena)" collect` reads them once, and `athena overview` then includes them.

`athena explain` has short lessons on the techniques and checks Athena uses.

Three things stay off until you turn them on: hourly warnings (`athena background on`), command tips (`athena tips on`) and suggestions for your terminal (`athena assist install`).

## AI agents

```sh
athena agent instructions --write AGENTS.md    # a short note for your agent. Never overwrites
athena agent find what is using my ports       # the command for a job, and who may run it
athena overview --format agent                 # short, size-capped output
athena lib preflight fix the wifi              # what was tried before
athena agent task add "Fix the parser"         # a shared task list for several agents
athena agent task next                         # each agent takes one, and no two get the same
athena lib handoff                            # what the last session left for the next
athena agent stats                             # how much was sent, and what that saved
```

In the terminal interface, **Agent tasks** shows who is doing what and copies a prompt for each agent. Athena can also start Claude agents on those tasks, once you allow it with `athena agent crew on`: you set how many, how long and how much they may spend, and each works on its own branch. With `--check`, work only counts once a command you name passes. To share one board with teammates, run `athena team start` on a machine they can reach over SSH, then `athena team invite sam --github samhub`. They paste the line it prints into `athena team join`. Their key can use the board and nothing else. With no such machine, `athena team start --github` keeps the board in the project's own repository. **Agent memory** maps your agents' notes, and **Tokens saved** charts how much system output those short answers stood in for, as a range of tokens.

| Agent memory | Tokens saved |
|---|---|
| ![A map of notes and how they connect](docs/images/lib.svg) | ![Tokens saved by day, command and agent](docs/images/tokens.svg) |

Text from logs, files and names is kept in a separate block marked as untrusted. New notes stay unverified, with their commands hidden from agents, until you check them. Scripts can use `--json`, described by `athena schema`.

## Your machines

```sh
athena fleet status
athena fleet enroll server
athena fleet status --live server --user me              # read it over SSH. Saves nothing
athena fleet publish --remote me@server:fleet.git        # send this machine's numbers
athena fleet timer on                                    # send them every six hours
```

`publish` needs a bare Git repository on a machine you enrolled. It sends a fixed list of values, like disk space and failed services, and only over your tailnet. `athena fleet publish --dry-run` shows exactly what.

## Safety and privacy

- **It doesn't change your system.** Suggested commands are for you to run. Apart from `collect`, which only reads, Athena refuses to run as root.
- **Challenge files are never run.** They're read in a [bubblewrap](https://github.com/containers/bubblewrap) sandbox with no network or home folder. Without bubblewrap, Athena's own checks still run, with a warning, and external tools don't.
- **It only goes online when you ask.** Websites it tests, networks it scans and machines it connects to have to be added by you first. A username lookup contacts about 700 sites. There are no accounts and no telemetry.
- **Only test what you're allowed to.** Scanning other people's sites or networks can be illegal, and a matching username doesn't prove who owns an account.

What's stored and sent, in full, is in the [reference](docs/reference.md#privacy), along with how to write [recipes](docs/reference.md#recipes) and [colour schemes](docs/reference.md#colour-schemes).

## Development

```sh
uv sync
uv run pytest -q                       # includes lint and formatting
uv run python scripts/trial.py         # solves the sample CTF challenges
uv run python scripts/screenshots.py   # redraws the pictures here, from made-up data
```

See [docs/architecture.md](docs/architecture.md) for the layout and rules. `athena doctor` checks an installation. Practice games are on the `games` branch.

## Credits

Username lookups use site lists from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) by Micah Hoffman ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)) and [Sherlock](https://github.com/sherlock-project/sherlock) (MIT). Athena downloads them when needed and doesn't bundle them.
