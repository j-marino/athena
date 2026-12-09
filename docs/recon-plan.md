# Athena recon: plan for "what's around you"

This is the plan for a new capability, kept in the repo beside `docs/plan.md`, whose rules it follows. Measurements were taken on one Fedora 45 KDE laptop, as an ordinary user, without plugging anything in and without sending anything on the network. Read them as indications, not benchmarks.

**The owner's request:** "Athena like the god it's named after needs to provide wisdom. The recon entails physical recon: USB devices connected and perhaps even allowing the user to plug in a USB they found in a location safely. Recon in the sense of what's around you in real life from where Athena is orchestrating: physical infrastructure, what is this device communicating with, all public info and local info in digestible reports, probably on the dashboard in the TUI."

**The call:**
- A new `recon` part, `athena recon`, with four sections: **hardware** (USB and other ports), **connections** (what this machine talks to), **radio** (Wi-Fi and Bluetooth around you), and **public** (what the internet sees of this connection).
- **Passive and local by default.** Everything reads what this machine already knows. Nothing scans the network, nothing transmits on a radio, and nothing contacts the internet unless a person asks for that one lookup.
- **Nothing about other people is kept.** Nearby network names, other devices' hardware addresses and the addresses this machine talks to are shown live and then forgotten.
- **A found USB stick gets guarded steps, not lectures.** Athena gives a guarded way to plug it in on your own machine, with one line on what that still leaves open, and trusts the person's common sense (decision 57). Once there's an image, it's read in the sandbox with userspace tools, never mounted, and the existing CTF and forensics checks take over.
- **Every finding says what Athena saw, what it means, and what to do,** and every section says what it couldn't check. No AI.

**Contents:** 1 measured · 2 safety model · 3 USB and attached hardware · 4 a found USB stick · 5 what this device talks to · 6 radio surroundings · 7 public info · 8 reports, CLI and dashboard · 9 architecture · 10 tests · 11 phases · 12 open decisions · sources.

---

## 1. What I measured

### 1.1 Without root, on this machine

| Area | What I ran or read | Result |
|---|---|---|
| **USB devices** | `/sys/bus/usb/devices/*` | Readable by anyone. One device besides the 4 root hubs: an Intel AX200 Bluetooth radio (`8087:0029`), with 2 interfaces of class `e0` (wireless), bound to `btusb`. Vendor, product, device and interface classes, driver, speed, `removable` and `authorized` are all there. `descriptors` is mode 0444, so the raw descriptors can be read too |
| **USB strings** | `product`, `manufacturer`, `serial` | Missing for this device (it reports no strings). On a stick, these are text the device chose, so they're untrusted |
| **USB names** | `/usr/share/hwdata/usb.ids` | Present (730 KB, from `hwdata`, dated 3 Dec). `lsusb` took 5 ms. Reading sysfs and this file directly needs no program at all |
| **Trust at plug-in** | `authorized_default`, `interface_authorized_default` on each controller | **1 on all 4.** Every USB device is trusted the moment it's plugged in. This is the kernel's normal default |
| **USBGuard** | `rpm -q usbguard`, `dnf -C info usbguard` | Not installed. Version 1.1.4 is in Fedora's repository |
| **Plug-in history** | `dmesg`, `journalctl -k -b` | `dmesg` is refused (`kernel.dmesg_restrict = 1`). The kernel journal is readable here, because this account is in `wheel`, and shows each USB device the kernel saw this boot |
| **Keyboards and mice** | `/proc/bus/input/devices` | Readable. 14 input devices. A new keyboard appearing would show here |
| **Desktop auto-mount** | `~/.config/kded5rc` | `[Module-device_automounter] autoload=false`, so KDE's automounter is off on this machine |
| **Mounting rights** | udisks2's polkit policy | An active local session may mount removable filesystems, **set up loop devices** and power off drives **without a password**. Opening a raw device to read it needs an administrator |
| **Raw disks** | `/dev/nvme0n1` | `root:disk`, mode 0660, and this account isn't in `disk`. So imaging a stick needs root |
| **Userspace disk tools** | `which` | Sleuth Kit (`mmls`, `fls`, `icat`, `fsstat`), `mtools`, `7z`, `bsdtar`, `ntfscat`, `debugfs` and `file` are installed. `/dev/fuse` is 0666 |
| **Thunderbolt** | `boltctl list`, `/sys/class/iommu` | No Thunderbolt devices. An IOMMU is present (`ivhd0`), which limits what a device on a fast port can read from memory |
| **Sockets** | `ss -H -tunap` | 38 ms. 65 sockets, 25 established. Process names appear only for your own processes: 24 of the 25 established had one |
| **Sockets, owners** | `ss -H -tlne` | **The useful surprise.** `-e` shows the owning account and the **systemd unit** for every socket, without root. All 8 TCP listeners, including system services, were named by unit, where `-p` named none of them. One was a database service listening on every address, which is exactly what a person would want pointed out |
| **Remote peers** | `ss` established TCP | 9 distinct remote addresses |
| **Kernel tables** | `/proc/net/tcp`, `/proc/1/fd` | The first is readable (sockets with owner uid). Other processes' file lists are not |
| **Who owns an address** | `/usr/share/GeoIP/` | Fedora's `dbip-lite-asn` package (2026.11, 9.6 MB, CC BY 4.0) is installed, with `mmdblookup`, which took 1.2 ms per address. A **GeoLite2 City file from December 2019** sits beside it: six years old, and must never be used or must say its age. Python's `maxminddb` module isn't installed |
| **Lookup tools** | `which` | `whois`, `dig` and `host` are installed |
| **DNS** | `resolvectl dns`, `resolvectl status` | The resolver is the router. DNS over TLS is off, and DNSSEC is "no/unsupported" |
| **VPN** | `ip -d -j link show`, `nmcli` | Link kinds are visible (`bridge` for Docker's). No `wireguard` or `tun`, so no VPN now |
| **Gateway** | `ip -j route`, `ip -j neigh` | One default route over Wi-Fi. The neighbour table has 2 entries, with hardware addresses. `/usr/share/hwdata/oui.txt` (6.4 MB) names makers from those |
| **Nearby Wi-Fi** | `nmcli ... device wifi list --rescan no` | 19 ms. **19 networks** visible from NetworkManager's existing list, with no rescan. Names, hardware addresses, security, signal and channel are all there |
| **Saved Wi-Fi** | `nmcli -t -f TYPE connection show` | **11 saved Wi-Fi profiles.** NetworkManager keeps that list of places, not Athena |
| **Own Wi-Fi address** | `/sys/class/net/wlp2s0/addr_assign_type` | 3 (set by software), and the address is marked locally administered, so it isn't the card's built-in one. Address randomisation is working |
| **Bluetooth** | `systemctl is-active bluetooth`, `busctl ... GetManagedObjects`, `bluetoothctl show` | The service is inactive. `busctl` failed at once ("unknown unit"). **`bluetoothctl show` hung for over 120 s** and had to be killed. `/var/lib/bluetooth` is root-only |
| **Radio switches** | `rfkill -J` | Bluetooth and Wi-Fi both unblocked |
| **Device database** | `udevadm info --export-db` | 158 ms and 292 KB. Not needed, since sysfs has what the rules use |

### 1.2 What I could not measure

- **Plugging anything in.** I had no stick to plug, and wouldn't plug in a hostile one. Every USB rule needs fixtures recorded from real devices, including a composite device with a keyboard (a security key does this legitimately).
- **USBGuard's behaviour,** because it isn't installed and installing it was out of scope. Its rule language is taken from its manual (sources).
- **GNOME,** since this is a KDE machine. GNOME automounts by default, from memory, and has an autorun prompt. Both need checking.
- **Whether KDE makes thumbnails of files on removable drives here.** The settings exist, but I didn't test it with a drive.
- **Bluetooth with the service running,** so what BlueZ caches about nearby devices, and how long it keeps them, isn't measured.
- **Any network lookup.** No request was sent, so the public section's services, timings and answers are from their documentation.
- **USB passthrough to a virtual machine** (this account is in `libvirt`). Whether a device can be handed to a VM before the host binds drivers to it is unverified.
- **Other distros.** `ufw`, AppArmor, `iwd` without NetworkManager, and Ubuntu's or Arch's packages for USBGuard and the ASN data are all unchecked.

---

## 2. Scope and safety model

### 2.1 What recon is, and isn't

Recon is **defensive, about your own machine and the space around it.** It answers "what's plugged into me, what am I talking to, what's around me, and what does the world see". It doesn't look into other people's devices or networks, and it isn't a tool for finding targets. The README already promises that Athena "never scans your network or anyone else's", and this plan keeps that promise in its first version.

### 2.2 Tiers

This extends the tiers in `docs/plan.md` 4.1. Tier 0 is unchanged.

| Tier | What | Who runs it | Enforced by |
|---|---|---|---|
| **0 Observe** | Read sysfs, `/proc` and fixed probes. Everything in sections 3, 5 and 6 | Athena, when a person asks | `safety/probe.py`'s list, no shell, no root, no network. Domain code can't import `subprocess` or `socket` |
| **0r Root collect** | USBGuard's device list and rules | A person, with `sudo athena collect` | `probe.ROOT_ALLOWED`, as in plan 4.14 |
| **N Contact one service** (new) | The public lookup in section 7 | Athena, **only when a person asks for it that time** | A fixed list of hosts in the recon tool, checked on every request and redirect like `tools/web/scope.py`. Only in the tool, never in a domain or the background job |
| **A Active on the local network** | Discovering other devices, port scans | `athena recon network scan`, only when a person asks that time (decision 81, changing 55) | A person-set scope (`athena recon network scope add`): private, directly connected, at most a /22. Every packet goes through one rate limiter, and only `tools/recon/lan_scan.py` may open sockets |
| **2-4 Changes** | Installing USBGuard, turning off automount, imaging a stick | The person, by copying | Athena never runs them. Each says what it does and how to undo it |

### 2.3 Rules recon adds, on top of CLAUDE.md

1. **Never transmit.** No Wi-Fi rescan (`--rescan no`), no Bluetooth discovery, no ARP or ping sweep, no mDNS queries. Recon reads what the machine already heard.
2. **Other people's identifiers are never written down.** Names of nearby networks and Bluetooth devices, their hardware addresses, and the neighbour table's addresses are shown on screen and dropped. They never reach the background job, a stored baseline, `debug-bundle`, or `--json` unless the person passes `--names` for that run.
3. **Your own connections are live only.** Remote addresses are shown, and summarised by owner, and never kept. The background job keeps reading only listening port numbers, as now.
4. **Text a device chose is untrusted.** A USB stick picks its own product name, and a Bluetooth device or Wi-Fi network its own name. It all goes through `sanitize`, `markup=False` and `Text(...)`. A stick named `[bold]Keyboard` or one containing terminal escapes must display as plain text.
5. **Never claim what wasn't checked.** "No odd USB devices" is only said if every device's interfaces were read. If USBGuard's rules need root, the section says "partly checked". If Bluetooth's service is off, nearby Bluetooth is "couldn't check", not "nothing nearby".
6. **No root, as everywhere.** `athena recon` refuses root (`core/root_guard.py`). The one root path is `athena collect`.
7. **Nothing recon finds goes into a command unless validated.** A device path like `/dev/sdb` in a suggested command comes from a regex-checked kernel name, then `shlex.quote`. Product strings never appear in a command.
8. **No AI.** Same architecture test as everywhere.

### 2.4 Legal and ethical lines, stated plainly

Athena isn't a lawyer, and the guide says so. The lines below keep it on the safe side in most places:

- **Receiving beacons is how every Wi-Fi device works.** Your laptop already hears nearby network names to show you a list. Recon only reads that list.
- **Intercepting what people send is a crime in many countries.** In the UK, section 48 of the Wireless Telegraphy Act 2006 makes it an offence to use radio equipment to learn the contents, sender or addressee of a message without lawful authority. In the US, the Wiretap Act covers this (from memory). So Athena never captures frames, never uses monitor mode, never sends deauthentication frames, and never joins someone else's network.
- **A found USB stick belongs to someone.** The guide says first that handing it in is the right default, and that the data on it may be private.
- **Active scanning of a network needs its owner's permission,** which is why section 2.2 leaves it out.

---

## 3. USB and attached hardware

### 3.1 Listing what's attached

The collector reads sysfs directly. It's plain file reads, so it needs no new probe and works without `lsusb`.

| Fact | Source | Note |
|---|---|---|
| Vendor and product IDs, version | `idVendor`, `idProduct`, `bcdDevice` | Names from `usb.ids`. The IDs are whatever the device claims, so they prove nothing |
| What the device says it is | `bDeviceClass` and each interface's `bInterfaceClass`, `SubClass`, `Protocol` | **This is the core of every rule.** A stick that also has a keyboard interface (`03:01:01`) is the classic attack |
| Which driver took it | each interface's `driver` link | Shows whether the kernel treated it as a keyboard (`usbhid`), a disk (`usb-storage`, `uas`), or a network card (`cdc_ether`, `rndis_host`) |
| Allowed | `authorized` on the device and its interfaces | 0 means blocked, by USBGuard or by hand |
| Where it is | `busnum`, `devpath`, `port`, `removable` | `removable=fixed` means it's built in, like this laptop's Bluetooth |
| Its strings | `manufacturer`, `product`, `serial` | Untrusted, and often absent |
| What it turned into | `/sys/class/block/*`, `/sys/class/input/*`, `/sys/class/net/*`, each traced back to its USB device | Answers "this stick added a disk, a keyboard and a network card" |
| Input devices | `/proc/bus/input/devices` | Catches a keyboard that arrived by any route |
| Plug-in events this boot | `journalctl -k -b -o cat -g 'usb [0-9.-]+: (New USB device found\|new .*USB device)'` | Needs journal access. Reports `skipped` otherwise. **New probe** |
| Thunderbolt | `boltctl list`, `/sys/class/iommu` | **New probe.** IOMMU on or off |
| USBGuard | `systemctl is-active usbguard`, `is-enabled`; with root, `usbguard list-devices` and `list-rules` | **New probes**, the last two in `ROOT_ALLOWED` only |
| Desktop handling | KDE: `~/.config/kded5rc` and `~/.config/kded_device_automounterrc`. GNOME: `gsettings get org.gnome.desktop.media-handling automount`, `automount-open`, `autorun-never` | File reads, and **new probes** for `gsettings`. Unknown desktops report `unsupported` |

### 3.2 Odd devices: rules

Confidence is never higher than `possible` for anything that depends on what a device claims, since it can claim anything. Rule IDs are permanent.

| Rule | Trigger | What Athena says | Severity |
|---|---|---|---|
| `recon.usb.storage_and_keyboard` | One device has a storage interface (`08`) and a keyboard interface (`03:*:01`) | "This looks like a drive, but it can also type. That's how a BadUSB attack types commands into your computer. Some real devices do this too, like security keys, which type one-time codes." Suggests unplugging, then checking the input list | high |
| `recon.usb.name_says_drive` | Product name or `usb.ids` name says disk, flash or drive, but it has a keyboard interface, or no storage interface | "It calls itself a drive but isn't acting like one." | medium |
| `recon.usb.adds_network` | A removable device brings a network interface (`cdc_ether`, `rndis_host`, `cdc_ncm`) | "This device added a network card. A small computer posing as a USB stick can use that to take over your traffic. Check your routes." Combined with the routing rules in section 5 | high if it took the default route, else medium |
| `recon.usb.new_keyboard` | A keyboard that isn't built in appeared after login | Information, unless combined with the first rule. Needs the baseline (3.3) to say "new" | low |
| `recon.usb.unknown_ids` | IDs not in `usb.ids` | Information only. Not suspicious on its own | info |
| `recon.usb.trust_on_plug` | `authorized_default` is 1 | "Any USB device is trusted the moment it's plugged in. That's Linux's default. USBGuard can change it." | info, or low on a laptop that travels (from the trusted-network list) |
| `recon.usb.guard_off` | USBGuard missing or inactive | The install and a starter policy (3.4), copy-only | info |
| `recon.usb.automount_on` | The desktop mounts new drives by itself | "A drive's filesystem is read by the kernel as soon as it's mounted. Turning this off means you choose when." | low |
| `recon.usb.autorun_prompt` | GNOME's `autorun-never` is false | "Your desktop offers to open or run software from new media." | low |
| `recon.hw.iommu_off` | No IOMMU, and a Thunderbolt or USB4 controller exists | "Devices on fast ports could read memory directly." | medium |
| `recon.hw.thunderbolt_unauthorised` | `boltctl` shows a device waiting for approval | Shows the command to approve or forget it | info |

**Combined rules** are where the real value is: a storage-and-keyboard device plugged in while the screen was locked (from the input list and the journal), or a network adapter from a stick that changed the default route.

### 3.3 "New since last look"

A baseline is opt-in, like plan 4.15's. It's about **your own devices**, which aren't a location history, so the rule against keeping networks doesn't apply. Even so, it keeps the least that works:

- Per device: a SHA-256 of vendor, product, serial and interface classes, plus the interface classes in clear (so the rule can say "a new keyboard"), and the first-seen date. No names or strings.
- In `~/.local/share/athena/recon/usb-baseline.json`, mode 0600. `athena recon usb forget` deletes it.
- The background job (plan 4.9) may compare against it once an hour, with fixed notification text: "A new USB device that can type was connected." Never the device's name, since anyone can see a screen.

### 3.4 USBGuard: what to recommend

USBGuard's rule language matches on interface classes, so it can stop the classic attack. Its manual gives a policy that allows storage and rejects storage devices that also have a keyboard, communications or wireless interface. Red Hat's guide gives a stricter one that allows only devices with a single storage interface. Its manual also warns that "allow everything except a list" is the wrong approach.

Athena's advice, copy-only:

1. `sudo dnf install usbguard`.
2. `sudo usbguard generate-policy > rules.conf`, **read it**, then install it. This allows what's plugged in now.
3. Set `ImplicitPolicyTarget=block`, so anything new is blocked until you allow it, and keep `PresentDevicePolicy=apply-policy`.
4. Add the reject rules for storage devices that also type or add a network card.
5. `sudo systemctl enable --now usbguard`.

**The warnings Athena must show:** starting the service with no policy blocks every device, including the keyboard and mouse, so have a second way in (another keyboard already allowed, or SSH). A laptop's built-in keyboard is usually not on USB, but check first. To undo: `sudo systemctl disable --now usbguard`. Athena never edits `rules.conf` itself, and shows the starter policy as text to read.

**What USBGuard doesn't do:** the kernel has already read the device's descriptors before USBGuard decides, so a bug in the USB core can still be reached. It doesn't help against electrical attacks.

---

## 4. A found USB stick

### 4.1 Where the danger is

The research is clear that people plug found sticks in: in the 2016 study, 297 sticks were dropped on a campus, the first was plugged in within six minutes, and files were opened from about 48% of them. Most people meant well, and 68% took no precautions.

The danger mostly comes **before any file is opened**. In order, from the moment of plug-in:

| When | What happens | Who does it | What stops it |
|---|---|---|---|
| 1. Contact | A "USB killer" charges up and discharges into the port | Electronics | **Nothing in software.** Only a machine you can afford to lose |
| 2. Enumeration | The kernel reads the device's descriptors | Kernel USB core, as root | Nothing. Even `authorized_default=0` and USBGuard decide **after** this |
| 3. Drivers bind | A keyboard interface becomes a keyboard and can type at once. A network interface becomes a network card | Kernel drivers | USBGuard, or `authorized_default=0` and allowing one interface by hand |
| 4. Partition scan | The kernel reads the partition table as soon as a disk appears | Kernel, as root | Nothing, once storage is allowed |
| 5. Probing | udev runs `blkid` on each partition to learn its filesystem and label | udev, as root | Nothing, once storage is allowed |
| 6. Auto-mount | The desktop mounts it. The kernel's filesystem code then parses the stick's structures | Kernel, as root | Turning off auto-mount |
| 7. Thumbnails and indexing | Opening the folder makes previews of images, videos, fonts and documents. An indexer may read files too | Desktop helpers, as you | Not mounting, or turning off previews |
| 8. Autorun | Some desktops offer to run software from the stick | Desktop, as you | GNOME's `autorun-never`. KDE doesn't do this, from memory |
| 9. Opening files | A document, script or shortcut runs or exploits a viewer | Applications, as you | Not opening them on your machine, or opening them only in the sandbox |

**Why the kernel steps matter.** Kernel filesystem developers have said for years that filesystem code isn't built to defend against a deliberately crafted image, and that untrusted images shouldn't be parsed in the kernel at all. Crashes and use-after-free bugs from crafted ext4 images were still being reported and fixed in late 2025 (sources). The libguestfs project's security guide says the same, and warns against loop-mounting untrusted images on the host.

**Why steps 7 and 9 matter.** In 2016, Chris Evans showed working attacks on Fedora and Ubuntu desktops where just a file being indexed or thumbnailed ran the attacker's code, through GStreamer and the file indexer, with no click on the file.

### 4.2 The guide

Athena shows this as a short guide: `athena recon usb found`, and a page in the TUI. The owner decided it should trust the person's common sense (decision 57): no advice to hand the stick in, and no repeated warnings. It goes straight to the guarded steps below, with one line saying what they can't stop: the kernel still reads the device's descriptors, partition table and filesystem signature as root, and an electrical attack can still damage the port. A spare machine, or CIRCLean on a Raspberry Pi, is named once in that line as the safer place, and not repeated.

### 4.3 The guarded steps, on your own machine

Every command is copy-only. Athena shows each one with what it does and how to undo it, then checks the result itself between steps, by reading sysfs. Steps that need root say so.

| Step | What you do | What Athena checks, as you |
|---|---|---|
| **a. Before plugging in** | With USBGuard and `ImplicitPolicyTarget=block`, nothing more. Without it: `echo 0 \| sudo tee /sys/bus/usb/devices/usb*/authorized_default`, which lasts until reboot. Undo: write 1 | Every controller reads 0, or USBGuard is active with a blocking default. Auto-mount is off. If not, it stops and says why |
| **b. Plug it in** | Plug it in. Don't open anything | A new device appears with `authorized=0`. Athena lists its interfaces and runs the rules in 3.2. **A keyboard, network or wireless interface ends the guide here:** "Unplug it. This stick is pretending to be something else." |
| **c. Allow storage only** | `sudo usbguard allow-device ID`, or write 1 to the storage **interface's** `authorized` file only (Linux has supported per-interface authorisation since 4.4, from memory) | Only the storage interface is bound. No input, network or sound device came with it |
| **d. Make it read-only** | `sudo blockdev --setro /dev/sdX` | `/sys/class/block/sdX/ro` reads 1. The device name comes from sysfs and is checked against `^sd[a-z]{1,3}$` before it appears in any command |
| **e. Copy it to a file** | `sudo dd if=/dev/sdX of=found.img bs=4M conv=noerror,sync status=progress`, then `sudo chown "$USER": found.img`. `ddrescue` if it has bad blocks | The image's size matches the device's. Its SHA-256, to note down |
| **f. Unplug it** | `sudo udisksctl power-off -b /dev/sdX`, or just pull it. Write 1 back to `authorized_default` | The device is gone. Trust settings are back as they were, or Athena says they aren't |
| **g. Read the image** | `athena recon usb image found.img` | Section 4.4 |

**What Athena never does here:**
- Run any of those commands. They need root, and Athena doesn't hold root (decision 56).
- **Loop-mount the image.** udisks2 lets an active session set up a loop device with no password (measured), and that would hand the image straight back to the kernel's filesystem code, and possibly to the automounter. The guide says not to, and why.
- Open a file from the image outside the sandbox.

### 4.4 Reading the image: from evidence to findings

The image is a challenge file like any other, so the existing rules apply: never run, never mounted, read in memory with caps, tools only in the bubblewrap sandbox.

**New recipes,** shipped by the recon part in `recipes/usb/` (a new section), each run in `core/sandbox.py` with the image read-only:

| Recipe | Program | What it gives |
|---|---|---|
| `partitions.sh` | `mmls {file}` | The partition table, read in userspace |
| `filesystem.sh` | `fsstat -o OFFSET {file}` | Filesystem type, label, created and last-written dates |
| `files.sh` | `fls -r -p -o OFFSET {file}` | Every file, **including deleted ones**, with times |
| `fat.sh` | `mdir -/ -i {file}@@OFFSET ::` | A second opinion for FAT sticks, the most common kind |
| `archive-list.sh` | `7z l {file}` | 7-Zip reads FAT, NTFS, exFAT and others in userspace |
| `extract.sh` | `icat` into `/work/out` | Pulls out chosen files, size-capped, copied out as plain data as today |

`OFFSET` comes from the first recipe's output, parsed and validated as a number, never pasted from text.

**Python checks, in the sandboxed worker,** look for what matters on a found stick:

| Rule | Trigger | Why it matters |
|---|---|---|
| `recon.image.autorun` | `autorun.inf`, `.desktop` or `.lnk` files at the top level | The usual way a stick tries to run something |
| `recon.image.executables` | Windows or Linux programs, scripts, macro documents (`.docm`, `.xlsm`), HTML files | Things that run when opened |
| `recon.image.disguised` | A double extension like `photo.jpg.exe`, or a right-to-left override character in a name | A trick to make a program look like a photo |
| `recon.image.hidden_or_deleted` | Hidden files, or files `fls` marks as deleted | May hold the owner's details, or the real payload |
| `recon.image.owner_clues` | Document author fields, names in paths | Shown, never stored |
| `recon.image.spare_space` | Data after the last partition | Something hidden on purpose |

**Then the existing tools take over.** If the CTF part is installed, each extracted file gets a button and a command: `athena ctf analyze out/FILE`. That reuses the flag search, decoding layers, steganography, archive and metadata checks, in the same sandbox. Without the CTF part, recon says "The CTF part can look inside these files. To add it: athena install ctf", per plan 7.7.4. `analyze_disk` in `tools/ctf/analyzers.py` already suggests `mmls` and `fls` for a disk image. Recon makes those real recipes and adds the checks above.

---

## 5. What this device talks to

### 5.1 What's read

| Fact | Source | Privileges |
|---|---|---|
| Every socket, its state, local and remote address | `ss -H -tunae` (**new probe**) | None. `-e` adds the owning account and **systemd unit**, measured for every listener |
| Process names for your own sockets | `ss -H -tunap` (**new probe**) | None for yours. Others need root, and `-e`'s unit fills most of that gap |
| Default routes, and which link they use | `ip -j route show default` (exists), `ip -j -6 route show default` (**new**) | None |
| VPN links | `ip -d -j link show` (**new**): `wireguard`, `tun`, `ipip`; NetworkManager's `vpn` and `wireguard` connections | None |
| DNS servers and their settings | `resolvectl dns` (exists), `resolvectl status` (**new**): DNS over TLS, DNSSEC, which link | None |
| Gateway's maker | `ip -j neigh` (**new**) for the gateway's hardware address, then `oui.txt` | None |
| Who owns a remote address | Local ASN data (5.3) | None. No network |

### 5.2 How it's shown

The question a person asks is "what is my computer talking to, and is that normal?" So the screen groups by **program, then owner**, not by address:

An illustration of the layout, not measured owners:

```
Firefox            8 connections   Cloudflare, Google, Fastly
A chat app         3 connections   its own company
a-database.service listening on every address
(system)           1 connection    your router (DHCP)
```

Addresses and ports appear in the detail view, and in `--json`. The section's one-line state is like "25 connections from 4 programs, to 6 organisations. Nothing unusual found."

**Rules**

| Rule | Trigger | Says |
|---|---|---|
| `recon.net.listens_everywhere` | A service listens on `0.0.0.0` or `::`, not loopback | Which unit, whether the firewall lets it in (reusing overview's firewall data when the Linux part is there), and how to bind it to `127.0.0.1` |
| `recon.net.unknown_owner` | A socket with no process and no unit | "Athena couldn't see what owns this. `sudo athena collect` can." Never guesses |
| `recon.net.plain_text` | An established connection to port 21, 23, 80, 110 or 143 | `possible` only: a port isn't proof of the protocol. Plain-text traffic can be read by the network |
| `recon.net.new_route` | A default route through a USB network card, or a second default route | Links to `recon.usb.adds_network` |
| `recon.vpn.off` | No VPN | Information only, like plan 4.12's `net.vpn.none`. Stronger on an open network |
| `recon.vpn.ipv6_outside` | A VPN carries IPv4 while an IPv6 default route goes around it | "Some of your traffic skips the VPN." A real leak, and a common one |
| `recon.dns.router` | The resolver is a private address | "Your router, or whoever runs it, sees every name you look up." Normal at home; worth knowing on a public network |
| `recon.dns.unencrypted` | DNS over TLS off | Information, with how to turn it on in `resolved.conf` |

**`athena recon connections --watch`** refreshes every 5 seconds in the foreground, like `overview watch`, and shows what started and stopped since the last refresh. Nothing is kept when it stops.

### 5.3 Naming owners without the network

**Use what the system already has.** Fedora ships `dbip-lite-asn` as a package (measured, version 2026.11). DB-IP updates it monthly and licenses it under CC BY 4.0, which needs a visible credit, so recon's screen and `--json` say "Owner names from DB-IP.com". The lite data is less accurate than the paid one, so names are `likely`, not `certain`.

**Reading it:** two choices (decision 52).
- A small MMDB reader in the domain, standard library only. The format is documented and simple. No process per address, and it works without `mmdblookup`. It parses a root-owned file from a system package, but still treats it as untrusted: bounds-checked, depth-limited, and size-capped.
- Or `mmdblookup` through a new probe function like `probe.read_manual`, with the address validated by `ipaddress` first. 1.2 ms each (measured), so fine for the 9 peers seen here, slower for hundreds.

**If the package isn't there,** the section says "couldn't name owners", with the install command. An optional `athena recon data get` could download the same file, pinned by SHA-256 and shown with its size before asking, like `games get` (plan decision 34). Pinning a monthly file means a monthly Athena update, which is why the system package is the better default.

**Never use the 2019 GeoLite2 City file** sitting next to it. And **no city or map:** guessing where a server is adds little, and is often wrong.

**Private and special addresses** are named locally without any data: "your router", "this machine", "a Docker network", "link-local".

**Reverse DNS names** for peers would mean sending lookups, so they're off. `--names` doesn't turn them on. They belong in section 7's opt-in, if anywhere.

---

## 6. Radio surroundings

### 6.1 Wi-Fi

**Read from NetworkManager's existing list, never a rescan:** `nmcli -t -f IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ device wifi list --rescan no` (a wider version of the existing probe). The list is as fresh as NetworkManager's last scan, and the report says so.

**What it shows by default, with no names:** counts by security type, how crowded each channel is, and the strength of yours. With `--names`, for that run only, the names and makers too.

| Rule | Trigger | Says |
|---|---|---|
| `recon.wifi.crowded` | Many networks on your network's channel | "Your router shares its channel with N others. Changing it may speed things up." Useful, and the kind of thing people don't know to check |
| `recon.wifi.twin` | In the same list, a network with your network's name but weaker or no security | `possible`: "Someone may be pretending to be your network." Within one list only, so nothing is stored |
| `recon.wifi.open_nearby` | Open networks nearby | Information |
| `recon.wifi.address_random` | Your own Wi-Fi address is randomised, or not | Measured working here. If not, how to turn it on in NetworkManager, and why: it stops shops and stations recognising your laptop |
| `recon.wifi.saved_places` | NetworkManager has N saved networks | "Your computer remembers 11 networks, which together say where you've been. Athena doesn't keep this list, but NetworkManager does." With the command to forget one. **Only the count is read into Athena's report**, unless `--names` |
| `recon.wifi.autoconnect_open` | Reuse of plan 4.12's rule, when the Linux part is installed | |

### 6.2 Bluetooth

- **Your own radio** is already in `athena overview bluetooth`: on or off, discoverable, paired devices. Recon links to it rather than repeating it.
- **Nearby devices** can only be read from BlueZ's cache through the existing `busctl` probe, and only when the Bluetooth service is running. Here it wasn't, so this is "couldn't check", with the reason.
- **Never `bluetoothctl`.** It hung for over two minutes here with the service stopped. `busctl` with the probe's timeout failed at once.
- **Never start discovery by itself.** It transmits, and it changes the adapter's state. Since `recon-bluetooth-usb`, a person can ask for a search (`--bluetooth-scan`, asked every time). Since `recon-bluetooth-memory`, that search sets a discovery filter (`Transport: auto`, `DuplicateData`), so Bluetooth Low Energy adverts from phones are heard, listens to BlueZ's signals while it runs, and says each device's kind and rough signal.
- **Remembering devices between searches** is opt-in (decision 80). It keeps devices, never places.
- **Trackers that follow you** (AirTag-style) need repeated sightings over time and place, which means keeping exactly the history the rules forbid. Athena doesn't do this, says so, and points to the phone features made for it.

### 6.3 What all this reveals, said plainly

The radio section ends with a short "what this means" note: nearby network names can say which shops, homes and businesses are near; your own saved networks say where you've been; your laptop's Wi-Fi and Bluetooth can be seen by anyone nearby; and a randomised address helps with the first, but not with a discoverable Bluetooth radio.

---

## 7. Public info

### 7.1 What it answers

"What does the internet see when I connect from here?"

| Fact | How | Contacts |
|---|---|---|
| Your public IPv4 and IPv6 addresses | RIPEstat's `whats-my-ip` | `stat.ripe.net` |
| Who owns that address, and the network it's part of | RIPEstat's `network-info` and `prefix-overview`, or the local ASN data from 5.3 | `stat.ripe.net`, or nothing |
| Your address's reverse DNS name | The system resolver | Your DNS server, which then knows you asked |
| Whether that differs from what the VPN should give | Compare with section 5's VPN state | Nothing more |
| What internet scanners already know about your address | **A link to open yourself**, like the OSINT part's links for sites that ban automation | Nothing, unless you click |

RIPEstat is run by the RIPE NCC, needs no account or key, and asks callers to name themselves with a `sourceapp` parameter. Its main page asks commercial users to get in touch, so the README should mention this. I haven't sent it a request, so timings and answers are unmeasured.

### 7.2 Rules for the lookup

- **Opt-in every time.** `athena recon public`, or a button in the TUI labelled with the host it contacts. Not part of `athena recon` with no arguments, not in the background job, and no setting that turns it on for good (decision 54).
- **A fixed list of hosts,** checked on every request and redirect, in the same way as `tools/web/scope.py`. No user-added hosts, since there's no need.
- **Says what it sent:** "Asked stat.ripe.net for your address. RIPE NCC now knows this address used Athena." Your public address is what the request reveals, and nothing else is sent.
- **Kept nowhere.** The public address is shown and dropped, never in a baseline, and redacted from `debug-bundle` as plan 3.6 already says.
- **Network code lives only in `tools/recon/public.py`.** The domain stays free of `httpx` and `socket`, enforced by the architecture test.

### 7.3 How it relates to the OSINT part

OSINT is about **people and accounts**: where a username exists, profiles, links. Public recon is about **this connection**. They share one idea: what's public, seen from outside. They don't share code, so recon doesn't depend on OSINT. Two small links:

- The OSINT part's indicators tool already pulls IPs out of text. Its findings could suggest `athena recon public` only for your own address, and never offer lookups for other people's.
- If OSINT gains an IP-owner lookup later, it should use the same local ASN data, which then belongs in core or in a shared data file, not copied.

---

## 8. Reports, CLI and dashboard

### 8.1 "Wisdom": the shape of every finding

Every recon finding is a normal `Finding(path, kind, category, title, detail, commands)`, with a permanent rule ID, evidence and `checks` in the `athena.report/1` envelope (plan section 3). Its `detail` always has three short parts, which `tests/test_no_empty_findings.py` can check:

- **Saw:** "A device called 'USB DISK' has a storage part and a keyboard part."
- **Means:** "It can type on your computer. That's how BadUSB attacks work."
- **Do:** "Unplug it. If you want to see what's on it, use `athena recon usb found`."

And every section ends with **"What I couldn't check"**: each `skipped` or `failed` check, the reason, and the command to check it yourself.

**Kinds and categories.** Kinds stay the existing ones: `warning` for the attack signs, `tip` for advice, `summary` for each section's line. New categories: `hardware`, `network`, `radio` and `privacy`, each with learning links in `parts/recon/learning.json` (free and reputable, checked before adding).

**The one-line summary** at the top is built from findings by a written rule, never generated: the highest-severity finding's title, then the counts. For example, "Nothing unusual plugged in. 25 connections, all to well-known organisations. One service listens on every address."

### 8.2 CLI

```
athena recon                       hardware, connections and radio, on one screen
athena recon usb                   what's plugged in, and anything odd about it
athena recon usb found             the step-by-step guide for a stick you found
athena recon usb image FILE        read a stick's image in the sandbox
athena recon usb baseline on|off|forget
athena recon connections [--watch] what this machine talks to, grouped by program
athena recon radio [--names]       Wi-Fi and Bluetooth around you
athena recon public                what the internet sees. Contacts stat.ripe.net
```

All take `--json` and `--format ndjson`. `--save-snapshot` and `--from-snapshot` work as in plan 3.5. A saved snapshot holds your own connections' addresses, and other people's identifiers only if `--names` was given. The command says so when saving. `athena ask` gains recon questions: "is this usb safe", "what is my computer talking to", "can people see my wifi".

### 8.3 The TUI dashboard

A new **Recon** page, which the owner asked for. Today's overview page is a single scrolling text box (`tools/overview/pane.py`). Recon needs more, so it's a grid of four cards over a findings list:

```
┌ Hardware ──────────────┐┌ Connections ───────────┐
│ 1 device, built in     ││ 25 from 4 programs     │
│ Nothing unusual        ││ 1 listens everywhere   │
│ checked                ││ partly checked         │
└────────────────────────┘└────────────────────────┘
┌ Radio ─────────────────┐┌ Public ────────────────┐
│ 19 networks near you   ││ Not looked up          │
│ Yours: WPA2, crowded  ││ p: look up (contacts   │
│ Bluetooth: couldn't    ││    stat.ripe.net)      │
└────────────────────────┘└────────────────────────┘
 Findings  (Saw / Means / Do, with commands to copy)
```

- Each card has its one-line state and `checked`, `partly checked` or `couldn't check`. Selecting a card filters the findings below it.
- **Keys:** `F5` checks again, `w` toggles a live view (every 5 s, nothing kept), `u` opens the found-USB guide, `p` does the public lookup. All `show=False` except `F5`, with the status line naming them, so `q Quit` stays visible at 100 columns (`tests/test_shell.py`).
- Collection runs in a worker thread. Rules are cheap and run there too. The ASN reader is fast enough not to need `core/isolated.py`. Findings reach the list in batches (`FLUSH_SECONDS`).
- **Live USB:** while the page is open, it can re-read sysfs every 2 seconds, which costs nothing, so a stick plugged in appears with its rules at once. This is the moment the guide is most useful. No udev listener, since that would mean a socket in the domain and something resident.
- All device and network names go through `sanitize`, with `markup=False`.
- The guide is its own screen: one step at a time, the command to copy, and Athena's check of the result below it.

---

## 9. Architecture

### 9.1 Where it lives

| Option | For | Against |
|---|---|---|
| **A. New `recon` part** (recommended) | Matches how the owner thinks of it. Installable alone. Keeps network code out of the Linux part, which promises none. Its own recipes section and learning links | Some parsing overlaps with the overview's (`nmcli -t`, `ss`). Domains can't import each other |
| B. Inside `linux` | Reuses the overview's collectors and rules directly | Makes `linux` larger and gives it a network-contacting tool, against its README promise. Not installable alone |
| C. Split: hardware and connections in `linux`, public in `osint` | Each piece next to its nearest relative | Three parts for one page, and the dashboard becomes core code reaching into two parts |

**Shared parsing.** The few pure parsers both overview and recon need (`nmcli -t` escaping, `ss` lines, `ip -j`) move to `core/parsing.py`, which is allowed because every part may need them and they work with no parts installed. Rules stay in each domain. Overview can then gain recon's `ss -e` unit names too.

### 9.2 Layout

```
packages/recon/pyproject.toml                    athena-recon, depends on athena and httpx
packages/recon/src/athena/parts/recon/__init__.py     PART, tools=("recon",)
packages/recon/src/athena/parts/recon/{lessons,learning,questions}.json
packages/recon/src/athena/parts/recon/recipes/usb/*.sh
packages/recon/src/athena/domains/recon/
    collect.py      sysfs and /proc reads, probes → one snapshot. The only part that touches the machine
    usb.py          pure: devices, interfaces, what each turned into
    connections.py  pure: sockets → programs → owners
    asn.py          pure: the MMDB reader (or a probe call, decision 52)
    radio.py        pure: Wi-Fi and Bluetooth lists → counts and rules. Drops names unless asked
    image.py        pure: the found-stick checks on recipe output and file lists
    rules.py        every rule, combined ones last
    render.py       text output
packages/recon/src/athena/tools/recon/
    __init__.py     TOOL = Tool(...)
    cli.py          athena recon ...
    pane.py         the dashboard
    guide.py        the found-USB guide screen
    public.py       the only network code: fixed hosts, checked every request and redirect
packages/recon/tests/
```

Plus: an extra `recon = ["athena-recon==0.1.0"]` and an entry in `all` in the root `pyproject.toml`; a `recon` entry in `src/athena/data/parts.json` with topics like "usb", "badusb", "found usb", "connections", "what is my computer talking to", "public ip", "vpn leak"; and `CLAUDE.md`'s part list.

### 9.3 Collect, snapshot, judge

As in plan 3.5: `collect.collect()` returns a plain dict with schema `athena.recon-snapshot/0`, holding raw probe results and file reads. Everything else is pure functions of it, so the same snapshot gives byte-identical output. `radio.py` drops other people's identifiers **in the collector's output step**, before the snapshot exists, unless `--names` was passed, so a saved snapshot can't hold them by accident.

The sysfs root is a parameter (`SYS_ROOT`, default `/sys`), so tests can point it at a copied tree.

### 9.4 New probe commands

Added to `safety/probe.py`'s `ALLOWED`, each fixed:

```text
("ss", "-H", "-tunae"),
("ss", "-H", "-tunap"),
("ip", "-j", "-6", "route", "show", "default"),
("ip", "-d", "-j", "link", "show"),
("ip", "-j", "neigh"),
("resolvectl", "status"),
("nmcli", "-t", "-f", "IN-USE,SSID,BSSID,SECURITY,SIGNAL,CHAN,FREQ", "device", "wifi", "list", "--rescan", "no"),
("nmcli", "-t", "-f", "TYPE,AUTOCONNECT", "connection", "show"),    # counts only: no NAME field
("boltctl", "list"),
("systemctl", "is-active", "usbguard"),
("systemctl", "is-enabled", "usbguard"),
("gsettings", "get", "org.gnome.desktop.media-handling", "automount"),
("gsettings", "get", "org.gnome.desktop.media-handling", "automount-open"),
("gsettings", "get", "org.gnome.desktop.media-handling", "autorun-never"),
("journalctl", "-k", "-b", "-o", "cat", "--no-pager", "-g", "usb [0-9.-]+: (New USB device found|new .*USB device)"),
```

`ROOT_ALLOWED` gains `("usbguard", "list-devices")` and `("usbguard", "list-rules")`, for `athena collect`. Optionally, `probe.lookup_asn(address)` if decision 52 picks `mmdblookup`, validated by `ipaddress.ip_address` like `read_manual` validates names.

**Not added:** `bluetoothctl` (hangs), any Bluetooth discovery, `nmcli ... --rescan yes`, `nmap`, `arp-scan`, `avahi-browse` (it may send queries, unverified), and `udevadm info --export-db` (not needed).

### 9.5 CLAUDE.md and README changes

The README's network promise stays true in this version. It gains a Recon section and privacy lines: what's read, that nothing is transmitted, what `public` contacts and reveals, the DB-IP credit, and the found-USB advice in short. CLAUDE.md gains one rule, in the style of the others:

> **Recon only listens.** It never transmits on a radio or scans a network, and it keeps nothing about other people's devices or networks. The public lookup contacts only its fixed hosts, only when a person asks that time, and lives only in `tools/recon/public.py`. A found stick's image is read only in the sandbox with userspace tools, and never mounted.

---

## 10. Tests

**Fixtures from this machine,** with names and addresses replaced: a copied sysfs USB tree (`/sys/bus/usb/devices`, the matching `/sys/class/{block,input,net}` links), `ss -tunae` and `-tunap` output, the `nmcli` lists, `resolvectl status`, `ip -d -j link`, and the journal's USB lines. **From real devices, still needed:** a plain stick, a security key (keyboard plus FIDO, which must not trip `storage_and_keyboard`), a phone in tethering mode (a real network adapter), and a hub. A BadUSB-style composite can be faked as a sysfs tree, but recording one real device is worth it.

| Test | What it proves |
|---|---|
| Golden snapshots → findings | Byte-identical output, under different `PYTHONHASHSEED` values |
| Every check, every failure | Each probe missing, timing out or refused gives `skipped` or `failed`, never a clean answer. Bluetooth with the service off is "couldn't check" |
| **No identifiers of others kept** | Run every recon command, the background job and `debug-bundle` with planted network names and hardware addresses in the fixtures. Then search every file under the test's XDG folders for those bytes. Also check `--json` without `--names` |
| **No network** | The architecture test bans `subprocess`, `socket`, `httpx` and `requests` in `domains/recon`, and allows `httpx` only in `tools/recon/public.py`. A test runs every recon command except `public` with sockets disabled |
| **Public scope** | A redirect to another host is refused. A request to a host not on the list is refused |
| Untrusted strings | A USB product name with `[bold]`, ANSI escapes and bidi characters displays as plain text, and never appears in a suggested command |
| Device names in commands | `/dev/sdX` only from a validated kernel name. Fuzzed names are rejected |
| Image checks | Small crafted FAT and NTFS images (built in the test with `mtools` where present, skipped otherwise): autorun, double extension, right-to-left override, deleted file, data past the last partition |
| Recipes | The `usb` recipes refuse to execute `{file}`, run in the sandbox, and are only shown without bubblewrap |
| Root guard | Every new command is in `tests/cli_tree.json` and refused as root |
| Empty findings | Every recon finding has Saw, Means and Do, and a command where there's an action |
| Part alone | The recon part installs and works with no other part, and `core` still works without it (`tests/test_architecture.py`) |
| Keys | `q Quit` visible at 100 columns with the Recon page open |
| ASN reader | Against a small MMDB file made in the test, plus truncated and looping files that must fail safely |

---

## 11. Phases

Sizes are lines changed, a rough judgement. Each phase ends with the full tests, ruff and `scripts/trial.py` passing, and is usable on its own.

### Phase R0: Fixtures and the part's skeleton (about 300-500 lines)
The `recon` folder, extra, catalogue entry, empty `athena recon`, `core/parsing.py` with the overview moved onto it, and recorded fixtures from this machine. Record the real devices listed in section 10.
- **Risk:** low. Moving the overview's parsers can break its tests; move them unchanged first.

### Phase R1: USB inventory and odd devices (about 800-1,200 lines)
Section 3, without the baseline. `athena recon usb`, rules, USBGuard and automount state, Thunderbolt and IOMMU. A first Recon page with the Hardware card and live sysfs refresh.
- **Risks:** false alarms from legitimate composite devices, which is why every claim-based rule is `possible` and security keys are in the fixtures. Desktop settings differ by version: report `unsupported` rather than guess.

### Phase R2: The found-USB guide and image reading (about 900-1,400 lines, plus recipes)
Section 4. The guide in the CLI and TUI, the `usb` recipes, the image checks, and links to `athena ctf analyze`.
- **Risks:** a guide that sounds safer than it is. Keep it short, but never claim a step stops what it doesn't: the one line about what's left open stays. Test the steps with a real stick before shipping. Per-interface authorisation and `blockdev --setro` need checking on a real device.

### Phase R3: Connections and owners (about 1,000-1,500 lines)
Section 5. `ss -e` units, programs, the ASN reader, VPN and DNS rules, `--watch`, and the Connections card. Overview gains unit names for its open-ports section.
- **Risks:** the lite ASN data names some owners wrongly, so names are `likely`, with the source shown. IPv6 routing rules need fixtures from a VPN that really leaks.

### Phase R4: Radio surroundings (about 600-900 lines)
Section 6 and the Radio card, with the name-dropping in the collector and its tests.
- **Risks:** channel advice depends on band and width, so keep it modest. NetworkManager's list can be minutes old: say so.

### Phase R5: Public lookup (about 400-700 lines)
Section 7. `tools/recon/public.py`, the fixed hosts, the Public card's button, README privacy lines.
- **Risks:** RIPEstat changing its responses; fail with a `failed` check. Its commercial-use note.

### Phase R6: Baseline and background warnings (about 300-500 lines)
Section 3.3. Opt-in baseline, and the background job's fixed-text warning about a new device that can type.
- **Risk:** low, since it reuses plan 4.9's machinery. Must not grow the tick's budget.

### Phase R7: Only with a new decision
Local network discovery with a person-set scope (decision 55), USB passthrough to a VM for the guide (needs a spike), and cameras and microphones in use (PipeWire's `pw-dump`, unmeasured).

---

## 12. Open decisions for the owner

**Decided on 2026-12-09:** the owner accepted every recommendation below, except 57, which they changed. Recon is built next, then the agent harness.

Numbered after `docs/plan.md`'s last decision.

| # | Decision | My recommendation |
|---|---|---|
| 51 | A new `recon` part, or inside `linux`, or split? | **A new part**, with shared parsers moved to `core/parsing.py`. It's what you asked for as one thing, it keeps network code out of `linux`, and it installs alone |
| 52 | How to read the ASN data | **A small standard-library MMDB reader** in the domain, with bounds checks. No process per address, and no new dependency. `mmdblookup` through a probe is the fallback if the reader turns out fiddly |
| 53 | Where owner names come from | **Fedora's `dbip-lite-asn` package**, credited on screen. An Athena download only if a real user lacks the package, pinned and approved like `games get` |
| 54 | How opt-in is the public lookup? | **Every time.** A command or button that names the host. No setting that turns it on for good, and never in the background |
| 55 | Local network discovery (other devices on your Wi-Fi) | **Not in this version.** The neighbour table shows devices your machine already talked to, which is passive. If you want more later: a person-added scope of your own current private network only, rate-limited, with the README promise changed openly. Even then, I'd start with copy-only `nmap -sn` commands. **Changed by the owner: see 81** |
| 56 | Can Athena image a found stick for you, with root? | **No.** Copy-only commands, checked by Athena between steps. `athena collect` takes no paths, and giving root code a device path to read from a hostile stick is the riskiest thing that could be added |
| 57 | How strongly does the guide discourage plugging in? | **Decided by the owner: not at all.** No "hand it in" advice and no repeated warnings. The guide goes straight to the guarded steps, with one line on what they leave open |
| 58 | Are other people's network and device names shown at all? | **On screen, yes, with `--names` or the TUI's toggle. Never kept, and not in `--json` without `--names`.** Counts by default, since most of the value is in counts and channels |
| 59 | Should recon read NetworkManager's saved networks? | **The count only,** to tell you your computer keeps a list of places. Names only with `--names`, and never copied into anything Athena keeps |
| 60 | A USB baseline? | **Yes, opt-in,** as hashes and interface classes. It's your own hardware, not a location history |
| 61 | Live USB refresh on the Recon page | **Yes, by re-reading sysfs every 2 s while the page is open.** No udev listener, and nothing resident |
| 62 | Trackers that follow you (AirTag-style) | **No.** It needs a history of places. Point to the phone features made for it |
| 80 | Can Athena remember Bluetooth devices between searches? | **Decided by the owner on 2026-12-09: yes, opt-in.** In their words: "It didn't find my phone, which has Bluetooth on", and they want "Bluetooth devices that have been nearby for more than one scan". This is their home, and they authorized what's needed. So decision 58's "never kept" has one exception: `athena recon radio remember on` (off by default) keeps, in `~/.local/share/athena/recon/bluetooth.json` (mode 0600), each device's addresses and their type, its name if known, kind, maker, first and last seen, which searches it was in, and its strongest signal. Never the place, and no Wi-Fi names. Names show in the memory's list, since it's the owner's own. Rotating addresses are grouped by name or advert pattern only as `possible`. `devices`, `forget [--all]` and `name ADDRESS LABEL` manage it. It only grows when a person runs a search. Decision 62 still holds: with no places kept, it can't say whether something follows you |
| 63 | Name of the command and page | **`athena recon`, page "Recon".** The README already uses the word. If you'd prefer something gentler for beginners, "Surroundings" fits the "what's around you" idea |
| 81 | Active discovery on your own network (replaces 55's "not in this version") | **Decided by the owner on 2026-12-09:** "The network recon needs to do more of a deep dive: IoT devices, other devices." and "This is all on my home network, so go ahead with anything you need to." Built as `athena recon network`: a scope only a person adds (`scope add`), private, at most a /22 for IPv4, and directly connected; a scan only on `scan`, asked every time unless `--yes`, rate-limited (50 probes a second by default, 200 at most) with a time limit, no root. It pings, tries 16 ports, asks mDNS, SSDP and NetBIOS, and reads UPnP descriptions and page titles from in-scope addresses only. Devices are remembered per scope range in `~/.local/share/athena/recon/network.json` (0600), never with a Wi-Fi name or location. Python sockets, not nmap, since the sandbox has no network variant. See `docs/handoff/recon-network.md` |

---

### Sources

- [Users Really Do Plug in USB Drives They Find (Tischer et al., IEEE S&P 2016)](https://research.google/pubs/pub45597)
- [Elie Bursztein: 48% of people plug in USB drives found in parking lots](https://www.elie.net/blog/security/concerns-about-usb-security-are-real-48-percent-of-people-do-plug-in-usb-drives-found-in-parking-lots)
- [usbguard-rules.conf(5)](https://man.archlinux.org/man/usbguard-rules.conf.5)
- [ArchWiki: USBGuard](https://wiki.archlinux.org/title/USBGuard)
- [Red Hat: Using USBGuard](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/security_guide/sec-using-usbguard)
- [LKML: Bugs involving maliciously crafted file system (2018)](https://lkml.iu.edu/hypermail/linux/kernel/1805.3/02584.html)
- [LKML: ext4 use-after-free with a crafted image (2025)](https://lkml.iu.edu/2511.0/08414.html)
- [guestfs-security(1)](https://man.archlinux.org/man/guestfs-security.1.en)
- [LWN: Chris Evans's desktop exploits through GStreamer and Tracker](https://lwn.net/Articles/707846/)
- [Exploit-DB 40943: tracker-extract and gnome-video-thumbnailer drive-by](https://www.exploit-db.com/exploits/40943)
- [CIRCLean, CIRCL](https://circl.lu/projects/CIRCLean)
- [SANS ISC: USB cleaning device for the masses](https://isc.sans.edu/diary/20315)
- [Sheep dip (computing)](https://en.wikipedia.org/wiki/Sheep_dip_(computing))
- [DB-IP: IP to ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite)
- [RIPEstat Data API](https://stat.ripe.net/docs/data_api)
- [RIPEstat: What's My IP](https://stat.ripe.net/docs/02.data-api/whats-my-ip.html)
- [RIPEstat: Network Info](https://stat.ripe.net/docs/02.data-api/network-info.html)
- [What is RIPEstat (usage terms)](https://stat.ripe.net/docs/getting-started/what-is-ripestat/)
- [Wireless Telegraphy Act 2006, section 48](https://www.legislation.gov.uk/ukpga/2006/36/section/48)
