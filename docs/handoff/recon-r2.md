# Recon R2: the found-USB guide, and reading a stick's image

R2 from `docs/recon-plan.md` section 4 is built: `athena recon usb found`, the guide screen on the Recon page's `u` key, the `usb` recipes, Athena's own image checks, and `athena recon usb image FILE`. Decision 57 as the owner changed it: no "hand it in" advice and no repeated warnings. The guide says once what the steps leave open, and names a spare computer or CIRCLean once.

**Branch:** `worktree-agent-a67a32753e1a591a9`, from `recon` at `f1e9bb2`, with `recon` merged in afterwards (R4 and R5).

## Files

```text
packages/recon/src/athena/domains/recon/
    guide_checks.py   the steps a to g, read_state() from sysfs, check(step, state, ...) pure
    image.py          partition tables, a FAT12/16/32 reader, fls/mmls parsers, judge(), scan()
packages/recon/src/athena/tools/recon/
    cli_found.py      athena recon usb found [--step X] [--device 3-1] [--image found.img]
                      athena recon usb image FILE [--extract]
    image_run.py      new: runs the usb recipes, then scan() in the sandboxed worker
    guide.py          FoundGuide, a ModalScreen. open_guide(page) pushes it
packages/recon/src/athena/parts/recon/recipes/usb/
    partitions.sh filesystem.sh files.sh fat.sh archive-list.sh extract.sh
tests/recon/test_found.py, tests/recon/test_image.py
```

Outside those: the README's `usb found` bullet, `tests/cli_tree.json` (new options), and two small edits to R0's `tests/recon/test_skeleton.py`: the stub test for `usb found` and `usb image` is gone, and the key test no longer expects "guide isn't built". `image_run.py` is a new file in the tool, not on R0's list, because the CLI file would otherwise have held all of it.

## The guide

`guide_checks.read_state(sys_root)` reads, as the person: each controller's `authorized_default` and `interface_authorized_default`, each device's `authorized`, `removable`, `bDeviceClass` and raw `descriptors`, its interface folders with their `authorized` and `driver`, and which `/sys/class/block`, `input` and `net` entries sit under it. Plus `systemctl is-active usbguard` through the probe, and auto-mount from KDE's `kded5rc`/`kded6rc`/`kded_device_automounterrc` or GNOME's `gsettings`. Anything else reports "couldn't tell".

**Interfaces come from `descriptors`, not the interface folders.** A device with `authorized=0` isn't configured, so it has no interface folders yet. The kernel still read its descriptors, so they're parsed: every configuration and every alternate setting, since a device can hide a keyboard in its second configuration. Step b ends the guide ("Unplug it. This stick is pretending to be something else.") for class 03 (any HID, not just boot keyboards, since a non-boot HID can type too), 02, 0a, e0, a hub (09, device or interface), or no storage at all. Other classes, like ff, are named and left blocked.

**The per-interface steps.** Step a writes 0 to both `authorized_default` and `interface_authorized_default`. Step c writes 1 to the device's `authorized` (it connects, but its interfaces arrive with `authorized=0`), then 1 to the storage interface's `authorized` only. Its name, like `3-1:1.0`, is built from the configuration value and interface number in the descriptors. With USBGuard running, steps a and c use `usbguard allow-device ID` instead, and say it allows the whole device. **This has not been tried on a real stick.** The plan's risk note stands: test steps a to f with a real stick before shipping, especially that interface folders appear unauthorized after step c's first command, and that `blockdev --setro` on the disk and each partition reads back as `ro=1`.

**Names in commands.** Device `^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}$`, interface the same plus `:N.N`, disk `^sd[a-z]{1,3}$`, partition `^sd[a-z]{1,3}[0-9]{1,3}$`, then `shlex.quote`. A block device whose name fails the pattern is never read as the stick's. Until Athena has seen the stick, commands show `DEVICE` and `/dev/sdX`. A product string is never read at all.

**Which device is the stick.** The CLI is stateless: the one device with `authorized=0`, or the one connected device with blocked interfaces, or `--device`. It prints the name to pass next time. The TUI remembers the device names and controller values from when it opened, fixes the stick at step b, and step f compares the controllers with what they were then. Re-reading is every second while the screen is open, in a worker thread. The image's SHA-256 is only computed when step e is shown or "Check again" is pressed, and in the CLI only for `--step e` or once a to d are done.

**JSON.** `usb found --json` gives a finding per step (`recon.usb.found_step`, subject the step letter) whose actions are the commands, `needs_root` and `effect: system_change` for the sudo ones, so none is `safe_to_run`, with `undo`. A stop adds `recon.usb.found_not_storage` (high, likely). Checks are `recon.found.a` to `g`.

**Merge with R1.** `guide_checks.py` has its own small sysfs reader because R1's `hardware.collect` was being written at the same time. Once R1 has landed, merge them: R1's device and interface reading, its descriptor parsing if it has one, and its automount reading should replace `read_state`'s, keeping `check()` and `steps()` as they are. The automount reader here is minimal.

## The image

Order: `partitions.sh` (`mmls`) runs first. `image.offsets_from_mmls` keeps only allocated rows' start sectors that are plain numbers below 2^40, or `[0]` when there's no table, and they go to the other recipes as `/context/offsets.txt` through `sandbox.run`'s `extra`. Each recipe still checks every offset is only digits, and falls back to running `mmls` itself, so `athena recipes run usb FILE` works on its own too. `extract.sh` (only with `--extract`) names each file `p{offset}-{inode}-{file|deleted}-{safe name}`, at most 200 files of 20 MB, into `/work/out`, which `sandbox._keep` copies out as 0644 regular files.

The recipes run through `sandbox.run` directly, not `recipe_scan.run_jobs`, so their output isn't added to the recipe history: a stick's listing can hold its owner's name. `athena recipes run usb` does add to history, as for any section.

`image.scan(path)` runs in the sandboxed worker through `isolated.stream`. It reads the MBR (with extended partitions) or GPT, then each partition's FAT directly: long names, including a deleted entry's long name (its checksum is tried with every first byte), hidden and system bits, Windows' lowercase flags, and the first 512 bytes of each file. Documents (`.docx` and friends, ODF, PDF) and zips up to 4 MB are read in memory for author fields and member names. Caps: 64 partitions, 20,000 entries, depth 16, 64 MB of FAT, 4 MB per directory, cluster chains stop at loops, 64 MB scanned for spare space. NTFS, exFAT and others aren't read in Python: the worker says so, and `image_run` judges `fls`'s listing for those partitions instead.

The worker sends only findings, and severity, confidence and commands are added on the host from `image.RULES` and fixed templates, so a compromised worker can't choose them. The only numbers in commands are the spare-space byte offset, matched by a regex from the finding's subject.

Rules: `recon.image.autorun`, `.executables`, `.disguised`, `.hidden_or_deleted`, `.owner_clues`, `.spare_space`, plus `.partitions`, `.read`, `.unread`, `.extract`, `.extracted` and `.no_sandbox` as info. Every detail is Saw, Means, Do. Owner clues are shown, never stored: a test runs the CLI and searches every file under the test's home and XDG folders for the planted author's name.

With the CTF part installed, `--extract` adds `athena ctf analyze FOLDER` and one per file (first ten) as actions. Without it, the finding says `parts.not_installed_message("ctf")`. Nothing runs them: recon never imports the CTF tool.

## On the test image

Made by mtools in the test, without root (`make_fat` and `make_partitioned` in `test_image.py`): an MBR with one FAT partition at sector 2048 and 1,500 non-zero bytes after it. Athena found: autorun (`autorun.inf`), disguised (`photo.jpg.exe`, `invoice<U+202E>gpj.exe`, `holiday.jpg` whose first bytes are `MZ`, and `label.pdf.exe` inside `parcel.zip`), executables (the same plus the zip's member), hidden (`secret.txt`) and deleted (`_one.txt`), owner clues (the label `DANSSTICK`, `Users/dana`, and `Resume.docx`'s author "Dana Example"), and the spare space with its `tail -c +N | xxd` command.

## Tools

Sleuth Kit (`mmls`, `fsstat`, `fls`, `icat`), mtools (`mformat`, `mcopy`, `mdir`, `mattrib`, `mdel`), `7z` and `bwrap` were all present here. Tests that need them skip with the reason and the install command. A missing program makes its recipe `skipped`, shown as commands with `sudo dnf install sleuthkit` (or `mtools`, `p7zip-plugins`), and no sandbox means every recipe is only shown.

## Not done

- No real-device test of the guide. Record a plain stick's sysfs tree with `authorized=0` for the fixtures when one is to hand.
- The recipes section's title in the TUI sidebar comes from the folder name, so it shows as "Usb". Changing that needs a title setting in `core/recipes.py`.
- The Recon page has no image reader of its own: step g's command is copied, and the image is read in the CLI.
- `questions.json` got entries for "I found a USB stick" and "is this USB image safe", at the end of the list.
