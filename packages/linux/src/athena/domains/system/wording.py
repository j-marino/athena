"""How the system checks are named, in words a beginner knows. The layout itself is core's.

The overview and the system tool both print through `athena.core.report_view`, so a finding reads
the same everywhere. What's left here is what only the linux part knows: what each of its checks
looks at, why one might not run, and a read-only way to check some of them yourself.
"""

from dataclasses import replace

from athena.core.report_view import Words

# What each check looks at, in words a beginner knows. A check missing from here is still shown,
# just less precisely: its internal id never is.
CHECK_NAMES = {
    "activity.logs": "who tried to log in, from the system logs",
    "activity.firewall_blocks": "what your firewall turned away",
    "ssh.server": "whether an SSH server is running",
    "ssh.your_keys": "which SSH keys can log in as you",
    "ssh.settings": "how the SSH server is set up, such as password and root login",
    "ssh.other_keys": "which SSH keys can log in as other accounts",
    "ssh.sessions": "who is logged in now",
    "accounts.list": "which accounts exist",
    "accounts.groups": "who can become root",
    "accounts.sudo_self": "whether you can use sudo without a password",
    "accounts.empty_passwords": "whether any account has no password",
    "network.wifi": "the Wi-Fi network you're on",
    "network.wifi_security": "how your Wi-Fi is protected",
    "network.route": "how this machine reaches the internet",
    "ports.listening": "which ports are open",
    "bluetooth.state": "whether Bluetooth is on",
    "bluetooth.devices": "what's connected over Bluetooth",
    "security.firewall": "whether the firewall is on",
    "security.mac": "whether SELinux or AppArmor is on",
    "security.secure_boot": "whether Secure Boot is on",
    "security.disk_encryption": "whether your disk is encrypted",
    "updates.kernel": "whether a newer kernel is waiting for a restart",
    "updates.packages": "which updates are waiting",
    "updates.security": "which security updates are waiting",
    "updates.upgrades": "which ordinary updates are waiting",
    "recovery.tools": "which backup tools are set up",
    "health.cpu_isa": "which instructions your processor has",
    "health.memory": "how much memory is free",
    "health.pressure_cpu": "how often programs wait for the processor",
    "health.pressure_memory": "how often programs wait for memory",
    "health.pressure_io": "how often programs wait for the disk",
    "health.failed_system": "which system services failed",
    "health.failed_user": "which of your services failed",
    "health.disks": "how full your disks are",
    "improve.journal": "how much space the system logs take",
    "improve.trim": "whether your SSD is trimmed each week",
    "sys.boot.phases": "how long each stage of the boot took",
    "sys.boot.units": "which services slowed the boot",
    "sys.journal.warnings": "what the system logged as warnings and errors this boot",
    "sys.journal.older": "the older warnings of this boot",
    "sys.journal.rarer": "the rarest kinds of warning",
    "sys.services.system_units": "which system services failed, loop or need reloading",
    "sys.services.user_units": "which of your own services failed, loop or need reloading",
    "sys.services.system_timers": "whether enabled system timers ran and succeeded",
    "sys.services.user_timers": "whether your enabled timers ran and succeeded",
    "sys.services.system_logs": "the system logs explaining why a system service failed",
    "sys.services.unit_logs": "the logs of every failing service beyond the first 12",
    "sys.services.own_processes": "whether your running programs still use old, deleted files",
    "sys.services.other_processes": (
        "whether system and other users' programs still use old, deleted files"
    ),
    "sys.services.exposure": "how much systemd sandboxing network-facing services have",
    "sys.changes.packages": "which packages changed",
    "sys.changes.packages_older": "older package changes in this period",
    "sys.changes.stops": "whether every shutdown was clean",
    "sys.changes.removals": "which packages were removed",
    "sys.changes.settings": "which settings files changed",
    "sys.changes.settings_rest": "settings files in folders only root can open",
    "sys.changes.settings_older": "the rest of the settings files that changed",
    "sys.changes.restarts": "every restart, and whether each shutdown was clean",
    "sys.changes.system_failures": "what changed before a system service failed",
    "sys.changes.user_failures": "what changed before one of your services failed",
    "sys.changes.older": "the older changes in this period",
    "bottleneck.pressure_cpu": "how often programs wait for the processor",
    "bottleneck.pressure_memory": "how often programs wait for memory",
    "bottleneck.pressure_io": "how often programs wait for the disk",
    "bottleneck.cpu_use": "what's using the processor",
    "bottleneck.disks": "how busy your disks are",
    "sys.storage.space": "how full your filesystems and inodes are",
    "sys.storage.space_rest": "filesystems that df couldn't read",
    "sys.storage.btrfs_chunks": "per-device btrfs chunk allocation",
    "sys.storage.big_places": "what is using space on a filling filesystem",
    "sys.storage.big_places_complete": "the rest of a large folder on a filling filesystem",
    "sys.storage.disk_health": "disk SMART and NVMe health through UDisks2",
    "sys.storage.disk_health_other": "SMART health on drives UDisks2 doesn't report SMART for",
    "sys.storage.disk_attributes": "detailed SMART attributes on your drives",
    "sys.storage.readonly_mounts": "whether any writable filesystem became read-only",
    "sys.storage.kernel_io": "storage I/O errors in this boot's kernel log",
    "sys.storage.kernel_io_more": "older storage I/O errors in this boot's kernel log",
    "sys.storage.mdraid": "software RAID arrays in /proc/mdstat",
    "sys.storage.btrfs": "btrfs degraded state and device error counters",
    "sys.storage.fstab": "whether /etc/fstab entries verify cleanly",
    "sys.storage.fstab_types": "whether each /etc/fstab type matches its disk",
    "sys.storage.swap": "swap and zram usage",
    "sys.storage.trim": "whether your SSD is trimmed each week",
}
# Why a check didn't run, finishing "because ...".
REASONS = {
    "needs_root": "it needs root",
    "permission_denied": "it needs more permission than your account has",
    "output_truncated": "there was too much to read",
    "entry_limit": "only the newest 4000 lines are read",
    "too_many_kinds": "only 100 kinds are listed",
    "too_many_units": "only the first 12 failing units per scope have their logs read",
    "event_limit": "only the newest 40 changes are listed",
    "transaction_limit": "only the newest 40 package changes are read",
    "no_package_history": "Athena knows no package history kept here",
    "only_install_times": "this system only keeps when each installed package arrived",
    "no_user_manager": "your account has no user service manager running",
    "other_users": "they belong to other accounts, and reading them needs root",
    "missing_program": "the program for it isn't installed",
    "not_built_yet": "Athena can't check this yet",
    "cannot_read_logs": "your account can't read the system logs",
    "firewall_not_logging": "your firewall doesn't keep a log of what it blocks",
    "no_journal": "this system keeps no journal",
    "timeout": "it took too long",
    "failed": "the command for it failed",
    "unreadable": "the answer couldn't be read",
    "not_in_this_kernel": "this kernel doesn't report it",
    "not_over_ssh": "Athena doesn't ask another machine for it",
    "not_asked": "it wasn't read this time",
    "no_ssd_or_unknown": "there's no SSD, or Athena couldn't tell",
    "empty": "nothing came back",
    "slow_add_deep": "it's slow, so it only runs when you ask for a deep check",
    "no_udisks2": "UDisks2 isn't running on the system bus",
    "service_unavailable": "the system service for it isn't running",
    "no_drives": "UDisks2 reported no drives",
    "smart_unavailable": "SMART isn't supported, enabled, or read on this drive",
    "no_md_driver": "the kernel has no software RAID (/proc/mdstat) active",
}
# Read-only ways to check it yourself, or to make Athena able to next time.
CHECK_YOURSELF = {
    "firewall_not_logging": (
        "To have the firewall log what it blocks",
        "sudo firewall-cmd --set-log-denied=unicast",
    ),
}
CHECK_COMMANDS = {
    "bluetooth.devices": ("To see what's connected", "bluetoothctl devices Connected"),
    "security.secure_boot": ("To check it yourself", "mokutil --sb-state"),
}

WORDS = Words(
    names=CHECK_NAMES,
    reasons=REASONS,
    check_yourself=CHECK_YOURSELF,
    check_commands=CHECK_COMMANDS,
)

# The same words, with commands quoted for pasting into a shell (see tools/system/render.py).
QUOTED_WORDS = replace(WORDS, shell_quote=True)
