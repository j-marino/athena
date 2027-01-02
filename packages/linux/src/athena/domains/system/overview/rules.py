"""Judges an overview snapshot. Pure functions: same snapshot, same bytes, and no clock read.

Rule of the section: never claim something is safe when it wasn't checked. Anything Athena couldn't
read is reported as such. A finding says why it matters and who should care, because what's wrong
for a travelling laptop may be fine for a desktop at home.
"""

import re
from datetime import datetime
from functools import cmp_to_key

from athena import contract
from athena.contract import Action, Check, Evidence, Finding, Report
from athena.core import parsing
from athena.core.cpu import isa_level
from athena.domains.system import backends
from athena.domains.system import packages as package_checks
from athena.domains.system.backends import apt
from athena.domains.system.overview import activity as attempts

DOMAIN = "system"
SECTIONS = {
    "activity": "Attempts against this machine",
    "ssh": "SSH",
    "accounts": "Accounts and permissions",
    "network": "Network",
    "ports": "Open ports",
    "bluetooth": "Bluetooth",
    "security": "Security basics",
    "updates": "Staying current",
    "recovery": "Recovery",
    "health": "Health",
    "improve": "Worth improving",
}
STALE_DAYS = 30
ROOT_HINT = 'To check this too, run: sudo "$(which athena)" collect'
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._@:-]{0,100}")
_SAFE_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@\\-]{0,200}")
_LOOPBACK = ("127.", "[::1]", "::1")
_VPN_TYPES = ("vpn", "wireguard", "tun")
_ADMIN_GROUPS = ("wheel", "sudo", "admin")
_ROOTLIKE_GROUPS = {
    "docker": "Anyone in docker can start a container with your whole disk mounted, so it's "
    "as good as having root, with no password.",
    "libvirt": "Anyone in libvirt can start virtual machines with access to your disks, which is "
    "close to having root.",
    "lxd": "Anyone in lxd can start a privileged container, so it's as good as having root.",
    "disk": "Anyone in disk can read and write your disks directly, past every file permission.",
}
_REMOTE_WHO = re.compile(r"^(\S+)\s+(\S+)\s+.*\((?!:)([^)]+)\)\s*$")


def _finding(rule, subject, severity, confidence, basis, title, detail, *actions, **extra):
    return Finding(
        rule,
        subject,
        DOMAIN,
        severity,
        confidence,
        basis,
        title,
        detail,
        extra.get("evidence", ()),
        tuple(actions),
        extra.get("lessons", ()),
        extra.get("external", False),
    )


def _stdout(snapshot: dict, name: str) -> str:
    source = snapshot["sources"].get(name) or {"failure": "not_asked"}
    return source["stdout"] if not source.get("failure") else ""


def _failure(snapshot: dict, name: str) -> str:
    source = snapshot["sources"].get(name)
    return source.get("failure", "") if source else "not_asked"


_json = parsing.json_or

_RUNNING = ("active", "reloading", "activating")
_STOPPED = ("inactive", "failed", "deactivating")


def _unit_running(snapshot: dict, name: str) -> bool | None:
    """Whether a systemd unit runs, or None if systemd didn't say.

    is-active exits with an error for a stopped unit, so what counts is that it named a state. With
    systemd installed but not running, it names none.
    """
    source = snapshot["sources"].get(name) or {}
    state = source.get("stdout", "").strip()
    return True if state in _RUNNING else False if state in _STOPPED else None


def _root(snapshot: dict) -> tuple[dict | None, str]:
    """What `athena collect` saved, unless it's too old, and how old it is in words."""
    data = snapshot.get("root")
    if not isinstance(data, dict):
        return None, ""
    try:
        then = datetime.fromisoformat(str(data.get("collected_at")))
        now = datetime.fromisoformat(str(snapshot.get("collected_at")))
    except ValueError:
        return None, ""
    days = (now - then).days
    if days > STALE_DAYS or days < 0:
        return None, ""
    return data, "from today" if days == 0 else f"from a snapshot {days} days old"


def _sshd_settings(text: str) -> dict[str, list[str]]:
    settings: dict[str, list[str]] = {}
    for line in text.splitlines():
        name, _, value = line.strip().partition(" ")
        if name:
            settings.setdefault(name.casefold(), []).append(value.strip())
    return settings


def _listening(snapshot: dict) -> list[tuple[str, str, str]]:
    """Protocol, address and port of what listens beyond this machine."""
    return parsing.ss_listening(_stdout(snapshot, "listening"), _LOOPBACK)


_NFT_STOPS = re.compile(r"\b(?:drop|reject)\b")
_NFT_JUMP = re.compile(r"\b(?:jump|goto) (\S+)")
_NFT_COMMENT = re.compile(r'comment "[^"]*"')
_UFW_SSH = re.compile(r"^(?:22(?:/tcp)?|OpenSSH|SSH)(?: \(v6\))?\s+(?:ALLOW|LIMIT)", re.M)


def _nft_filters_input(ruleset: str) -> bool:
    """Whether anything coming in can be stopped. NAT and forwarding rules alone don't count."""
    chains: dict[tuple[str, str], list[str]] = {}
    table = chain = ""
    for line in ruleset.splitlines():
        line = _NFT_COMMENT.sub("", line).strip()
        if line.startswith("table "):
            table, chain = line, ""
        elif line.startswith("chain "):
            chain = line.split()[1]
            chains[table, chain] = []
        elif line == "}":
            chain = ""
        elif chain:
            chains[table, chain].append(line)
    waiting = [key for key, rows in chains.items() if any("hook input" in row for row in rows)]
    seen = set()
    while waiting:
        key = waiting.pop()
        if key in seen:
            continue
        seen.add(key)
        for row in chains.get(key, []):
            if _NFT_STOPS.search(row):
                return True
            waiting += [(key[0], name) for name in _NFT_JUMP.findall(row)]
    return False


def _firewall_source(snapshot: dict) -> tuple[str, list[str], str]:
    """on, off or unknown, which services it lets in, and where that was read."""
    live = "Read from the firewall's own tool."
    state = _stdout(snapshot, "firewall_state").strip()
    if state == "running":
        return "on", _stdout(snapshot, "firewall_services").split(), live
    root, age = _root(snapshot)
    collected = f"Read by athena collect, {age}."
    root = root or {}
    ufw, ufw_basis = _stdout(snapshot, "ufw"), live
    if not ufw and isinstance(root.get("ufw"), str):
        ufw, ufw_basis = root["ufw"], collected
    if "Status: active" in ufw:
        return "on", ["ssh"] if _UFW_SSH.search(ufw) else [], ufw_basis
    nft, nft_basis = None, live
    if "nft_ruleset" in snapshot["sources"] and not _failure(snapshot, "nft_ruleset"):
        nft = _stdout(snapshot, "nft_ruleset")
    elif isinstance(root.get("nft"), str):
        nft, nft_basis = root["nft"], collected
    if nft is not None and _nft_filters_input(nft):
        return "on", [], nft_basis
    # One firewall being off says nothing of rules that couldn't be read.
    if nft is None and _failure(snapshot, "nft_ruleset") not in ("missing_program", "not_asked"):
        return "unknown", [], ""
    if "Status: inactive" in ufw:
        return "off", [], ufw_basis
    if state == "not running":
        return "off", [], live
    if nft is not None:
        return "off", [], nft_basis
    return "unknown", [], ""


def _firewall(snapshot: dict) -> tuple[str, list[str]]:
    return _firewall_source(snapshot)[:2]


def _active_wifi(snapshot: dict) -> dict | None:
    for line in _stdout(snapshot, "connections").splitlines():
        fields = parsing.nmcli_fields(line)
        if len(fields) >= 4 and fields[1] == "802-11-wireless" and fields[3] == "activated":
            security = None  # Until NetworkManager says, and "" if it says there's none.
            for row in _stdout(snapshot, "wifi").splitlines():
                in_use, _, value = row.partition(":")
                if in_use == "*":
                    security = value.strip()
            return {"name": parsing.nmcli_unescape(fields[0]), "security": security}
    return None


def _has_vpn(snapshot: dict) -> bool:
    for line in _stdout(snapshot, "connections").splitlines():
        fields = parsing.nmcli_fields(line)
        if len(fields) >= 2 and any(kind in fields[1] for kind in _VPN_TYPES):
            return True
    return False


def _wifi_is_exposed(security: str) -> bool:
    """No encryption, or encryption that's broken. Anything else is fine, wherever it is."""
    return (
        not security
        or security == "--"
        or "WEP" in security
        or (("WPA1" in security or security == "WPA") and "WPA2" not in security)
    )


def _on_public_network(snapshot: dict) -> bool:
    """On Wi-Fi anyone can join or listen to, unless you've said you trust it."""
    wifi = _active_wifi(snapshot)
    if not wifi or wifi["name"] in snapshot.get("trusted_networks", []):
        return False
    return wifi["security"] is not None and _wifi_is_exposed(wifi["security"])


# ---- SSH


def ssh(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = [], []
    # Older snapshots don't have the last two, so only ones that were asked have to answer.
    units = ("ssh_active", "ssh_deb_active", "ssh_socket_active")
    states = {name: _unit_running(snapshot, name) for name in units if name in snapshot["sources"]}
    sshd, debian, socket = (states.get(name) is True for name in units)
    # On Debian, sshd is only another name for ssh.service.
    alias = _stdout(snapshot, "ssh_enabled").strip() == "alias"
    service = "ssh" if debian or alias else "sshd"
    # The socket starts the server again on the next connection, so it has to be stopped too.
    if socket:
        units = ("ssh.socket", service) if sshd or debian else ("ssh.socket",)
    else:
        units = (service,)
    root, age = _root(snapshot)
    firewall, services = _firewall(snapshot)
    settings = _sshd_settings(root["sshd"]) if root and root.get("sshd") else {}
    if _failure(snapshot, "ssh_active") == "missing_program":
        return [], [Check("ssh.server", "unsupported", "missing_program")]
    running = sshd or debian or socket
    unknown = not running and None in states.values()
    if unknown:
        failures = [_failure(snapshot, name) for name, state in states.items() if state is None]
        reason = next(filter(None, failures), "") or "unreadable"
        checks.append(Check("ssh.server", "failed", reason))
    elif not running:
        checks.append(Check("ssh.server", "ran"))
        findings.append(
            _finding(
                "ssh.off",
                "sshd",
                "info",
                "certain",
                "systemd reports the service isn't running.",
                "The SSH server is off",
                "Nobody can log in to this machine over the network with SSH right now.",
            )
        )
    else:
        checks.append(Check("ssh.server", "ran"))
        reachable = firewall == "off" or "ssh" in services
        password = (settings.get("passwordauthentication") or [""])[0]
        risky = reachable and password == "yes" and _on_public_network(snapshot)
        severity = "high" if risky else ("medium" if reachable else "low")
        stop = Action(
            "stop",
            "If you don't use it, turn it off",
            ("sudo", "systemctl", "disable", "--now", *units),
            "system_change",
            needs_root=True,
            undo=("sudo", "systemctl", "enable", "--now", *units),
        )
        detail = (
            "The firewall lets SSH through, so other machines on this network can try to log in. "
            if reachable
            else "It's running, though the firewall doesn't list it as allowed. "
        )
        # Only firewalld's list of services is read well enough to say SSH isn't on it.
        if not reachable and _stdout(snapshot, "firewall_state").strip() != "running":
            detail = "It's running. Athena couldn't verify whether the firewall allows SSH. "
        if risky:
            detail = (
                "It accepts passwords, the firewall lets it through, and you're on public Wi-Fi, "
                "so anyone nearby can try passwords. "
            )
        findings.append(
            _finding(
                "ssh.reachable" if reachable else "ssh.running",
                "sshd",
                severity,
                "certain",
                "systemd and the firewall report this directly.",
                "The SSH server is running" + (" and reachable" if reachable else ""),
                detail
                + "That's right if you log in from elsewhere. If you don't, it's a door worth "
                "closing.",
                stop,
                lessons=("ssh-basics",),
            )
        )
    keys = snapshot.get("authorized_keys")
    checks.append(Check("ssh.your_keys", "ran"))
    if keys:
        unrestricted = [key for key in keys if not key.get("options")]
        lines = "\n".join(
            f"{key.get('type', '?')} {key.get('fingerprint', '?')} {key.get('comment', '')}".strip()
            + (f" [limited: {key['options']}]" if key.get("options") else "")
            for key in keys
        )
        findings.append(
            _finding(
                "ssh.your_keys",
                "authorized_keys",
                "low" if running and unrestricted else "info",
                "certain",
                "Read from your ~/.ssh/authorized_keys.",
                f"{len(keys)} SSH key{'s' if len(keys) != 1 else ''} can log in as you",
                f"Whoever holds the private half of these can log in as you, with no password "
                f"while the server runs:\n{lines}\nRemove any you don't recognise from "
                "~/.ssh/authorized_keys.",
                evidence=(Evidence("authorized_keys", "metric", "count", len(keys)),),
                external=True,
            )
        )
    elif keys == []:
        findings.append(
            _finding(
                "ssh.no_keys",
                "authorized_keys",
                "info",
                "certain",
                "Read from your ~/.ssh/authorized_keys.",
                "No SSH keys can log in as you",
                "Your authorized_keys file has no keys in it.",
            )
        )
    if not running:
        return findings, checks
    if settings:
        checks.append(Check("ssh.settings", "ran"))
        findings += _ssh_settings(settings, age)
    else:
        checks.append(Check("ssh.settings", "skipped", "needs_root"))
    if root and isinstance(root.get("keys"), dict):
        checks.append(Check("ssh.other_keys", "ran"))
        others = {
            name: found
            for name, found in root["keys"].items()
            if found and name != snapshot.get("user")
        }
        if others:
            names = ", ".join(f"{name} ({len(found)})" for name, found in sorted(others.items()))
            findings.append(
                _finding(
                    "ssh.other_keys",
                    "authorized_keys:others",
                    "low",
                    "certain",
                    f"Read by athena collect, {age}.",
                    "Other accounts have SSH keys too",
                    f"Keys can also log in as: {names}. Check you know whose they are.",
                    external=True,
                )
            )
    else:
        checks.append(Check("ssh.other_keys", "skipped", "needs_root"))
    remote = [
        (match[1], match[3])
        for match in map(_REMOTE_WHO.match, _stdout(snapshot, "who").splitlines())
        if match
    ]
    failure = _failure(snapshot, "who")
    checks.append(Check("ssh.sessions", "failed" if failure else "ran", failure))
    if remote:
        names = ", ".join(f"{user} from {place}" for user, place in remote)
        findings.append(
            _finding(
                "ssh.logged_in_now",
                "who",
                "medium",
                "certain",
                "Read from who.",
                "Someone is logged in over the network now",
                f"{names}. If that isn't you, look into it.",
                external=True,
            )
        )
    return findings, checks


def _ssh_settings(settings: dict[str, list[str]], age: str) -> list[Finding]:
    found = []
    basis = f"Read by athena collect, {age}."
    root_login = (settings.get("permitrootlogin") or [""])[0]
    if root_login == "yes":
        found.append(
            _finding(
                "ssh.root_login",
                "sshd:permitrootlogin",
                "high",
                "certain",
                basis,
                "Root can log in over SSH with a password",
                "Root is the name every attacker tries first, and it has no limits. Set "
                "PermitRootLogin no in /etc/ssh/sshd_config.d/, then restart sshd.",
            )
        )
    if (settings.get("passwordauthentication") or [""])[0] == "yes":
        found.append(
            _finding(
                "ssh.password_login",
                "sshd:passwordauthentication",
                "medium",
                "certain",
                basis,
                "SSH accepts passwords",
                "Passwords can be guessed, and anyone who can reach the port can try. Once you log "
                "in with a key, set PasswordAuthentication no. Test a second login first, so you "
                "don't lock yourself out.",
            )
        )
    allowed = settings.get("allowusers") or []
    found.append(
        _finding(
            "ssh.who_may",
            "sshd:allowusers",
            "info",
            "certain",
            basis,
            f"SSH is limited to: {' '.join(allowed)}"
            if allowed
            else "SSH isn't limited to named accounts",
            "AllowUsers lists who may log in. Without it, any account with a key or a password "
            "can.",
            external=bool(allowed),
        )
    )
    return found


# ---- Accounts


def _members(group_text: str) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for line in group_text.splitlines():
        fields = line.split(":")
        if len(fields) >= 4:
            groups[fields[0]] = [name for name in fields[3].split(",") if name]
    return groups


def accounts(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = [], []
    passwd = _stdout(snapshot, "passwd")
    if not passwd:
        return [], [Check("accounts.list", "failed", _failure(snapshot, "passwd") or "empty")]
    checks.append(Check("accounts.list", "ran"))
    logins = []
    for line in passwd.splitlines():
        fields = line.split(":")
        if len(fields) >= 7 and not fields[6].endswith(("nologin", "false", "sync", "halt")):
            if fields[2] == "0" or (fields[2].isdecimal() and 1000 <= int(fields[2]) < 60000):
                logins.append(fields[0])
    directory = re.search(
        r"^passwd:.*\b(sss|ldap|winbind)\b", snapshot["files"].get("nsswitch", ""), re.M
    )
    extra = (
        " This machine may also get accounts from a directory service, which aren't all listed."
        if directory
        else ""
    )
    findings.append(
        _finding(
            "accounts.logins",
            "logins",
            "info",
            "likely" if directory else "certain",
            "Read from the account database.",
            f"{len(logins)} accounts can log in: {', '.join(logins)}",
            "These have a login shell. System accounts for services can't log in this way." + extra,
            external=True,
        )
    )
    groups = _members(_stdout(snapshot, "group"))
    if not groups:
        reason = _failure(snapshot, "group") or "empty"
        checks.append(Check("accounts.groups", "failed", reason))
    admins = sorted({name for group in _ADMIN_GROUPS for name in groups.get(group, [])})
    if groups:
        findings.append(
            _finding(
                "accounts.admins",
                "admins",
                "info",
                "certain",
                "Read from the group list.",
                f"Can become root with sudo: {', '.join(admins) or 'nobody listed'}",
                "Members of the admin group can run anything as root, after typing their password.",
                external=True,
                lessons=("sudo-and-groups",),
            )
        )
    for group, why in _ROOTLIKE_GROUPS.items():
        members = groups.get(group, [])
        if members:
            you = snapshot.get("user") in members
            findings.append(
                _finding(
                    f"accounts.{group}_group",
                    f"group:{group}",
                    "medium" if group in ("docker", "lxd", "disk") else "low",
                    "certain",
                    "Read from the group list.",
                    f"In the {group} group: {', '.join(members)}",
                    why
                    + (
                        " So any program running as you can do it too. It's a common trade-off "
                        "for convenience, and worth knowing about."
                        if you
                        else ""
                    ),
                    external=True,
                    lessons=("sudo-and-groups",),
                )
            )
    source = snapshot["sources"]["sudo_self"]
    sudo_text = source["stdout"]
    # sudo exits with 1 when it would ask for a password, and that's an answer too.
    unread = source.get("failure", "")
    if unread == "failed" and source.get("exit_code") == 1:
        unread = ""
    checks.append(Check("accounts.sudo_self", "failed" if unread else "ran", unread))
    if "NOPASSWD" in sudo_text:
        findings.append(
            _finding(
                "accounts.passwordless_sudo",
                "sudo:self",
                "medium",
                "certain",
                "Read from sudo -n -l.",
                "You can use sudo without a password",
                "Any program running as you can become root without asking. Edit it with sudo "
                "visudo if that isn't what you want.",
            )
        )
    root, age = _root(snapshot)
    if root and isinstance(root.get("empty_passwords"), list):
        checks.append(Check("accounts.empty_passwords", "ran"))
        empties = root["empty_passwords"]
        if empties:
            findings.append(
                _finding(
                    "accounts.empty_passwords",
                    "shadow",
                    "high",
                    "certain",
                    f"Read by athena collect, {age}.",
                    f"Accounts with no password: {', '.join(map(str, empties))}",
                    "Anyone may be able to log in to these without a password. Set a password, or "
                    "lock them with: sudo passwd -l NAME",
                    external=True,
                )
            )
    else:
        checks.append(Check("accounts.empty_passwords", "skipped", "needs_root"))
    return findings, checks


# ---- Network


def network(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = [], []
    failure = _failure(snapshot, "connections")
    routes = _json(_stdout(snapshot, "routes"), [])
    routes = routes if isinstance(routes, list) else []
    gateway = ", ".join(sorted({str(r.get("gateway", "")) for r in routes if isinstance(r, dict)}))
    no_route = "couldn't be read" if _failure(snapshot, "routes") else "none"
    wireless = snapshot["files"].get("wireless_ifaces")
    wifi = None if failure else _active_wifi(snapshot)
    if failure:
        # Without NetworkManager, only the kernel's list of interfaces can rule Wi-Fi out.
        if wireless == "":
            checks.append(Check("network.wifi", "ran"))
        else:
            status = "unsupported" if failure == "missing_program" else "failed"
            checks.append(Check("network.wifi", status, failure))
        if _failure(snapshot, "routes"):
            checks.append(Check("network.route", "failed", _failure(snapshot, "routes")))
        else:
            checks.append(Check("network.route", "ran"))
            hardware = {
                None: "",
                "": " This machine has no Wi-Fi hardware.",
            }.get(wireless, " It has Wi-Fi, which Athena couldn't check without NetworkManager.")
            findings.append(
                _finding(
                    "net.current",
                    "network",
                    "info",
                    "certain",
                    "Read from ip route.",
                    "There is a default route" if routes else "There is no default route",
                    f"Default route: {gateway or 'none'}.{hardware}",
                    external=True,
                )
            )
    else:
        checks.append(Check("network.wifi", "ran"))
    trusted = snapshot.get("trusted_networks", [])
    if failure:
        pass
    elif not wifi:
        findings.append(
            _finding(
                "net.current",
                "network",
                "info",
                "certain",
                "Read from NetworkManager.",
                "Not on Wi-Fi",
                f"Default route: {gateway or no_route}.",
            )
        )
    else:
        name, security = wifi["name"], wifi["security"]
        known = name in trusted
        unread = security is None
        exposed = not unread and _wifi_is_exposed(security)
        if unread:
            reason = _failure(snapshot, "wifi") or "unreadable"
            checks.append(Check("network.wifi_security", "failed", reason))
        findings.append(
            _finding(
                "net.current",
                "network",
                "info",
                "certain",
                "Read from NetworkManager, without scanning.",
                f"On Wi-Fi: {name}",
                f"Security: {"couldn't be read" if unread else security or 'none'}. "
                f"Gateway: {gateway or no_route}."
                + (
                    " It's protected, so there's nothing to worry about here."
                    if not exposed and not unread
                    else ""
                ),
                external=True,
            )
        )
        if exposed and known:
            findings.append(
                _finding(
                    "net.wifi.trusted_open",
                    "wifi:security",
                    "low",
                    "certain",
                    "NetworkManager reports the encryption, and you've said you trust it.",
                    "This Wi-Fi isn't protected, but you've said you trust it",
                    "Anyone nearby can still listen in. Protecting it with WPA2 or WPA3 would fix "
                    "that, if it's your own.",
                )
            )
        elif exposed:
            vpn = _has_vpn(snapshot)
            weak = bool(security) and security != "--"
            kind = f"uses old encryption ({security})" if weak else "has no encryption"
            names = _firewall(snapshot)[1]
            allowed = [service for service in names if service not in ("dhcpv6-client", "mdns")]
            advice = (
                "Your VPN protects your traffic from them."
                if vpn
                else "Avoid logging in to anything that matters, use a VPN, or disconnect."
            )
            reach = (
                f" Your firewall also lets these in from this network: {' '.join(allowed)}."
                if allowed
                else ""
            )
            findings.append(
                _finding(
                    "net.wifi.open" if not weak else "net.wifi.weak",
                    "wifi:security",
                    "medium" if vpn or weak else "high",
                    "certain",
                    "NetworkManager reports the encryption in use.",
                    f"This Wi-Fi {kind}",
                    f"Anyone nearby can read what isn't encrypted by the site or app itself. "
                    f"{advice}{reach} If you trust this network, say so with: "
                    "athena overview trust add NAME",
                    Action(
                        "disconnect",
                        "To disconnect",
                        ("nmcli", "connection", "down", name),
                        "user_change",
                    )
                    if _SAFE_NAME.fullmatch(name)
                    else Action("list", "See your connections", ("nmcli", "connection", "show")),
                )
            )
    if len(routes) > 1:
        findings.append(
            _finding(
                "net.two_routes",
                "routes",
                "low",
                "likely",
                "Read from ip route.",
                "More than one way out to the internet",
                "Traffic could leave by a way you don't expect. It's normal with a VPN, or while "
                "both Wi-Fi and a cable are connected.",
            )
        )
    return findings, checks


# ---- Ports


def ports(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    if _failure(snapshot, "listening"):
        return [], [Check("ports.listening", "failed", _failure(snapshot, "listening"))]
    found = _listening(snapshot)
    firewall, _services = _firewall(snapshot)
    tcp = sorted({port for proto, _address, port in found if proto == "tcp"}, key=_port_order)
    udp = sorted({port for proto, _address, port in found if proto == "udp"}, key=_port_order)
    root, _age = _root(snapshot)
    owners = _port_owners(snapshot, found)
    if owners:
        who = f" Owned by: {owners}."
    elif root and root.get("ports"):
        who = ""
    else:
        who = " Which program owns each needs root. " + ROOT_HINT
    checks = [Check("ports.listening", "ran")]
    if not found:
        return [
            _finding(
                "ports.none",
                "listening",
                "info",
                "certain",
                "Read from ss.",
                "Nothing listens beyond this machine",
                "No program is waiting for connections from the network.",
            )
        ], checks
    private = _tailnet_only(snapshot, found)
    open_tcp = [port for port in tcp if ("tcp", port) not in private]
    severity = "medium" if firewall == "off" and open_tcp else "info"
    guard = {
        "on": "Your firewall decides which of these can really be reached.",
        "off": "Your firewall is off, so all of these can be reached from your network.",
        "unknown": "Athena couldn't tell whether a firewall is on.",
    }[firewall]
    if private:
        ordered = sorted(private, key=lambda pair: (pair[0], _port_order(pair[1])))
        listed = ", ".join(f"{proto.upper()} {port}" for proto, port in ordered)
        guard += f" Only on your Tailscale address, so just your tailnet: {listed}."
    return [
        _finding(
            "ports.listening",
            "listening",
            severity,
            "certain",
            "Read from ss.",
            f"{len(tcp)} TCP and {len(udp)} UDP ports listen beyond this machine",
            f"TCP: {' '.join(tcp) or 'none'}. UDP: {' '.join(udp) or 'none'}. {guard}{who}",
            Action("list", "See them yourself", ("ss", "-tuln")),
            lessons=("ports-and-firewalls",),
        )
    ], checks


def _tailnet_only(snapshot: dict, found: list[tuple[str, str, str]]) -> set[tuple[str, str]]:
    """Ports whose every listener is bound to an address the tailscale0 interface really has.

    An address isn't trusted for looking like Tailscale's: other networks use that range too.
    """
    links = _json(_stdout(snapshot, "ip_addrs"), [])
    own = {
        str(address.get("local"))
        for link in (links if isinstance(links, list) else [])
        if isinstance(link, dict) and link.get("ifname") == "tailscale0"
        for address in link.get("addr_info") or []
        if isinstance(address, dict) and address.get("local")
    }
    addresses: dict[tuple[str, str], set[str]] = {}
    for proto, address, port in found:
        bare = address.split("%")[0].strip("[]")
        addresses.setdefault((proto, port), set()).add(bare)
    return {key for key, bound in addresses.items() if bound <= own}


def _port_owners(snapshot: dict, found: list[tuple[str, str, str]]) -> str:
    """Which systemd unit owns each open port, from `ss -tulne`, which needs no root.

    Older snapshots don't have it, and a port no unit owns is left out rather than guessed.
    """
    source = snapshot["sources"].get("listening_owners")
    if not source or source.get("failure"):
        return ""
    wanted = {(proto, port) for proto, _address, port in found}
    units: dict[str, set[str]] = {}
    for item in parsing.ss_sockets(source.get("stdout", "")):
        port = item["local"][2]
        local = item["local"][0] in ("::1",) or item["local"][0].startswith("127.")
        if item["unit"] and not local and (item["proto"], port) in wanted:
            name = item["unit"].removesuffix(".service")
            units.setdefault(name, set()).add((item["proto"], port))
    shown = []
    for name, ports in sorted(units.items()):
        ordered = sorted(ports, key=lambda pair: (_port_order(pair[1]), pair[0]))
        shown.append(f"{name} ({', '.join(f'{p.upper()} {n}' for p, n in ordered)})")
    return "; ".join(shown)


def _port_order(port: str) -> tuple[int, str]:
    return (int(port), port) if port.isdecimal() else (70000, port)


# ---- Bluetooth


def _bluez(text: str) -> tuple[list[dict], list[dict]] | None:
    """Bluetooth adapters and devices, from the Bluetooth service. None if it can't be read."""
    data = _json(text, None)
    try:
        objects = data["data"][0]
    except (TypeError, KeyError, IndexError):
        return None
    if not isinstance(objects, dict):
        return None
    adapters, devices = [], []
    for interfaces in objects.values():
        if not isinstance(interfaces, dict):
            continue
        for name, store in (("org.bluez.Adapter1", adapters), ("org.bluez.Device1", devices)):
            properties = interfaces.get(name)
            if isinstance(properties, dict):
                store.append(
                    {
                        key: value.get("data")
                        for key, value in properties.items()
                        if isinstance(value, dict)
                    }
                )
    return adapters, devices


def bluetooth(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    data = _json(_stdout(snapshot, "rfkill") or "{}", None)
    if not isinstance(data, dict):
        return [], [Check("bluetooth.state", "failed", "unreadable")]
    radios = data.get("rfkilldevices", [])
    source = "rfkill"
    if _failure(snapshot, "rfkill") or not _stdout(snapshot, "rfkill").strip():
        listed = _json(snapshot["files"].get("rfkill_sysfs", ""), None)
        if isinstance(listed, list):
            source = "The kernel's radio list"
            blocked = {"1": "blocked", "0": "unblocked"}
            radios = [
                {**d, "soft": blocked.get(d.get("soft")), "hard": blocked.get(d.get("hard"))}
                for d in listed
                if isinstance(d, dict)
            ]
        elif _failure(snapshot, "rfkill"):
            failure = _failure(snapshot, "rfkill")
            status = "unsupported" if failure == "missing_program" else "failed"
            return [], [Check("bluetooth.state", status, failure)]
    radio = next((d for d in radios if isinstance(d, dict) and d.get("type") == "bluetooth"), None)
    checks = [Check("bluetooth.state", "ran")]
    if not radio:
        return [
            _finding(
                "bt.absent",
                "bluetooth",
                "info",
                "likely",
                f"{source} has no Bluetooth radio.",
                "No Bluetooth radio found",
                "Nothing here can connect over Bluetooth.",
            )
        ], checks
    off = (
        _finding(
            "bt.off",
            "bluetooth",
            "info",
            "certain",
            f"{source}, and the Bluetooth service.",
            "Bluetooth is off",
            "Nothing can connect to it.",
        ),
    )
    if radio.get("soft") == "blocked" or radio.get("hard") == "blocked":
        return list(off), checks
    state = _bluez(_stdout(snapshot, "bluetooth"))
    service = _stdout(snapshot, "bt_service").strip()
    if state is None and service and service != "active":
        return [
            _finding(
                "bt.no_service",
                "bluetooth",
                "info",
                "certain",
                "Read from systemd.",
                "The Bluetooth service isn't running",
                "There's a Bluetooth radio, but with no service using it, nothing can connect.",
            )
        ], checks
    if state is None:
        checks.append(
            Check("bluetooth.devices", "failed", _failure(snapshot, "bluetooth") or "unreadable")
        )
        return [
            _finding(
                "bt.on",
                "bluetooth",
                "info",
                "likely",
                f"{source} says the radio isn't blocked, but the Bluetooth service didn't answer.",
                "Bluetooth isn't switched off",
                "Athena couldn't ask what's connected, so check your system settings.",
            )
        ], checks
    checks.append(Check("bluetooth.devices", "ran"))
    adapters, devices = state
    if adapters and not any(adapter.get("Powered") for adapter in adapters):
        return list(off), checks
    connected = sorted(str(d.get("Alias", "unnamed")) for d in devices if d.get("Connected"))
    paired = sum(1 for device in devices if device.get("Paired"))
    found = [
        _finding(
            "bt.on",
            "bluetooth",
            "info",
            "certain",
            "Read from the Bluetooth service.",
            f"Bluetooth is on, with {len(connected)} connected",
            ("Connected: " + ", ".join(connected) + ". " if connected else "")
            + f"{paired} paired. If that's not what you expect, check your system settings.",
            external=bool(connected),
        )
    ]
    if any(adapter.get("Discoverable") for adapter in adapters):
        found.append(
            _finding(
                "bt.discoverable",
                "bluetooth:discoverable",
                "low",
                "certain",
                "Read from the Bluetooth service.",
                "This machine is discoverable over Bluetooth",
                "Devices nearby can see it and ask to pair. Leave this on only while pairing.",
                Action(
                    "hide",
                    "Turn it off",
                    ("bluetoothctl", "discoverable", "off"),
                    "user_change",
                    undo=("bluetoothctl", "discoverable", "on"),
                ),
            )
        )
    return found, checks


# ---- Security basics


def security(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = [], []
    firewall, services, basis = _firewall_source(snapshot)
    if firewall == "unknown":
        denied = any(
            _failure(snapshot, name) == "permission_denied" for name in ("ufw", "nft_ruleset")
        )
        if denied:
            checks.append(Check("security.firewall", "skipped", "needs_root"))
        else:
            checks.append(Check("security.firewall", "unsupported", "missing_program"))
    else:
        checks.append(Check("security.firewall", "ran"))
        findings.append(
            _finding(
                "sec.firewall",
                "firewall",
                "info" if firewall == "on" else "medium",
                "certain",
                basis,
                f"The firewall is {firewall}",
                f"It lets in: {' '.join(services)}."
                if services
                else "A firewall stops other machines reaching programs that listen here.",
                lessons=("ports-and-firewalls",),
            )
        )
    selinux = _stdout(snapshot, "selinux").strip()
    apparmor = _stdout(snapshot, "apparmor").strip()
    apparmor_basis = "Read from aa-enabled."
    if not apparmor and _failure(snapshot, "apparmor") == "missing_program":
        enabled = snapshot["files"].get("apparmor_sysfs", "").strip()
        apparmor = {"Y": "Yes", "N": "No"}.get(enabled, "")
        apparmor_basis = "Read from the kernel's AppArmor setting."
    if selinux:
        checks.append(Check("security.mac", "ran"))
        findings.append(
            _finding(
                "sec.selinux",
                "selinux",
                "info" if selinux == "Enforcing" else "medium",
                "certain",
                "Read from getenforce.",
                f"SELinux is {selinux.lower()}",
                "It limits what a program can do even if it's taken over."
                + ("" if selinux == "Enforcing" else " It isn't protecting you right now."),
            )
        )
    elif apparmor:
        checks.append(Check("security.mac", "ran"))
        findings.append(
            _finding(
                "sec.apparmor",
                "apparmor",
                "info" if apparmor == "Yes" else "low",
                "certain",
                apparmor_basis,
                f"AppArmor enabled: {apparmor}",
                "It limits what a program can do even if it's taken over.",
            )
        )
    else:
        checks.append(Check("security.mac", "unsupported", "missing_program"))
    boot = _stdout(snapshot, "secure_boot")
    if "enabled" in boot or "disabled" in boot:
        checks.append(Check("security.secure_boot", "ran"))
        enabled = "enabled" in boot
        findings.append(
            _finding(
                "sec.secure_boot",
                "secure-boot",
                "info" if enabled else "low",
                "certain",
                "Read from mokutil.",
                f"Secure Boot is {'on' if enabled else 'off'}",
                "It checks that what starts your machine hasn't been tampered with. Turning it on "
                "is a firmware setting, and it can stop some unsigned drivers loading, so it's not "
                "urgent on a machine others can't get their hands on."
                if not enabled
                else "It checks that what starts your machine hasn't been tampered with.",
            )
        )
    else:
        reason = _failure(snapshot, "secure_boot") or "unreadable"
        checks.append(Check("security.secure_boot", "skipped", reason))
    data = _json(_stdout(snapshot, "disks"), {})
    # With no filesystem named on any disk, lsblk couldn't look, as in a container.
    devices = data.get("blockdevices") if isinstance(data, dict) else None
    if devices and _any_device(devices, lambda d: d.get("fstype")):
        checks.append(Check("security.disk_encryption", "ran"))
        encrypted = _any_device(devices, lambda d: d.get("fstype") == "crypto_LUKS")
        findings.append(
            _finding(
                "sec.disk_encryption",
                "disk",
                "info" if encrypted else "medium",
                "likely",
                "Read from lsblk. Encryption it doesn't recognise wouldn't show.",
                "Your disk is encrypted" if encrypted else "No encrypted disk was found",
                "If this machine is lost or stolen, your files are safe while it's off."
                if encrypted
                else "If this machine is lost or stolen, anyone can read your files by plugging in "
                "the disk. It matters most on a laptop. Adding it usually means reinstalling, so "
                "plan it for next time, and keep backups.",
                lessons=("disk-encryption",),
            )
        )
    else:
        checks.append(Check("security.disk_encryption", "failed", "unreadable"))
    lock = snapshot.get("screen_lock", "")
    if isinstance(lock, str) and re.search(r"^Autolock=false", lock, re.M):
        findings.append(
            _finding(
                "sec.screen_lock",
                "screen-lock",
                "medium",
                "certain",
                "Read from your KDE settings.",
                "Your screen doesn't lock by itself",
                "Anyone who walks up to an unattended machine has your session. Turn it on in "
                "System Settings, under Screen Locking.",
            )
        )
    ntp = _stdout(snapshot, "ntp").strip()
    if ntp == "NTPSynchronized=no":
        findings.append(
            _finding(
                "sec.clock",
                "clock",
                "low",
                "certain",
                "Read from timedatectl.",
                "Your clock isn't being kept in sync",
                "A wrong clock breaks secure websites and makes logs misleading.",
            )
        )
    return findings, checks


def _any_device(devices: list, test) -> bool:
    for device in devices:
        if isinstance(device, dict) and (
            test(device) or _any_device(device.get("children") or [], test)
        ):
            return True
    return False


# ---- Staying current


_KERNEL_VERSION = re.compile(r"^\d+(?:\.\d+)*(?:[+~.](?:deb|bpo)\d*[^-]*|-\d+)*")


def _is_apt(snapshot: dict) -> bool:
    return backends.name_for(snapshot.get("host", {})) == "apt"


def _flavour(release: str) -> str:
    """What's left of a kernel's release after its version, like -amd64 or -rt-amd64."""
    return _KERNEL_VERSION.sub("", release)


def _kernels(snapshot: dict) -> list[str]:
    """Installed kernel releases, newest first."""
    if _is_apt(snapshot):
        return [release for release, _ in apt.parse_kernels(_stdout(snapshot, "dpkg_kernels"))]
    rows = _stdout(snapshot, "kernels").splitlines()
    releases = [row.split()[0].removeprefix("kernel-") for row in rows if row.split()]
    newest_first = cmp_to_key(lambda a, b: apt.compare_versions(b, a))
    return sorted(releases, key=newest_first)


def kernel_updates(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    """Whether the running kernel is older than the newest installed one.

    Shared with `athena system services` so both judge the kernel the same way.
    """
    findings, checks = [], []
    running = _stdout(snapshot, "kernel").strip()
    installed = _kernels(snapshot)
    newest = installed[0] if installed else ""
    newer = False
    if _is_apt(snapshot):
        # Only kernels of the same kind as the running one replace it. A running kernel that
        # isn't among them, like one built by hand, can't be compared.
        same = [name for name in installed if _flavour(name) == _flavour(running)]
        newest = same[0] if running in same else ""
        newer = bool(newest and newest != running)
    elif newest and running:
        newer = apt.compare_versions(newest, running) > 0
    if newest and running:
        checks.append(Check("updates.kernel", "ran"))
        if newer:
            findings.append(
                _finding(
                    "updates.reboot_kernel",
                    "kernel",
                    "low",
                    "likely",
                    "Compares the running kernel with the newest one installed.",
                    "A newer kernel is installed, waiting for a restart",
                    f"Running {running}, and {newest} is installed. Security fixes in it don't "
                    "apply until you restart.",
                )
            )
    elif installed:
        checks.append(Check("updates.kernel", "failed", "unreadable"))
    else:
        reason = _failure(snapshot, "dpkg_kernels" if _is_apt(snapshot) else "kernels")
        unsupported = reason in ("missing_program", "not_asked")
        checks.append(
            Check("updates.kernel", "unsupported" if unsupported else "failed", reason or "empty")
        )
    return findings, checks


def updates(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = kernel_updates(snapshot)
    uptime = snapshot["files"].get("uptime", "").split()
    days = int(float(uptime[0]) // 86400) if uptime else 0
    if days >= 30:
        findings.append(
            _finding(
                "updates.long_uptime",
                "uptime",
                "low",
                "certain",
                "Read from /proc/uptime.",
                f"Up for {days} days without a restart",
                "Kernel and library updates often need a restart to take effect.",
            )
        )
    data = snapshot.get("packages")
    if isinstance(data, dict) and isinstance(data.get("sources"), dict):
        found, ran = package_checks.security(
            {
                "host": snapshot.get("host", {}),
                "sources": data["sources"],
                "cache_updated": data.get("cache_updated", ""),
                "collected_at": snapshot.get("collected_at", ""),
            }
        )
        findings += found
        checks += ran
    else:
        checks.append(Check("updates.packages", "skipped", "not_asked"))
    return findings, checks


# ---- Recovery


def recovery(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    tools = snapshot.get("backup_tools") or []
    checks = [Check("recovery.tools", "ran")]
    if tools:
        return [
            _finding(
                "rec.tools",
                "backup",
                "info",
                "possible",
                "This only shows the program is installed, not that it runs or works.",
                f"Backup tools installed: {', '.join(map(str, tools))}",
                "Having one isn't the same as having a backup. Try restoring a file now and then.",
            )
        ], checks
    return [
        _finding(
            "rec.none",
            "backup",
            "low",
            "possible",
            "This looks for common tools, so other backups wouldn't show.",
            "No common backup tool was found",
            "If you back up another way, ignore this. If you don't, a failed disk or a bad command "
            "loses your files. restic and borg are good free choices.",
        )
    ], checks


# ---- Health


def _kib(meminfo: str, name: str) -> int:
    match = re.search(rf"^{name}:\s+(\d+) kB", meminfo, re.M)
    return int(match[1]) if match else 0


def _pressure(text: str, kind: str, window: str = "avg60") -> float:
    match = re.search(rf"^{kind} .*\b{window}=([0-9.]+)", text, re.M)
    return float(match[1]) if match else 0.0


def _cpu_level(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    cpuinfo = snapshot["files"].get("cpuinfo")
    if cpuinfo is None or snapshot.get("host", {}).get("arch") not in ("x86_64", "amd64"):
        return [], []
    level = isa_level(cpuinfo)
    if level is None:
        return [], [Check("health.cpu_isa", "failed", "unreadable")]
    detail = (
        "This is the oldest 64-bit x86 level. Programs and Python wheels built for SSE4.2 or AVX "
        "may crash with 'illegal instruction' (SIGILL). Look for builds that say x86-64-v1, or "
        "build from source."
        if level == 1
        else f"Programs built for x86-64-v{level} or lower can run on it."
    )
    return [
        _finding(
            "sys.cpu.isa_level",
            "cpu",
            "low" if level == 1 else "info",
            "certain",
            "Read from the processor's flags in /proc/cpuinfo.",
            f"This processor is x86-64-v{level}",
            detail,
        )
    ], [Check("health.cpu_isa", "ran")]


def health(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    findings, checks = _cpu_level(snapshot)
    files = snapshot["files"]
    meminfo = files.get("meminfo", "")
    total, available = _kib(meminfo, "MemTotal"), _kib(meminfo, "MemAvailable")
    if total:
        checks.append(Check("health.memory", "ran"))
        findings += _memory(snapshot, total, available)
    else:
        checks.append(Check("health.memory", "failed", "unreadable"))
    for name, label, thresholds, why in (
        (
            "cpu",
            "CPU",
            (30.0, 60.0),
            "Programs keep waiting for a turn on the processor. Check what's busy.",
        ),
        (
            "io",
            "Disk",
            (20.0, 50.0),
            "Programs keep waiting for the disk, which often feels like general slowness.",
        ),
    ):
        text = files.get(f"pressure_{name}", "")
        if not text:
            checks.append(Check(f"health.pressure_{name}", "unsupported", "not_in_this_kernel"))
            continue
        checks.append(Check(f"health.pressure_{name}", "ran"))
        some = _pressure(text, "some")
        if some >= thresholds[0]:
            findings.append(
                _finding(
                    f"health.{name}_pressure",
                    f"pressure:{name}",
                    "medium" if some >= thresholds[1] else "low",
                    "certain",
                    "Measured by the kernel, averaged over the last minute.",
                    f"{label} is a bottleneck right now: programs waited {some:.0f}% of the time",
                    why,
                    evidence=(Evidence(f"pressure_{name}", "metric", "some_avg60", some, "%"),),
                    lessons=("pressure",),
                )
            )
    power = _stdout(snapshot, "power").strip()
    if power == "power-saver" and _pressure(files.get("pressure_cpu", ""), "some") >= 10:
        findings.append(
            _finding(
                "health.power_saver",
                "power",
                "low",
                "likely",
                "Your power profile, alongside measured CPU pressure.",
                "Power saver is on while the CPU is busy",
                "It trades speed for battery, and could be part of why things feel slow.",
                Action(
                    "balanced",
                    "To change it",
                    ("powerprofilesctl", "set", "balanced"),
                    "user_change",
                    undo=("powerprofilesctl", "set", "power-saver"),
                ),
            )
        )
    for name, scope, severity in (
        ("failed_system", "system", "medium"),
        ("failed_user", "your", "low"),
    ):
        units = _json(_stdout(snapshot, name), None)
        if not isinstance(units, list):
            checks.append(
                Check(f"health.{name}", "failed", _failure(snapshot, name) or "unreadable")
            )
            continue
        checks.append(Check(f"health.{name}", "ran"))
        names = [u["unit"] for u in units if isinstance(u, dict) and isinstance(u.get("unit"), str)]
        if names:
            first = names[0]
            command = ["systemctl", *(["--user"] if name == "failed_user" else []), "status", first]
            findings.append(
                _finding(
                    f"health.{name}",
                    f"failed:{scope}",
                    severity,
                    "certain",
                    "Read from systemd.",
                    f"{len(names)} {scope} service{'' if len(names) == 1 else 's'} "
                    f"{'has' if len(names) == 1 else 'have'} failed",
                    "A failed service may or may not matter: often it's something you don't use. "
                    f"Its status says why it stopped. They are: {', '.join(names[:8])}"
                    + (" and more." if len(names) > 8 else "."),
                    *(
                        (Action("status", "See why", tuple(command)),)
                        if _SAFE_UNIT.fullmatch(first)
                        else ()
                    ),
                    external=True,
                )
            )
    if _stdout(snapshot, "df"):
        checks.append(Check("health.disks", "ran"))
        for line in _stdout(snapshot, "df").splitlines()[1:]:
            fields = line.split()
            if len(fields) == 2 and fields[1].endswith("%") and fields[1][:-1].isdecimal():
                used = int(fields[1][:-1])
                if used >= 90:
                    findings.append(
                        _finding(
                            "health.disk_full",
                            f"disk:{fields[0]}",
                            "high" if used >= 97 else "medium",
                            "certain",
                            "Read from df.",
                            f"{fields[0]} is {used}% full",
                            "A full disk makes programs fail in strange ways. See what's using "
                            "the space before deleting anything.",
                            external=True,
                        )
                    )
    else:
        checks.append(Check("health.disks", "failed", _failure(snapshot, "df") or "empty"))
    return findings, checks


def _memory(snapshot: dict, total: int, available: int) -> list[Finding]:
    gib = 1024 * 1024
    share = available / total
    rows: dict[str, int] = {}
    for line in _stdout(snapshot, "memory_by_program").splitlines():
        size, _, name = line.strip().partition(" ")
        if size.isdecimal() and name:
            rows[name.strip()] = rows.get(name.strip(), 0) + int(size)
    top = sorted(rows.items(), key=lambda item: (-item[1], item[0]))[:5]
    listing = ", ".join(f"{name} {size / gib:.1f} GB" for name, size in top)
    used = total - available
    found = [
        _finding(
            "health.memory",
            "memory",
            "high" if share < 0.05 else ("medium" if share < 0.15 else "info"),
            "certain",
            "Read from /proc/meminfo and ps.",
            f"{available / gib:.1f} GB of memory is free to use, out of {total / gib:.1f} GB",
            f"In use by programs: about {used / gib:.1f} GB. Biggest: {listing}. "
            "Programs sharing memory count more than once in those figures. Memory that looks used "
            "but is only cache is given back when needed, so the free figure is the one to watch.",
            evidence=(
                Evidence("meminfo", "metric", "available_kib", available, "KiB"),
                Evidence("meminfo", "metric", "total_kib", total, "KiB"),
            ),
            external=True,
            lessons=("memory",),
        )
    ]
    pressure = _pressure(snapshot["files"].get("pressure_memory", ""), "full")
    if pressure >= 5:
        found.append(
            _finding(
                "health.memory_pressure",
                "pressure:memory",
                "high" if pressure >= 20 else "medium",
                "certain",
                "Measured by the kernel, averaged over the last minute.",
                f"Short of memory right now: everything stalled {pressure:.0f}% of the time",
                "Close something large, or look at what's biggest above.",
                lessons=("pressure",),
            )
        )
    log = _stdout(snapshot, "oom")
    whole = len(re.findall(r"^Out of memory: Killed process", log, re.M))
    capped = len(re.findall(r"^Memory cgroup out of memory: Killed process", log, re.M))
    if whole:
        found.append(
            _finding(
                "health.oom_system",
                "oom:system",
                "high",
                "certain",
                "Read from the kernel log for this boot.",
                f"The whole machine ran out of memory {whole} time{'s' if whole != 1 else ''} "
                "this boot",
                "The kernel killed a program to keep running. See which: journalctl -k -b -g "
                "'Out of memory'",
            )
        )
    if capped:
        found.append(
            _finding(
                "health.oom_limited",
                "oom:limited",
                "info",
                "certain",
                "Read from the kernel log for this boot.",
                f"{capped} program{'s' if capped != 1 else ''} hit a memory limit set on "
                f"{'them' if capped != 1 else 'it'} this boot",
                "This isn't your machine running out. Something set a limit on that one program, "
                "like a sandbox or a container, and it went over.",
            )
        )
    return found


JOURNAL_LARGE_BYTES = 1024**3
KEEP_KERNELS = 3
_SIZE = re.compile(r"take up ([0-9.]+)\s*([KMGT]?)i?B?\b")
_POWERS = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}


def improve(snapshot: dict) -> tuple[list[Finding], list[Check]]:
    """Worth doing, because something was measured. No generic list of tweaks."""
    findings, checks = [], []
    size = _SIZE.search(_stdout(snapshot, "journal_size"))
    if size:
        checks.append(Check("improve.journal", "ran"))
        amount = float(size[1]) * _POWERS[size[2]]
        if amount >= JOURNAL_LARGE_BYTES:
            findings.append(
                _finding(
                    "improve.journal_large",
                    "journal",
                    "low",
                    "certain",
                    "Read from journalctl.",
                    f"System logs are taking up {amount / 1024**3:.1f} GB",
                    "Older logs can usually go, unless you're tracking down a problem. This "
                    "deletes the oldest ones, and they can't be brought back.",
                    Action(
                        "vacuum",
                        "To keep only the newest 500 MB",
                        ("sudo", "journalctl", "--vacuum-size=500M"),
                        "system_change",
                        needs_root=True,
                    ),
                )
            )
    else:
        reason = _failure(snapshot, "journal_size") or "unreadable"
        checks.append(Check("improve.journal", "failed", reason))
    solid = [
        fields[0]
        for fields in map(str.split, _stdout(snapshot, "disk_kinds").splitlines())
        if len(fields) == 3 and fields[1] == "0" and fields[2] == "disk" and "zram" not in fields[0]
    ]
    state = snapshot["sources"]["fstrim"]["stdout"].strip()
    if solid and state in ("enabled", "enabled-runtime", "static", "disabled", "masked"):
        checks.append(Check("improve.trim", "ran"))
        if state in ("disabled", "masked"):
            findings.append(
                _finding(
                    "improve.trim_off",
                    "fstrim",
                    "low",
                    "certain",
                    "Read from lsblk and systemd.",
                    "Weekly SSD trimming is off",
                    "Trimming tells an SSD which space is free, which keeps it fast. It's safe, "
                    "and usually on by default.",
                    Action(
                        "enable",
                        "To turn it on",
                        ("sudo", "systemctl", "enable", "--now", "fstrim.timer"),
                        "system_change",
                        needs_root=True,
                        undo=("sudo", "systemctl", "disable", "--now", "fstrim.timer"),
                    ),
                )
            )
    else:
        checks.append(Check("improve.trim", "unsupported", "no_ssd_or_unknown"))
    kernels = len(_kernels(snapshot))
    if kernels > KEEP_KERNELS:
        findings.append(
            _finding(
                "improve.old_kernels",
                "kernels",
                "info",
                "certain",
                "Read from dpkg-query." if _is_apt(snapshot) else "Read from rpm.",
                f"{kernels} kernels are installed",
                "Each takes space. Your system normally removes old ones by itself, so more than "
                "three can mean something is keeping them.",
            )
        )
    return findings, checks


CHECKERS = {
    "activity": attempts.findings,
    "ssh": ssh,
    "accounts": accounts,
    "network": network,
    "ports": ports,
    "bluetooth": bluetooth,
    "security": security,
    "updates": updates,
    "recovery": recovery,
    "health": health,
    "improve": improve,
}


def report(snapshot: dict, sections: tuple[str, ...] = (), version: str = "") -> Report:
    """Judge a snapshot. It reads nothing else, not even the clock."""
    findings: list[Finding] = []
    checks: list[Check] = []
    for name in sections or tuple(CHECKERS):
        found, ran = CHECKERS[name](snapshot)
        findings += found
        checks += ran
    bad = any(check.status in ("failed", "skipped") for check in checks)
    sources = tuple(
        {
            "id": name,
            "argv": source.get("argv", []),
            "exit_code": source.get("exit_code"),
            "truncated": bool(source.get("truncated")),
        }
        for name, source in sorted(snapshot["sources"].items())
    )
    return Report(
        "overview",
        ",".join(sections) or "all",
        "partial" if bad else "ok",
        snapshot["host"],
        sources,
        tuple(checks),
        tuple(findings),
        (),
        version,
        str(snapshot.get("collected_at", "")),
        contract.EXIT_OK,
    )


def section_of(rule: str) -> str:
    prefix = rule.split(".", 1)[0]
    return {
        "activity": "activity",
        "ssh": "ssh",
        "accounts": "accounts",
        "net": "network",
        "ports": "ports",
        "bt": "bluetooth",
        "sec": "security",
        "updates": "updates",
        "rec": "recovery",
        "health": "health",
        "improve": "improve",
    }.get(prefix, "health")
