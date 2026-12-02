"""Static audit of an ``sshd_config`` file (read-only, offline)."""
import hashlib
from pathlib import Path


def parse_sshd(text):
    """sshd uses the FIRST value for most keywords and ignores keywords inside Match blocks here."""
    settings = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        key = parts[0].lower()
        if key == "match":
            break
        if len(parts) == 2 and key not in settings:
            settings[key] = parts[1].strip().strip('"')
    return settings


def scan_sshd(path):
    path = Path(path)
    settings = parse_sshd(path.read_text(encoding="utf-8", errors="replace"))
    host = path.name
    findings = []

    def add(severity, title, detail, fix, attack):
        key = f"{title}|{path}".encode()
        findings.append({"id": "HOST-" + hashlib.sha1(key).hexdigest()[:8], "source": "sshd_config",
                         "severity": severity, "title": title, "resource": host, "region": "",
                         "detail": detail, "remediation": fix, "owner": "System owner", "attack": attack})

    def value(key, default=""):
        return settings.get(key, default).lower()

    if value("permitemptypasswords") == "yes":
        add("critical", "SSH allows empty passwords", "PermitEmptyPasswords yes.", "Set PermitEmptyPasswords no.", "T1078")
    if value("protocol") == "1":
        add("critical", "SSH protocol 1 enabled", "Protocol 1 is obsolete and breakable.", "Remove the Protocol line (v2 only).", "T1040")
    if value("permitrootlogin") in ("yes", "without-password"):
        add("high", "SSH root login allowed", f"PermitRootLogin {settings.get('permitrootlogin')}.",
            "Set PermitRootLogin no and use named accounts with sudo.", "T1078")
    if value("passwordauthentication", "yes") == "yes":
        add("medium", "SSH password authentication enabled",
            "Password logins can be guessed or sprayed." + ("" if "passwordauthentication" in settings else " (OpenSSH default)"),
            "Set PasswordAuthentication no and use keys or certificates.", "T1110")
    if value("pubkeyauthentication") == "no":
        add("medium", "SSH public-key authentication disabled", "PubkeyAuthentication no.",
            "Enable PubkeyAuthentication yes.", "T1078")
    if value("loglevel") in ("quiet", "fatal", "error"):
        add("medium", "SSH logging level too low", f"LogLevel {settings.get('loglevel')} hides login events.",
            "Use LogLevel VERBOSE or INFO.", "T1562")
    tries = settings.get("maxauthtries", "")
    if tries.isdigit() and int(tries) > 6:
        add("low", "SSH MaxAuthTries is high", f"MaxAuthTries {tries}.", "Set MaxAuthTries 3-4.", "T1110")
    if value("x11forwarding") == "yes":
        add("low", "SSH X11 forwarding enabled", "X11Forwarding yes.", "Disable unless required.", "T1021")
    return findings
