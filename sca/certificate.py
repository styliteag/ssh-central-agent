"""
SSH user certificate from the key server.

The key server signs a short-lived certificate (up to 12 h) for the key the
user logged in to it with; the certificate's principals are the user's
groups there. The generated SSH config uses it via CertificateFile for all
sca hosts. Getting a certificate is optional: any failure only logs, and
logins with plain keys keep working.
"""
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path

from .agent import find_identity_file
from .keymarks import KeyMarks, mark_of
from .logging_utils import Colors, _colorize, log_debug, log_info, log_success, log_warn
from .platform_utils import expand_path

DEFAULT_CERT_FILE = "~/.ssh/scadev-cert.pub"
# Renew when the file is older than this (certificates are valid for 12 h)
RENEW_AFTER_SECONDS = 6 * 3600
_DISABLED = {"", "none", "no", "false", "off"}
_KEY_PREFIXES = ("ssh-", "ecdsa-", "sk-")


def cert_file() -> Path | None:
    """Path of the certificate file, or None when disabled (SCA_CERT_FILE=none)."""
    value = os.environ.get("SCA_CERT_FILE", DEFAULT_CERT_FILE)
    if value.strip().lower() in _DISABLED:
        return None
    return Path(expand_path(value))


def needs_certificate(path: Path) -> bool:
    """True when the certificate is missing or older than RENEW_AFTER_SECONDS."""
    try:
        age = time.time() - path.stat().st_mtime
    except OSError:
        return True
    return age > RENEW_AFTER_SECONDS


def _public_keys(agent_socks: Iterable[str | None], identity_file: str | None) -> list[str]:
    """Public keys of the given agents and identity file, without duplicates."""
    keys: list[str] = []
    for sock in agent_socks:
        if not sock:
            continue
        env = dict(os.environ, SSH_AUTH_SOCK=str(expand_path(sock)))
        try:
            result = subprocess.run(["ssh-add", "-L"], capture_output=True, text=True,
                                    timeout=10, env=env, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        keys.extend(line.strip() for line in result.stdout.splitlines()
                    if line.startswith(_KEY_PREFIXES))
    if identity_file:
        pub = Path(str(expand_path(identity_file)) + ".pub")
        try:
            keys.extend(line.strip() for line in pub.read_text().splitlines()
                        if line.startswith(_KEY_PREFIXES))
        except OSError:
            pass
    unique: list[str] = []
    for key in keys:
        if key not in unique:
            unique.append(key)
    return unique[:32]


def _fingerprints(keys: list[str]) -> set[str]:
    """SHA256 fingerprints of public key lines (ssh-keygen -l); empty if they cannot be read."""
    try:
        out = subprocess.run(["ssh-keygen", "-l", "-f", "-"], input="\n".join(keys) + "\n",
                             capture_output=True, text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {fields[1] for fields in (line.split() for line in out.splitlines())
            if len(fields) > 1 and fields[1].startswith("SHA256:")}


def _certifies_one_of(path: Path, keys: list[str]) -> bool:
    """True if path holds a user certificate for one of the given public keys."""
    try:
        out = subprocess.run(["ssh-keygen", "-L", "-f", str(path)], capture_output=True,
                             text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    is_user_cert = False
    fingerprint = ""
    for line in out.splitlines():
        text = line.strip()
        if text.startswith("Type:"):
            is_user_cert = text.endswith("user certificate")
        elif text.startswith("Public key:"):
            fingerprint = text.split()[-1]
    return is_user_cert and fingerprint.startswith("SHA256:") and fingerprint in _fingerprints(keys)


def _describe(path: Path) -> str:
    """'principal, principal (valid until …)' from ssh-keygen -L, best effort."""
    try:
        out = subprocess.run(["ssh-keygen", "-L", "-f", str(path)], capture_output=True,
                             text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    principals: list[str] = []
    until = ""
    in_principals = False
    for line in out.splitlines():
        text = line.strip()
        if text.startswith("Valid:") and " to " in text:
            until = text.rsplit(" to ", 1)[1]
        if text.startswith("Principals:"):
            in_principals = True
            continue
        if in_principals:
            if ":" in text:  # next section ("Critical Options: …"); principals have no ':'
                in_principals = False
            elif text:
                principals.append(text)
    return f"{', '.join(principals)} (valid until {until})" if principals else ""


def ensure_certificate(ssh_cmd: list[str], agent_socks: Iterable[str | None],
                       identity_file: str | None = None, force: bool = False) -> bool:
    """
    Get a new certificate from the key server when needed.

    Args:
        ssh_cmd: ssh command (without host) that logs in to sca-key, as used for the level query
        agent_socks: agents whose public keys are offered (the key server picks the login key)
        identity_file: identity file whose .pub is offered too (default: find_identity_file())
        force: renew even if the current certificate is recent

    Returns:
        True if a valid recent certificate is present afterwards.
    """
    path = cert_file()
    if path is None:
        log_debug("SSH certificate disabled (SCA_CERT_FILE)")
        return False
    if not force and not needs_certificate(path):
        log_debug(f"SSH certificate {path} is recent, not renewed")
        return True
    if not identity_file:
        # The key server login may use the identity file even when an agent exists
        found = find_identity_file()
        identity_file = str(found) if found else None
    keys = _public_keys(agent_socks, identity_file)
    if not keys:
        log_debug("No public keys found to request an SSH certificate")
        return False
    cmd = list(ssh_cmd) + ["-o", "SetEnv SCA_NOLEVEL=1", "sca-key", "sca-cert"]
    log_debug(f"Requesting SSH certificate with: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, input="\n".join(keys) + "\n", capture_output=True,
                                text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        log_warn(f"Could not get an SSH certificate: {e}")
        return False
    cert = next((line.strip() for line in result.stdout.splitlines()
                 if "-cert-v01@openssh.com " in line), "")
    if result.returncode != 0 or not cert:
        lines = [line for line in result.stderr.strip().splitlines() if line.strip()]
        message = lines[-1] if lines else f"exit code {result.returncode}"
        if "no certificate groups" in message:
            log_info("No SSH certificate: you are in no certificate group on the key server")
        elif "not found" in message:
            log_debug(f"Key server offers no certificates: {message}")
        else:
            log_warn(f"Could not get an SSH certificate: {message}")
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".scadev-cert.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(cert + "\n")
        os.chmod(tmp, 0o600)  # 0644 makes ssh warn when it tries the file as a private key
        # Keep only a user certificate for a key that was offered; anything else the key
        # server sent would at best be useless, and the current certificate stays in place.
        if not _certifies_one_of(Path(tmp), keys):
            Path(tmp).unlink(missing_ok=True)
            log_warn("The key server sent a certificate that is not for one of your keys; ignored")
            return False
        os.replace(tmp, path)
    except OSError as e:
        Path(tmp).unlink(missing_ok=True)
        log_warn(f"Could not write the SSH certificate to {path}: {e}")
        return False
    description = _describe(path)
    log_success(f"Got SSH certificate {path}" + (f" for {description}" if description else ""))
    return True


def _cert_info(path: Path) -> dict[str, str | list[str]]:
    """Fields of ssh-keygen -L: type, key, serial, key_id, valid_from, valid_to, principals, ca."""
    try:
        out = subprocess.run(["ssh-keygen", "-L", "-f", str(path)], capture_output=True,
                             text=True, timeout=10, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    info: dict[str, str | list[str]] = {"principals": []}
    in_principals = False
    for line in out.splitlines():
        text = line.strip()
        if in_principals:
            if ":" in text:
                in_principals = False
            elif text:
                info["principals"].append(text)  # type: ignore[union-attr]
                continue
        if text.startswith("Type:"):
            info["type"] = text.split(":", 1)[1].strip().split()[0]
        elif text.startswith("Public key:"):
            # "RSA-CERT SHA256:…": the certified key, shown without "-CERT"
            info["key"] = text.split(":", 1)[1].strip().replace("-CERT ", " ", 1)
        elif text.startswith("Serial:"):
            info["serial"] = text.split(":", 1)[1].strip()
        elif text.startswith("Key ID:"):
            info["key_id"] = text.split(":", 1)[1].strip().strip('"')
        elif text.startswith("Signing CA:"):
            info["ca"] = text.split(":", 1)[1].strip().split(" (using")[0]
        elif text.startswith("Valid:") and " to " in text:
            span = text.split(":", 1)[1].strip()
            info["valid_from"] = span.split(" to ")[0].removeprefix("from ").strip()
            info["valid_to"] = span.rsplit(" to ", 1)[1].strip()
        elif text.startswith("Principals:"):
            in_principals = True
    real_key = _real_key(path)
    if real_key:
        info["key"] = real_key
    return info


def _real_key(path: Path) -> str:
    """The certified key as ssh-add -l shows it: "4096 SHA256:… comment (RSA)"; "" if unknown."""
    try:
        out = subprocess.run(["ssh-keygen", "-l", "-f", str(path)], capture_output=True,
                             text=True, timeout=10, check=False).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""
    # The certificate file keeps the comment of the key it was made from; drop "-CERT"
    return out.splitlines()[0].replace("-CERT)", ")") if out else ""


def show_certificate(marks: KeyMarks | None = None) -> None:
    """Print a prominent summary of the current SSH certificate (or that there is none).

    marks (from keymarks.key_marks) adds the sign mark of the certificate: R1s, L2s, ...
    """
    path = cert_file()
    if path is None:
        return
    head = _colorize("SSH certificate", Colors.BOLD)
    if not path.exists():
        log_warn(f"{head}: none ({path}) - jump hosts that need certificates will refuse you")
        return
    info = _cert_info(path)
    if not info.get("valid_to"):
        log_warn(f"{head}: {path} is not readable as a certificate")
        return
    try:
        end = time.mktime(time.strptime(str(info["valid_to"]), "%Y-%m-%dT%H:%M:%S"))
        left = end - time.time()
    except ValueError:
        left = 0.0
    if left <= 0:
        state = _colorize("EXPIRED", Colors.RED, bold=True)
    else:
        hours, minutes = int(left // 3600), int(left % 3600 // 60)
        color = Colors.GREEN if left > 3600 else Colors.YELLOW
        state = _colorize(f"valid for {hours}h {minutes:02d}m", color, bold=True)
    principals = ", ".join(info.get("principals", [])) or "-"  # type: ignore[arg-type]
    key = str(info.get("key", "?"))
    mark = mark_of(marks, key)
    if mark:
        mark += "s"  # what a signature for this certificate shows
        key = f"{_colorize(mark, Colors.BLUE, bold=True)}  {key}"
    print(f"{_colorize('┌', Colors.CYAN)} {head}  {state}", file=sys.stderr, flush=True)
    print(f"{_colorize('│', Colors.CYAN)}   principals  {_colorize(principals, Colors.CYAN, bold=True)}", file=sys.stderr, flush=True)
    print(f"{_colorize('│', Colors.CYAN)}   valid       {info.get('valid_from', '?')} -> {info['valid_to']}", file=sys.stderr, flush=True)
    print(f"{_colorize('│', Colors.CYAN)}   key         {key}", file=sys.stderr, flush=True)
    print(f"{_colorize('│', Colors.CYAN)}   serial      {info.get('serial', '?')}", file=sys.stderr, flush=True)
    print(f"{_colorize('│', Colors.CYAN)}   key ID      {info.get('key_id', '?')}", file=sys.stderr, flush=True)
    print(f"{_colorize('│', Colors.CYAN)}   signed by   CA {info.get('ca', '?')}", file=sys.stderr, flush=True)
    print(f"{_colorize('└', Colors.CYAN)}   file        {path}", file=sys.stderr, flush=True)
