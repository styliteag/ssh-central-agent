"""
Installer variables: defaults, localvars.yml overrides and derived facts.

localvars.yml is read with a small YAML subset parser (stdlib only):

    key: value            scalar (plain, 'single' or "double" quoted)
    key: [a, b]           flow list of scalars
    key:                  block list of scalars
      - a
      - b

Comments (#) and blank lines are ignored. Anything else is an error naming the
line, so an unsupported construct never gets silently misread.
"""

import re
from pathlib import Path
from typing import Any

# Defaults, overridden by localvars.yml. Keep in sync with playbook.yml vars.
DEFAULTS: dict[str, Any] = {
    "remote_username": "change_in_localvars_yml",
    "my_ssh_key": "~/.ssh/id_unused",
    "sca_key_server_probe_timeout": 1,
    "ssh_config_file": "config",
    "bindir": "/usr/local/bin",
    "bindir_become": False,
    "sca_auth_sock": "~/.ssh/scadev-agent.sock",
    "mux_auth_sock": "~/.ssh/scadev-mux.sock",
    "sca_cert_file": "~/.ssh/scadev-cert.pub",
    "command_sca": "sca",
}

UNUSED_KEY = "~/.ssh/id_unused"

_KEY_RE = re.compile(r"^([A-Za-z_]\w*):(?:\s+(.*))?$")
_ITEM_RE = re.compile(r"^\s*-\s+(.*)$")
_TRUE = {"true", "yes", "on"}
_FALSE = {"false", "no", "off"}


class LocalvarsError(Exception):
    """Raised when localvars.yml uses syntax outside the supported subset."""


def _strip_comment(text: str) -> str:
    if text[:1] in ("'", '"'):
        return text
    return re.split(r"\s+#", text, maxsplit=1)[0].rstrip()


def parse_scalar(text: str) -> Any:
    """Convert one YAML scalar: quoted string, bool, int or plain string."""
    text = _strip_comment(text.strip())
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    lowered = text.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return text


def _parse_value(text: str) -> Any:
    text = _strip_comment(text.strip())
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [parse_scalar(item) for item in inner.split(",")] if inner else []
    return parse_scalar(text)


def parse_localvars(source: str) -> dict[str, Any]:
    """Parse the localvars.yml subset into a dict."""
    result: dict[str, Any] = {}
    list_key = None
    for number, raw in enumerate(source.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        item = _ITEM_RE.match(raw)
        if item and list_key is not None:
            result[list_key].append(parse_scalar(item.group(1)))
            continue
        key = _KEY_RE.match(raw.rstrip())
        if not key:
            raise LocalvarsError(f"line {number}: unsupported syntax: {raw.rstrip()!r}")
        value = key.group(2)
        if value is None or not _strip_comment(value):
            list_key = key.group(1)
            result[list_key] = []
        else:
            list_key = None
            result[key.group(1)] = _parse_value(value)
    return result


def load_vars(repo_dir: Path) -> dict[str, Any]:
    """Defaults overridden by repo_dir/localvars.yml, if present."""
    path = repo_dir / "localvars.yml"
    overrides = parse_localvars(path.read_text()) if path.is_file() else {}
    return {**DEFAULTS, **overrides}


def _check_port(port: Any, entry: str) -> Any:
    """Return port unchanged if it is a TCP port number (1-65535)."""
    text = str(port).strip()
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise LocalvarsError(f"sca_key_server entry {entry!r}: invalid port {text!r} (must be 1-65535)")
    return port


# A key server host ends up in a shell command (the reachability probe in "Match exec") and the
# user name in ssh options and a shell "export" line, so both must have their plain form.
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?|[0-9A-Fa-f:.]{2,45})$")
_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
_NUMBER_RE = re.compile(r"^[0-9]{1,3}(?:\.[0-9]{1,3})?$")


def _check_host(host: str, entry: str) -> str:
    """Return host unchanged if it is a host name or an IP address."""
    if not _HOST_RE.match(host):
        raise LocalvarsError(f"sca_key_server entry {entry!r}: {host!r} is not a host name or IP address")
    return host


def parse_key_servers(value: Any, default_port: Any) -> list[dict[str, Any]]:
    """
    Split sca_key_server (one entry or a list) into host/port dicts.

    Entry forms: host, host:port, [ipv6]:port. Without a port, default_port
    (sca_key_server_port) is used and must then be set.
    """
    entries = [value] if isinstance(value, str) else list(value)
    servers = []
    for entry in entries:
        text = str(entry)
        if (text.startswith("[") and "]:" in text) or text.count(":") == 1:
            host, port = text.rsplit(":", 1)
        elif default_port is None:
            raise LocalvarsError(f"sca_key_server entry {text!r} has no port and sca_key_server_port is not set")
        else:
            host, port = text, default_port
        servers.append({"host": _check_host(host.strip("[]"), text), "port": _check_port(port, text)})
    if not servers:
        raise LocalvarsError("sca_key_server is empty")
    return servers


def derive_facts(variables: dict[str, Any], repo_dir: Path) -> dict[str, Any]:
    """Template context: variables plus the facts the templates rely on."""
    if "sca_key_server" not in variables:
        raise LocalvarsError("sca_key_server is not set in localvars.yml")
    servers = parse_key_servers(variables["sca_key_server"], variables.get("sca_key_server_port"))
    if not _USER_RE.match(str(variables.get("remote_username", ""))):
        raise LocalvarsError(f"remote_username {variables.get('remote_username')!r} is not a login name")
    if not _NUMBER_RE.match(str(variables.get("sca_key_server_probe_timeout", ""))):
        raise LocalvarsError("sca_key_server_probe_timeout must be a number of seconds, "
                             f"got {variables.get('sca_key_server_probe_timeout')!r}")
    return {
        **variables,
        "playbook_dir": str(repo_dir),
        "sca_key_servers": servers,
        "first_key_server": servers[0],
        "single_key_server": len(servers) == 1,
        "multi_key_server": len(servers) > 1,
        "use_my_ssh_key": variables.get("my_ssh_key", UNUSED_KEY) != UNUSED_KEY,
    }
