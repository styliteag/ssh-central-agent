"""
The connection state of the sca client, named and read-only (sca --status).

sca keeps no state file. What it does on the next run follows from what it
finds: which agent sockets answer and whether the forwarder to the key
server runs. This module names those cases in one table, so that users,
scripts and the code agree on the words. Nothing here connects to the key
server, kills a process or removes a file.

The bash twin is sca_status() in functions.sh; both print the same JSON.
"""
import json
import os
import time
from pathlib import Path
from typing import Any

from .certificate import _cert_info, cert_file, needs_certificate
from .config import read_patched_level
from .platform_utils import expand_path
from .process import check_ssh_agent_running
from .socket_utils import list_agent_keys
from .state import classify, local_agent_socket, probe_agent

# state: (usable, meaning, what the next sca run does)
STATES: dict[str, tuple[bool, str, str]] = {
    "ready": (True, "the agent socket answers",
              "reuses the connection"),
    "remote-only": (True, "the key server agent answers, the multiplexer socket does not",
                    "reuses the connection and rebuilds the multiplexer if there is a local agent"),
    "stale": (False, "no agent answers, but sockets or a forwarder are left over",
              "stops the leftovers and starts a new connection"),
    "down": (False, "no connection",
             "starts a new connection"),
}


def _socket(path: Path) -> dict[str, Any]:
    present = path.is_symlink() or path.exists()
    keys = list_agent_keys(str(path)) if present else None
    return {"path": str(path), "state": probe_agent(str(path)).value, "present": present,
            "answers": keys is not None, "keys": len(keys.splitlines()) if keys else 0}


def _local_agent(sca_sock: Path, mux_sock: Path) -> dict[str, Any]:
    """The user's own agent: path (None if no socket is set), state and number of keys."""
    sock = local_agent_socket(str(sca_sock), str(mux_sock))
    keys = list_agent_keys(sock) if sock else None
    return {"path": str(expand_path(sock)) if sock else None, "state": probe_agent(sock).value,
            "keys": len(keys.splitlines()) if keys else 0}


def _certificate() -> dict[str, Any]:
    """State of the SSH certificate: disabled, missing, unreadable, expired, renewal-due or valid."""
    path = cert_file()
    if path is None:
        return {"state": "disabled", "file": None, "valid_to": None, "seconds_left": 0, "principals": []}
    info: dict[str, Any] = {"state": "missing", "file": str(path), "valid_to": None, "seconds_left": 0,
                            "principals": []}
    if not path.exists():
        return info
    cert = _cert_info(path)
    valid_to = cert.get("valid_to")
    if not valid_to:
        info["state"] = "unreadable"
        return info
    try:
        left = int(time.mktime(time.strptime(str(valid_to), "%Y-%m-%dT%H:%M:%S")) - time.time())
    except ValueError:
        left = 0
    info.update({"valid_to": valid_to, "seconds_left": max(left, 0), "principals": list(cert.get("principals", []))})
    if left <= 0:
        info["state"] = "expired"
    else:
        info["state"] = "renewal-due" if needs_certificate(path) else "valid"
    return info


def probe(sca_sock: Path, mux_sock: Path, playbook_dir: str) -> dict[str, Any]:
    """Collect the state. Read-only: lists keys on local sockets, looks for the forwarder, reads files."""
    remote = _socket(sca_sock)
    mux = _socket(mux_sock)
    mux["target"] = os.path.realpath(mux_sock) if mux_sock.is_symlink() else None
    forwarder = check_ssh_agent_running()
    state = classify(mux["answers"], remote["answers"], forwarder,
                     leftovers=remote["present"] or mux["present"] or forwarder).value
    usable, meaning, next_run = STATES[state]
    return {
        "state": state,
        "usable": usable,
        "meaning": meaning,
        "next_run": next_run,
        "level": read_patched_level(playbook_dir) if usable else None,
        "keys": mux["keys"] if mux["answers"] else remote["keys"] if usable else 0,
        "mux_socket": mux,
        "remote_socket": remote,
        "local_agent": _local_agent(sca_sock, mux_sock),
        "forwarder_running": forwarder,
        "certificate": _certificate(),
    }


def _certificate_text(cert: dict[str, Any]) -> str | None:
    state = cert["state"]
    if state == "disabled":
        return None
    if state in ("valid", "renewal-due"):
        left = cert["seconds_left"]
        text = f"certificate valid for {left // 3600}h {left % 3600 // 60:02d}m"
        return text + (" (renewal due)" if state == "renewal-due" else "")
    return f"certificate {state}"


def show(as_json: bool = False) -> int:
    """Print the state (stdout). Exit code: 0 usable, 1 not usable."""
    sca_sock = expand_path(os.environ.get("SCA_SSH_AUTH_SOCK", str(Path.home() / ".ssh" / "scadev-agent.sock")))
    mux_sock = expand_path(os.environ.get("MUX_SSH_AUTH_SOCK", str(Path.home() / ".ssh" / "scadev-mux.sock")))
    status = probe(Path(sca_sock), Path(mux_sock), os.environ.get("PLAYBOOK_DIR", "."))
    if as_json:
        print(json.dumps(status, indent=2))
        return 0 if status["usable"] else 1
    parts = [status["meaning"]]
    if status["usable"]:
        if status["level"] is not None:
            parts.append(f"level {status['level']}")
        parts.append(f"{status['keys']} key{'' if status['keys'] == 1 else 's'}")
    cert = _certificate_text(status["certificate"])
    if cert:
        parts.append(cert)
    print(f"{status['state']}: {', '.join(parts)}")
    print(f"next run: {status['next_run']}")
    return 0 if status["usable"] else 1
