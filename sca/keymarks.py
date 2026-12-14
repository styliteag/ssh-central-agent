"""
Key marks: R1, L2, ... - the names the multiplexer's wait-mode progress gives the keys.

The multiplexer marks a signature with its agent (R remote, L local) and the
key's place in that agent's key list, plus "s" when it signs for a certificate.
The same marks are worked out here from ssh-add -l of both agents, so the key
listing can show them next to each key.
"""

from .socket_utils import list_agent_keys

KeyMarks = dict[tuple[str, bool], str]


def _parse_line(line: str) -> tuple[str, bool] | None:
    """ssh-add -l line -> (fingerprint, is certificate); None if not a key line."""
    fields = line.split()
    if len(fields) < 2 or not fields[1].startswith("SHA256:"):
        return None
    return fields[1], line.rstrip().endswith("-CERT)")


def key_marks(remote_sock: str | None, local_sock: str | None, reverse: bool = False) -> KeyMarks:
    """(fingerprint, is certificate) -> mark, as the multiplexer numbers the keys.

    A key in both agents gets the mark of the agent the multiplexer asks first
    (remote, or local with --reverse): that agent signs for it.
    """
    agents = [("R", remote_sock), ("L", local_sock)]
    if reverse:
        agents.reverse()
    marks: KeyMarks = {}
    for mark, sock in agents:
        if not sock:
            continue
        for number, line in enumerate((list_agent_keys(sock) or "").splitlines(), 1):
            key = _parse_line(line)
            if key:
                marks.setdefault(key, f"{mark}{number}")
    return marks


def mark_of(marks: KeyMarks | None, line: str) -> str:
    """The mark of the key in an ssh-add -l line; "" if unknown.

    A certificate gets an "s" (signed key): L2s. One that only the multiplexer
    offers carries the mark of the key it certifies.
    """
    key = _parse_line(line)
    if not marks or not key:
        return ""
    mark = marks.get(key) or marks.get((key[0], False), "")
    return f"{mark}s" if mark and key[1] else mark
