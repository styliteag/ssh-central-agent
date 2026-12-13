"""
The client's state, named.

sca keeps no state object: what is running is read again on every call from
the socket files and the process table. This module gives those readings
names, so the connection code, `sca --status` (sca/status.py) and AGENTS.md
("State machines") use the same words.

Everything here only reads: no process is started or killed, no file written.
"""
import os
from enum import Enum
from pathlib import Path

from .platform_utils import expand_path, is_named_pipe, is_windows
from .process import check_ssh_agent_running
from .socket_utils import list_agent_keys, ssh_add_list, verify_socket_working


class RunMode(Enum):
    """What a run does once the agent is up."""
    ENV = "env"            # -e: print the environment for eval
    SSH = "ssh"            # a host was given: run ssh
    SUBSHELL = "subshell"  # -s, or no mode at all
    WAIT = "wait"          # -w: monitor the connection


class AgentState(Enum):
    """One agent socket."""
    UNSET = "unset"        # no path known
    MISSING = "missing"    # no file at the path (or a dangling symlink)
    DEAD = "dead"          # a file is there, but no agent answers
    EMPTY = "empty"        # the agent answers and holds no keys
    READY = "ready"        # the agent answers with at least one key


class ChainState(Enum):
    """The agent chain of a running connection."""
    DOWN = "down"                # nothing there: the next run sets up a new connection
    STALE = "stale"              # leftovers (socket files, a forwarder) but nothing usable
    REMOTE_ONLY = "remote-only"  # forwarder and remote agent work, the mux socket does not
    READY = "ready"              # the mux socket answers (multiplexer, or a link to the remote agent)


def run_mode() -> RunMode:
    """
    The mode cli.py chose, read from the environment.

    The order is the precedence when several are set: -e wins over a host,
    a host over --wait. Without any mode sca opens the subshell.
    """
    if os.environ.get("SHELL_MODE") == "1":
        return RunMode.ENV
    if os.environ.get("SSH_MODE") == "1":
        return RunMode.SSH
    if os.environ.get("SUBSHELL_MODE") == "1":
        return RunMode.SUBSHELL
    if os.environ.get("WAIT") == "1":
        return RunMode.WAIT
    return RunMode.SUBSHELL


def probe_agent(socket_path: str | None) -> AgentState:
    """
    Tell apart what verify_socket_working() folds into "not working".

    An empty agent is alive: ssh-add -l exits with 1 for "no identities" and
    with 2 when it cannot reach an agent.
    """
    if not socket_path:
        return AgentState.UNSET
    path = str(expand_path(socket_path))
    if not (is_windows() and is_named_pipe(path)):
        if not Path(path).exists():
            return AgentState.MISSING
        if not is_windows() and not Path(path).is_socket():
            return AgentState.DEAD
    if list_agent_keys(path) is not None:
        return AgentState.READY
    return AgentState.EMPTY if ssh_add_list(path)[0] == 1 else AgentState.DEAD


def classify(mux_answers: bool, remote_answers: bool, forwarder_running: bool, leftovers: bool) -> ChainState:
    """
    Name the state of the agent chain. This is the one place for the rule:
    a working mux socket is enough; the remote agent socket alone counts
    only while its forwarder (an ssh process with " ragent ") runs. Without
    either, socket files or a forwarder that are still there make it stale.

    The bash twin is the same decision in sca_status() in functions.sh.
    """
    if mux_answers:
        return ChainState.READY
    if remote_answers and forwarder_running:
        return ChainState.REMOTE_ONLY
    return ChainState.STALE if leftovers else ChainState.DOWN


def probe_chain(sca_ssh_auth_sock: str, mux_ssh_auth_sock: str) -> ChainState:
    """Read the state of the agent chain from its two sockets and the process table."""
    if verify_socket_working(mux_ssh_auth_sock):
        # Proof enough: no need to look at the rest
        return classify(mux_answers=True, remote_answers=False, forwarder_running=False, leftovers=True)
    remote_answers = verify_socket_working(sca_ssh_auth_sock)
    forwarder = check_ssh_agent_running()
    present = any(path.exists() or path.is_symlink()
                  for path in (expand_path(sca_ssh_auth_sock), expand_path(mux_ssh_auth_sock)))
    return classify(mux_answers=False, remote_answers=remote_answers, forwarder_running=forwarder,
                    leftovers=present or forwarder)


def is_own_socket(sock: str, sca_ssh_auth_sock: str, mux_ssh_auth_sock: str) -> bool:
    """Check if a socket path is one of SCA's own sockets (remote agent or mux)."""
    own = {str(expand_path(sca_ssh_auth_sock)), str(expand_path(mux_ssh_auth_sock))}
    return str(expand_path(sock)) in own


def local_agent_socket(sca_ssh_auth_sock: str, mux_ssh_auth_sock: str) -> str:
    """Return the socket of the user's own agent ("" if there is none).

    Inside a SCA subshell SSH_AUTH_SOCK points at the mux; the shell
    integration keeps the original agent in LOCAL_SSH_AUTH_SOCK.
    """
    sock = os.environ.get("ORG_SSH_AUTH_SOCK", os.environ.get("SSH_AUTH_SOCK", ""))
    if sock and is_own_socket(sock, sca_ssh_auth_sock, mux_ssh_auth_sock):
        local = os.environ.get("LOCAL_SSH_AUTH_SOCK", "")
        if local and not is_own_socket(local, sca_ssh_auth_sock, mux_ssh_auth_sock):
            return local
    return sock
