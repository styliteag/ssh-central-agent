"""
Multiplexer setup: Python (sshagentmux.py) implementation.
"""
import contextlib
import logging
import multiprocessing
import os
import signal
import sys
from multiprocessing.connection import Connection
from typing import Dict, Iterator, Optional

from . import agentmux
from .certificate import cert_file
from .logging_utils import (
    log_info, log_warn, log_debug, log_success
)
from .socket_utils import wait_for_socket


def _run_detached_mux(
    ready_pipeout: Connection,
    watch_pid: int,
    primary_sock: str,
    alternate_sock: str,
    log_level: int,
    log_signs: bool = False,
    sign_marks: tuple[str, ...] = (),
    cert_file: Optional[str] = None
) -> None:
    """
    Entry point of the multiplexer child process.

    The multiplexer outlives the sca process that started it, so it leaves
    that process's session first: a closed terminal or a Ctrl-C there must not
    stop it.
    """
    if hasattr(os, "setsid"):
        try:
            os.setsid()
        except OSError:
            pass

    agentmux.run_agentmux(ready_pipeout, watch_pid, primary_sock, alternate_sock, log_level,
                          log_signs=log_signs, sign_marks=sign_marks, cert_file=cert_file)


@contextlib.contextmanager
def _detached_stdio(silence_stderr: bool) -> Iterator[None]:
    """
    Point stdin and stdout (optionally stderr) at /dev/null while children start.

    Child processes inherit these descriptors and keep them for life. That
    includes multiprocessing's resource tracker, which lives as long as the
    multiplexer: left on our stdout it keeps the pipe of "eval $(sca -e)"
    open and the calling shell waits forever.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    devnull = os.open(os.devnull, os.O_RDWR)
    saved = []
    try:
        for fd in [0, 1] + ([2] if silence_stderr else []):
            try:
                saved.append((fd, os.dup(fd)))
            except OSError:
                continue  # descriptor is closed, nothing to protect
            os.dup2(devnull, fd)
        yield
    finally:
        for fd, copy in saved:
            os.dup2(copy, fd)
            os.close(copy)
        os.close(devnull)


def setup_python_multiplexer(
    playbook_dir: str,
    sca_ssh_auth_sock: str,
    org_ssh_auth_sock: str,
    reverse: bool = False,
    watch_pid: Optional[int] = None
) -> Dict[str, str]:
    """
    Setup Python multiplexer (sshagentmux.py).

    Args:
        playbook_dir: Directory containing sshagentmux.py
        sca_ssh_auth_sock: Remote agent socket
        org_ssh_auth_sock: Local/temporary agent socket
        reverse: Whether to reverse agent order
        watch_pid: Process the multiplexer lives with (the SSH agent forwarder);
                   it exits when that process is gone. Default: this process

    Returns:
        Dictionary with 'socket' and 'pid' keys
    """
    log_info("Starting Python multiplexer (embedded agentmux)...")

    # The Python multiplexer uses SSH_AUTH_SOCK as the primary agent and --socket as the alternate
    # We set SSH_AUTH_SOCK to the remote agent, and pass the local/temporary agent as --socket
    # Remote agent first (primary), local/temporary agent second
    primary_sock = sca_ssh_auth_sock
    alternate_sock = org_ssh_auth_sock

    # Expand socket paths to absolute paths (sshagentmux.py needs absolute paths)
    from .platform_utils import expand_path
    from .socket_utils import verify_socket_working

    # -w without --verbose: every sign shows R1, L1, ... between the dots
    sign_marks = ("R", "L")
    if reverse:
        # The primary agent must answer, so only a working local agent can lead
        if verify_socket_working(org_ssh_auth_sock):
            log_info("Reversing the order of the agents")
            primary_sock, alternate_sock = org_ssh_auth_sock, sca_ssh_auth_sock
            sign_marks = ("L", "R")
        else:
            log_warn("Cannot reverse the order of the agents: no working local agent")
    expanded_primary = str(expand_path(primary_sock))
    expanded_alternate = str(expand_path(alternate_sock))

    # Validate sockets before calling sshagentmux.py
    if not verify_socket_working(expanded_primary):
        raise RuntimeError(f"Primary socket is not working: {expanded_primary}")

    if not verify_socket_working(expanded_alternate):
        log_warn(f"Alternate socket is not working: {expanded_alternate}")
        log_warn("sshagentmux.py may fail or hang. Continuing anyway...")

    # Start the handler in a forked process (embedded module)
    log_debug(f"Primary socket: {expanded_primary}")
    log_debug(f"Alternate socket: {expanded_alternate}")

    # Configure sshagentmux logging in child process
    log_level = logging.DEBUG if os.environ.get("DEBUG") == "1" else logging.INFO
    # --verbose: log every sign request (which key, from which agent)
    log_signs = os.environ.get("VERBOSE") == "1"
    if log_signs or os.environ.get("WAIT") != "1":
        sign_marks = ()

    # Start the handler in a child process and wait for the socket path
    ready_pipein, ready_pipeout = multiprocessing.Pipe()
    if not watch_pid:
        watch_pid = os.getpid()
    log_debug(f"Multiplexer lives as long as PID {watch_pid}")

    # The mux offers the SSH certificate with its key, also to a forwarded agent (ssh -A)
    cert = cert_file()
    cert_path = str(cert) if cert else None

    mux_process = multiprocessing.Process(
        target=_run_detached_mux,
        args=(ready_pipeout, watch_pid, expanded_primary, expanded_alternate, log_level, log_signs,
              sign_marks, cert_path),
        daemon=True
    )
    # In -e mode the calling shell is not the place for the multiplexer log
    quiet = (os.environ.get("SHELL_MODE") == "1" and os.environ.get("DEBUG") != "1"
             and not log_signs)
    # The child inherits "ignore SIGINT": a Ctrl-C in the terminal while it
    # still starts up (before it leaves our session) would otherwise end it
    # with a KeyboardInterrupt traceback.
    previous_sigint = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        with _detached_stdio(silence_stderr=quiet):
            mux_process.start()
    finally:
        signal.signal(signal.SIGINT, previous_sigint)
    ready_pipeout.close()

    timeout_seconds = 5
    if not ready_pipein.poll(timeout_seconds):
        mux_process.terminate()
        raise RuntimeError("Multiplexer did not report socket path in time")

    omux_socket = ready_pipein.recv()
    ready_pipein.close()

    if not omux_socket:
        mux_process.terminate()
        raise RuntimeError("Failed to get multiplexer socket")

    # Wait for socket to be ready
    if not wait_for_socket(omux_socket, max_iterations=10, delay=0.1):
        mux_process.terminate()
        raise RuntimeError(f"Multiplexer socket not ready: {omux_socket}")

    omux_pid = mux_process.pid
    os.environ["OMUX_SSH_AUTH_SOCK"] = omux_socket
    os.environ["OMUX_SSH_AGENT_PID"] = str(omux_pid or "")

    log_success(f"Started SSH agent multiplexer as PID {omux_pid}")

    return {
        "socket": omux_socket,
        "pid": omux_pid
    }
