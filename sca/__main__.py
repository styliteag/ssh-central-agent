"""
Main entry point for SCA - SSH Central Agent.
"""
import multiprocessing
import os
import resource
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, Dict, Any

from . import cli
from .agent import (
    find_identity_file, setup_temp_agent, cleanup_temp_agent,
    get_key_fingerprint, check_key_in_agent
)
from .connection import (
    determine_security_level, start_remote_agent,
    check_existing_connections, validate_local_agent, key_server_ssh_cmd
)
from .certificate import cert_file, ensure_certificate, needs_certificate, show_certificate
from .multiplexer import setup_python_multiplexer
from .socket_utils import verify_socket_working, resolve_socket_path, list_agent_keys
from .process import kill_if_exists, find_socket_owner_pid, kill_mux_for_socket
from .config import patch_jump_aliases, read_patched_level
from .logging_utils import (
    log_info, log_error, log_success, log_warn, log_debug,
    color_value, color_reset
)
from .platform_utils import expand_path


# Constants
MAX_LEVEL = 99
CHECK_SECONDS = 30
# Wait mode: retry a failed certificate renewal at most this often
CERT_RETRY_SECONDS = 600
# --retry: seconds before the first retry, doubled up to the maximum
RETRY_FIRST_DELAY = 5
RETRY_MAX_DELAY = 60

# Global state
sca_exiting = False
ssh_pid: Optional[int] = None
mux_pid: Optional[int] = None
tail_log_pid: Optional[int] = None
temp_agent_pid: Optional[int] = None
temp_agent_sock: Optional[str] = None
# Track which processes were started by this instance (for cleanup)
_started_ssh_pid: Optional[int] = None
_started_mux_pid: Optional[int] = None
# Expanded remote agent and mux socket paths, for the cleanup after ssh or the subshell
_agent_socks: tuple[str, str] = ("", "")
# Set once the agent is up: from then on a failure is not a setup failure (--retry)
_setup_done = False


class _RestartRequested(Exception):
    """The --wait loop lost the agent and --retry is on: start over in main()."""


def _is_own_socket(sock: str, sca_ssh_auth_sock: str, mux_ssh_auth_sock: str) -> bool:
    """Check if a socket path is one of SCA's own sockets (remote agent or mux)."""
    own = {str(expand_path(sca_ssh_auth_sock)), str(expand_path(mux_ssh_auth_sock))}
    return str(expand_path(sock)) in own


def _local_agent_socket(sca_ssh_auth_sock: str, mux_ssh_auth_sock: str) -> str:
    """Return the socket of the user's own agent ("" if there is none).

    Inside a SCA subshell SSH_AUTH_SOCK points at the mux; the shell
    integration keeps the original agent in LOCAL_SSH_AUTH_SOCK.
    """
    sock = os.environ.get("ORG_SSH_AUTH_SOCK", os.environ.get("SSH_AUTH_SOCK", ""))
    if sock and _is_own_socket(sock, sca_ssh_auth_sock, mux_ssh_auth_sock):
        local = os.environ.get("LOCAL_SSH_AUTH_SOCK", "")
        if local and not _is_own_socket(local, sca_ssh_auth_sock, mux_ssh_auth_sock):
            return local
    return sock


def _start_subshell(
    mux_ssh_auth_sock: str,
    ssh_auth_sock: str,
    org_ssh_auth_sock: Optional[str]
) -> None:
    """Replace this process with the user's shell, on the agent chosen by --key.

    Inside a SCA subshell the shell integration sets SSH_AUTH_SOCK from
    MUX_SSH_AUTH_SOCK, so both carry the chosen socket. Hosts that set
    IdentityAgent in the SSH config (the SCA hosts) keep using the mux.
    """
    key = os.environ.get("KEY")
    if key:
        sock = _select_socket_for_key(
            key, str(expand_path(mux_ssh_auth_sock)), str(expand_path(ssh_auth_sock)), org_ssh_auth_sock
        )
        os.environ["SSH_AUTH_SOCK"] = sock
        os.environ["MUX_SSH_AUTH_SOCK"] = sock
        log_info(f"Starting subshell with the {key} agent: {sock}")
    else:
        log_info("Starting subshell with MUX agent environment")
    shell = os.environ.get("SHELL", "/bin/sh")
    if _stops_agent_on_exit():
        sys.exit(_run_then_stop_agent([shell]))
    os.execv(shell, [shell])


def _log_agent_keys(agent_socket: str) -> None:
    """Log the keys of an agent socket."""
    for line in (list_agent_keys(agent_socket) or "").splitlines():
        log_info(f"{color_value()}{line}{color_reset()}")


def _forwarder_ended() -> bool:
    """Check (and reap) the SSH agent forwarder this process started.

    Reaping matters: the multiplexer watches the forwarder's PID, and a
    defunct child still counts as running.
    """
    global _started_ssh_pid
    if not _started_ssh_pid:
        return False
    try:
        pid, _ = os.waitpid(_started_ssh_pid, os.WNOHANG)
    except ChildProcessError:
        pid = _started_ssh_pid  # already reaped
    if pid == 0:
        return False
    _started_ssh_pid = None
    return True


def _sleep_unless_exiting(seconds: int) -> None:
    """Sleep in short steps: a Ctrl-C or a dead forwarder ends the wait at once."""
    for _ in range(seconds):
        if sca_exiting or _forwarder_ended():
            return
        time.sleep(1)


def _select_socket_for_key(
    key: str,
    expanded_mux_sock: str,
    expanded_ssh_auth_sock: str,
    org_ssh_auth_sock: Optional[str]
) -> str:
    """Select the appropriate socket based on --key option.

    Args:
        key: Key selection mode ("local", "remote", "mux", or default)
        expanded_mux_sock: Expanded path to mux socket
        expanded_ssh_auth_sock: Expanded path to remote agent socket
        org_ssh_auth_sock: Original local agent socket

    Returns:
        Path to selected socket

    Raises:
        SystemExit: If socket selection fails or socket is not working
    """
    if key == "mux":
        return expanded_mux_sock
    elif key == "local":
        if not org_ssh_auth_sock:
            log_error("No local agent available (--key=local requires a local SSH agent)")
            sys.exit(1)

        local_sock = org_ssh_auth_sock
        expanded_remote = expanded_ssh_auth_sock
        expanded_mux = expanded_mux_sock
        expanded_local = str(expand_path(local_sock)) if local_sock else ""

        if expanded_local == expanded_remote or expanded_local == expanded_mux:
            local_sock = os.environ.get("ORG_SSH_AUTH_SOCK") or os.environ.get("SSH_AUTH_SOCK", "")
            if local_sock:
                expanded_local = str(expand_path(local_sock))
                if expanded_local == expanded_remote or expanded_local == expanded_mux:
                    log_error("Cannot determine local agent socket (it appears to be a SCA socket)")
                    sys.exit(1)

        ssh_socket = str(expand_path(local_sock))
        if not verify_socket_working(ssh_socket):
            log_error(f"Local agent socket is not working: {ssh_socket}")
            sys.exit(1)
        return ssh_socket
    elif key == "remote":
        remote_sock = os.environ.get("SCA_SSH_AUTH_SOCK")
        if not remote_sock:
            remote_sock = expanded_ssh_auth_sock

        expanded_remote_param = str(expand_path(remote_sock))
        if expanded_remote_param == expanded_mux_sock:
            remote_sock = str(Path.home() / ".ssh" / "scadev-agent.sock")

        ssh_socket = str(expand_path(remote_sock))
        if not verify_socket_working(ssh_socket):
            log_error(f"Remote agent socket is not working: {ssh_socket}")
            sys.exit(1)
        return ssh_socket
    else:
        # Default: try mux first, fallback to remote
        if verify_socket_working(expanded_mux_sock):
            return expanded_mux_sock
        elif verify_socket_working(expanded_ssh_auth_sock):
            return expanded_ssh_auth_sock
        else:
            return expanded_mux_sock  # Will fail below with better error


def _list_keys_in_agent(agent_socket: str, key_mode: str) -> None:
    """List keys available in the specified agent socket.

    Args:
        agent_socket: Path to the agent socket
        key_mode: Key selection mode (for display purposes)
    """
    log_info(f"Available keys in selected agent ({key_mode if key_mode else 'default'}) at {agent_socket}:")
    keys = list_agent_keys(agent_socket)
    if keys and keys.strip():
        from .logging_utils import Colors, _colorize, _should_use_colors
        for line in keys.splitlines():
            if _should_use_colors():
                colored_line = _colorize(line, Colors.CYAN)
                print(f"  {colored_line}", file=sys.stderr, flush=True)
            else:
                log_info(f"  {line}")
    else:
        log_warn("  No keys found in selected agent")


def _build_ssh_command(
    playbook_dir: str,
    ssh_config_file: str,
    expanded_socket: str,
    ssh_args: Optional[str] = None
) -> list[str]:
    """Build SSH command with proper configuration.

    Args:
        playbook_dir: Directory containing SSH config
        ssh_config_file: Name of SSH config file
        expanded_socket: Expanded path to agent socket
        ssh_args: Additional SSH arguments

    Returns:
        List of SSH command arguments
    """
    # User SSH connections use ~/.ssh/config (which includes config_single, hosts/*, config_match)
    ssh_cmd = ["ssh"]

    # Override IdentityAgent to use the working socket
    if " " in expanded_socket:
        ssh_cmd.extend(["-o", f"IdentityAgent='{expanded_socket}'"])
    else:
        ssh_cmd.extend(["-o", f"IdentityAgent={expanded_socket}"])

    if os.environ.get("DEBUG") == "1":
        ssh_cmd.append("-v")

    if ssh_args:
        ssh_cmd.extend(shlex.split(ssh_args))

    return ssh_cmd


def _create_symlink_if_needed(omux_socket: str, mux_ssh_auth_sock: str) -> None:
    """Create symlink from mux_ssh_auth_sock to omux_socket if needed.

    Args:
        omux_socket: Path to the actual multiplexer socket
        mux_ssh_auth_sock: Path where the symlink should be created
    """
    omux_expanded = expand_path(omux_socket)
    target_expanded = expand_path(mux_ssh_auth_sock)
    if omux_expanded != target_expanded:
        try:
            target_path = Path(target_expanded)
            if target_path.is_symlink():
                current_target = target_path.readlink()
                if str(current_target) == omux_socket:
                    log_debug(f"Symlink already exists and is correct: {target_expanded} -> {omux_socket}")
                else:
                    target_path.unlink()
                    target_path.symlink_to(omux_socket)
                    log_debug(f"Updated symlink: {target_expanded} -> {omux_socket}")
            elif target_path.exists():
                target_path.unlink()
                target_path.symlink_to(omux_socket)
                log_debug(f"Replaced file with symlink: {target_expanded} -> {omux_socket}")
            else:
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.symlink_to(omux_socket)
                log_debug(f"Created symlink: {target_expanded} -> {omux_socket}")
        except OSError as e:
            log_debug(f"Could not create symlink: {e}")


def _stops_agent_on_exit() -> bool:
    """True when this run started the agent and --keep was not given."""
    return os.environ.get("KEEP") != "1" and bool(_started_ssh_pid or _started_mux_pid)


def _silence_stderr() -> None:
    """Point stderr at /dev/null: the terminal is gone and writes would fail."""
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, 2)
    os.close(devnull)


def _stop_started_agent() -> None:
    """Stop the forwarder, multiplexer and temporary agent this run started."""
    sca_sock, mux_sock = _agent_socks
    log_info("Stopping the SSH agent this sca started (--keep leaves it running)")
    if _started_mux_pid:
        # Finds the multiplexer through its socket and removes its temp socket
        kill_mux_for_socket(mux_sock)
    if _started_ssh_pid:
        kill_if_exists(_started_ssh_pid, "SSH agent forwarder")
    if temp_agent_pid:
        cleanup_temp_agent(temp_agent_pid, temp_agent_sock or "")
    for sock, started in ((mux_sock, _started_mux_pid), (sca_sock, _started_ssh_pid)):
        path = Path(sock)
        # is_symlink(): the mux socket is a symlink, dangling by now
        if started and sock and (path.is_symlink() or path.exists()):
            try:
                path.unlink()
            except OSError:
                pass


def _run_then_stop_agent(cmd: list[str], env: Optional[Dict[str, str]] = None) -> int:
    """Run cmd in the foreground, then stop the agent this run started.

    sca waits for cmd instead of exec'ing it, so it can clean up afterwards.
    Ctrl-C and Ctrl-\\ belong to cmd; a hangup (closed terminal) or SIGTERM
    is passed on to it, and the cleanup runs once it has ended.

    Returns:
        cmd's exit code (128 + signal number if a signal ended it)
    """
    hung_up = False
    try:
        proc = subprocess.Popen(cmd, env=env)
    except OSError as e:
        log_error(f"Cannot start {cmd[0]}: {e}")
        returncode = 1
    else:
        def _pass_on(signum: int, frame: Any) -> None:
            nonlocal hung_up
            if signum == signal.SIGHUP:
                hung_up = True
            proc.send_signal(signum)

        # After Popen: the child must not inherit "ignore SIGINT"
        for signum in (signal.SIGINT, signal.SIGQUIT):
            signal.signal(signum, signal.SIG_IGN)
        for signum in (signal.SIGHUP, signal.SIGTERM):
            signal.signal(signum, _pass_on)
        returncode = proc.wait()

    if hung_up:
        _silence_stderr()
    try:
        _stop_started_agent()
    except OSError:
        # The terminal went away during the cleanup: finish it without output
        _silence_stderr()
        _stop_started_agent()
    return 128 - returncode if returncode < 0 else returncode


def _execute_ssh_connection(
    ssh_cmd: list[str],
    expanded_socket: str,
    temp_agent_pid: Optional[int],
    temp_agent_sock: Optional[str]
) -> None:
    """Execute SSH connection with proper environment setup.

    Args:
        ssh_cmd: SSH command arguments
        expanded_socket: Path to agent socket
        temp_agent_pid: Temporary agent PID (for cleanup)
        temp_agent_sock: Temporary agent socket (for cleanup)
    """
    # Verify socket exists and is accessible
    socket_path = Path(expanded_socket)
    if not socket_path.exists():
        log_error(f"Socket does not exist: {expanded_socket}")
        sys.exit(1)

    if not verify_socket_working(expanded_socket):
        log_error(f"Socket is not working: {expanded_socket}")
        sys.exit(1)

    log_info(f"Connecting via SSH config (SSH_AUTH_SOCK={expanded_socket}): ssh {shlex.join(ssh_cmd[3:])}")

    env = os.environ.copy()
    env["SSH_AUTH_SOCK"] = expanded_socket

    if os.environ.get("DEBUG") == "1":
        log_debug(f"Environment SSH_AUTH_SOCK={env.get('SSH_AUTH_SOCK')}")

    if _stops_agent_on_exit():
        sys.exit(_run_then_stop_agent(ssh_cmd, env))

    sys.stderr.flush()
    sys.stdout.flush()

    # Close file descriptors that might interfere
    try:
        maxfd = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
        if maxfd == resource.RLIM_INFINITY:
            maxfd = 1024
        os.closerange(3, maxfd)
    except Exception:
        pass

    # Execute SSH (replaces this process; only a failed exec returns)
    try:
        os.execvpe(ssh_cmd[0], ssh_cmd, env)
    except FileNotFoundError:
        log_error(f"SSH command not found: {ssh_cmd[0]}")
        exit_code = 1
    except Exception as e:
        log_error(f"SSH command failed: {e}")
        exit_code = 1

    # Clean up temporary agent after SSH connection
    if temp_agent_pid:
        log_info("Cleaning up temporary SSH agent after SSH connection")
        cleanup_temp_agent(temp_agent_pid, temp_agent_sock or "")

    sys.exit(exit_code)


def cleanup_handler(signum=None, frame=None):
    """Handle cleanup on exit."""
    global sca_exiting, tail_log_pid, temp_agent_pid, _started_ssh_pid, _started_mux_pid
    sca_exiting = True

    if temp_agent_pid:
        log_info(f"Cleaning up temporary SSH agent (PID {temp_agent_pid})")
        cleanup_temp_agent(temp_agent_pid, temp_agent_sock or "")

    # Only kill processes we started (not ones from other instances)
    if _started_ssh_pid:
        log_info(f"Killing SSH agent forwarder (TCP port forwarding) (PID {_started_ssh_pid})")
        kill_if_exists(_started_ssh_pid, "SSH agent forwarder")

    if _started_mux_pid:
        log_info(f"Killing SSH agent multiplexer (PID {_started_mux_pid})")
        kill_if_exists(_started_mux_pid, "SSH agent multiplexer")

    if tail_log_pid:
        log_info(f"Killing log tail process (PID {tail_log_pid})")
        kill_if_exists(tail_log_pid, "log tail")


def execute_command_or_shell(
    playbook_dir: str,
    ssh_config_file: str,
    ssh_auth_sock: str,
    mux_ssh_auth_sock: str,
    org_ssh_auth_sock: str,
    ssh_args: Optional[str] = None
) -> None:
    """Execute command or start shell based on mode."""
    global temp_agent_pid, temp_agent_sock

    shell_mode = os.environ.get("SHELL_MODE") == "1"
    ssh_mode = os.environ.get("SSH_MODE") == "1"
    subshell_mode = os.environ.get("SUBSHELL_MODE") == "1"
    wait_mode = os.environ.get("WAIT") == "1"
    key = os.environ.get("KEY", "mux")

    if shell_mode:
        # Shell Mode: Output environment variables in ssh-agent format
        env_sock = ssh_auth_sock
        if os.environ.get("KEY"):
            env_sock = _select_socket_for_key(
                key, str(expand_path(mux_ssh_auth_sock)), str(expand_path(ssh_auth_sock)), org_ssh_auth_sock
            )
        # The output is eval'd: the local agent path may contain spaces
        print(f"SSH_AUTH_SOCK={shlex.quote(str(expand_path(env_sock)))}; export SSH_AUTH_SOCK;")
        agent_pid = mux_pid or ssh_pid
        if agent_pid:
            print(f"SSH_AGENT_PID={agent_pid}; export SSH_AGENT_PID;")
            print(f"echo Agent pid {agent_pid};")
        if _started_mux_pid:
            # A normal exit makes multiprocessing terminate the multiplexer this
            # run started; the shell that eval's the output still needs it
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(0)
        sys.exit(0)

    elif ssh_mode:
        # SSH Mode: Direct SSH connection
        expanded_mux_sock = str(expand_path(mux_ssh_auth_sock))
        expanded_ssh_auth_sock = str(expand_path(ssh_auth_sock))

        # Select socket based on --key option
        ssh_socket = _select_socket_for_key(key, expanded_mux_sock, expanded_ssh_auth_sock, org_ssh_auth_sock)

        # Log which agent is being used
        if key == "mux":
            log_info("Using multiplexed agent (--key=mux)")
        elif key == "local":
            log_info(f"Using local agent (--key=local): {ssh_socket}")
        elif key == "remote":
            log_info(f"Using remote agent (--key=remote): {ssh_socket}")
        else:
            if ssh_socket == expanded_mux_sock:
                log_info("Using multiplexed agent (default)")
            else:
                log_info(f"Using remote agent (fallback): {ssh_socket}")

        # Resolve symlink if needed
        if key in ("local", "remote"):
            resolved_socket = ssh_socket
        else:
            resolved_socket = resolve_socket_path(ssh_socket)
            if not verify_socket_working(resolved_socket):
                if ssh_socket == expanded_mux_sock and verify_socket_working(expanded_ssh_auth_sock):
                    resolved_socket = resolve_socket_path(expanded_ssh_auth_sock)
                    ssh_socket = expanded_ssh_auth_sock
                    log_info(f"Multiplexer socket not available, using remote agent: {resolved_socket}")
                else:
                    log_error(f"Socket is not working: {resolved_socket}")
                    sys.exit(1)

        # Show available keys
        agent_socket = str(expand_path(resolved_socket))
        _list_keys_in_agent(agent_socket, key)

        # Debug output
        if os.environ.get("DEBUG") == "1":
            log_debug("Socket details:")
            log_debug(f"  Selected socket: {ssh_socket}")
            if Path(ssh_socket).is_symlink():
                log_debug(f"  Type: symlink -> {resolved_socket}")
            else:
                log_debug("  Type: regular socket")

        # Build and execute SSH command
        expanded_socket = str(expand_path(resolved_socket))
        ssh_cmd = _build_ssh_command(playbook_dir, ssh_config_file, expanded_socket, ssh_args)
        _execute_ssh_connection(ssh_cmd, expanded_socket, temp_agent_pid, temp_agent_sock)

    elif subshell_mode:
        # Subshell Mode: Open a subshell with the MUX agent environment set
        _start_subshell(mux_ssh_auth_sock, ssh_auth_sock, org_ssh_auth_sock)

    elif wait_mode:
        # Wait Mode: Monitor connection and restart if needed
        log_info(f"WAIT in a Loop and check every {CHECK_SECONDS} if the Connection is dead")

        # Expand socket paths before checking
        expanded_mux_sock = str(expand_path(mux_ssh_auth_sock))
        expanded_sca_sock = str(expand_path(ssh_auth_sock))

        # Give sockets a moment to stabilize before first check
        _sleep_unless_exiting(2)
        last_cert_attempt = time.monotonic()

        while True:
            if sca_exiting:
                log_info("Exiting...")
                break

            # Reap a multiplexer that ended with its forwarder (no defunct entries)
            multiprocessing.active_children()

            # Check the appropriate socket (prefer mux, fallback to remote agent)
            socket_to_check = expanded_mux_sock
            if not verify_socket_working(expanded_mux_sock):
                socket_to_check = expanded_sca_sock

            if not verify_socket_working(socket_to_check):
                if sca_exiting:
                    log_info("Exiting due to intentional termination")
                    break
                log_error("Cannot connect to agent!")
                log_info("Restarting...")
                # Restart by re-running main
                os.environ.pop("SCA_SUBSHELL", None)
                os.environ["SSH_AUTH_SOCK"] = org_ssh_auth_sock
                if os.environ.get("RETRY") == "1":
                    # main() loops: no deeper recursion with every restart
                    raise _RestartRequested
                # Re-import and call main
                main()
                sys.exit(255)
            else:
                print(".", end="", file=sys.stderr, flush=True)
                # Renew the SSH certificate (at most one attempt per CERT_RETRY_SECONDS)
                certificate = cert_file()
                if (certificate is not None and needs_certificate(certificate)
                        and time.monotonic() - last_cert_attempt > CERT_RETRY_SECONDS):
                    last_cert_attempt = time.monotonic()
                    print(file=sys.stderr)
                    id_file = find_identity_file()
                    ensure_certificate(
                        key_server_ssh_cmd(playbook_dir, ssh_config_file,
                                           mux_ssh_auth_sock=socket_to_check),
                        [socket_to_check], str(id_file) if id_file else None
                    )

            _sleep_unless_exiting(CHECK_SECONDS)

    else:
        # Default: Start Interactive Subshell
        _start_subshell(mux_ssh_auth_sock, ssh_auth_sock, org_ssh_auth_sock)


def setup_new_connection(
    playbook_dir: str,
    ssh_config_file: str,
    sca_ssh_auth_sock: str,
    mux_ssh_auth_sock: str,
    rusername: str,
    org_ssh_auth_sock: str,
    temp_agent_sock_param: Optional[str],
    temp_agent_pid_param: Optional[int],
    use_identity_file: bool,
    identity_file: Optional[str],
    reverse: bool,
    level: Optional[int]
) -> Dict[str, Any]:
    """Setup a new connection."""
    global ssh_pid, mux_pid, temp_agent_sock, temp_agent_pid, _started_ssh_pid, _started_mux_pid

    # Use parameter values, update globals
    temp_agent_sock = temp_agent_sock_param
    temp_agent_pid = temp_agent_pid_param

    log_info("No working agent found: Starting new connection")

    # Remove old sockets (expand paths first)
    for sock in [sca_ssh_auth_sock, mux_ssh_auth_sock]:
        sock_path = Path(expand_path(sock))
        if sock_path.exists():
            try:
                log_debug(f"Removing old socket: {sock_path}")
                sock_path.unlink()
            except OSError as e:
                log_debug(f"Error removing socket {sock_path}: {e}")

    # Determine security level
    try:
        my_level = determine_security_level(
            playbook_dir, ssh_config_file,
            mux_ssh_auth_sock=mux_ssh_auth_sock,
            temp_agent_sock=temp_agent_sock,
            use_identity_file=use_identity_file,
            identity_file=identity_file
        )
    except Exception as e:
        log_error(f"Failed to determine security level: {e}")
        sys.exit(1)

    log_info(f"You are a Level {my_level} user")

    # Handle level override
    if level is not None and level != MAX_LEVEL and level < my_level:
        log_warn(f"LOWER level to {level}")
        my_level = level

    # Start remote agent
    try:
        ssh_pid = start_remote_agent(
            my_level,
            playbook_dir,
            ssh_config_file,
            sca_ssh_auth_sock,
            rusername,
            temp_agent_sock=temp_agent_sock,
            use_identity_file=use_identity_file,
            identity_file=identity_file,
            max_level=MAX_LEVEL
        )
        _started_ssh_pid = ssh_pid  # Track that we started this process
    except Exception as e:
        log_error(f"Failed to start remote agent: {e}")
        sys.exit(1)

    # Patch SSH config
    patch_jump_aliases(playbook_dir, ssh_config_file, my_level)

    log_success(f"Successfully started a remote agent at {sca_ssh_auth_sock}")

    # SSH certificate for the login key (optional; failures only log)
    ensure_certificate(
        key_server_ssh_cmd(playbook_dir, ssh_config_file, temp_agent_sock=temp_agent_sock,
                           use_identity_file=use_identity_file, identity_file=identity_file),
        [temp_agent_sock, org_ssh_auth_sock], identity_file
    )

    # Determine local agent socket for multiplexing
    local_agent_sock = None
    if temp_agent_sock and verify_socket_working(temp_agent_sock):
        local_agent_sock = temp_agent_sock
        log_info("Will multiplex temporary agent (local key) with remote agent")
    elif org_ssh_auth_sock and verify_socket_working(org_ssh_auth_sock):
        local_agent_sock = org_ssh_auth_sock
        log_info("Will multiplex local agent with remote agent")
    else:
        log_info("No local agent, will use remote agent only")

    # Setup multiplexer
    omux_socket = None
    omux_pid = None

    # Expand socket path before checking
    expanded_sca_sock = str(expand_path(sca_ssh_auth_sock))

    if verify_socket_working(expanded_sca_sock):
        if local_agent_sock:
            log_info("Muxing the agents to one")
            try:
                mux_result = setup_python_multiplexer(
                    playbook_dir,
                    expanded_sca_sock,
                    local_agent_sock,
                    reverse=reverse,
                    watch_pid=ssh_pid
                )
                omux_socket = mux_result["socket"]
                omux_pid = mux_result["pid"]
            except Exception as e:
                log_error(f"Failed to setup Python multiplexer: {e}")
                sys.exit(1)

            mux_pid = omux_pid
            _started_mux_pid = omux_pid  # Track that we started this process
        else:
            # Nothing to multiplex (the multiplexer needs two agents):
            # the mux socket path points straight at the remote agent
            omux_socket = expanded_sca_sock

        # Create symlink if needed
        _create_symlink_if_needed(omux_socket, mux_ssh_auth_sock)

        os.environ["ORG_MUX_SSH_AUTH_SOCK"] = omux_socket
        # Use expanded path for environment variable
        expanded_mux_sock = str(expand_path(mux_ssh_auth_sock))
        os.environ["SSH_AUTH_SOCK"] = expanded_mux_sock

        log_info(f"Verifying with: 'SSH_AUTH_SOCK={expanded_mux_sock} ssh-add -l'")
        log_success("You can now use this key (even not in this SUBSHELL, thanks to .ssh/config magic)")
        _log_agent_keys(expanded_mux_sock)
        show_certificate()
    else:
        log_error(f"Remote agent socket not available: {expanded_sca_sock}")
        log_debug(f"Socket exists: {Path(expanded_sca_sock).exists()}")
        sys.exit(1)

    return {
        "my_level": my_level,
        "ssh_pid": ssh_pid,
        "mux_pid": mux_pid,
        "started_ssh_pid": _started_ssh_pid,
        "started_mux_pid": _started_mux_pid,
        "ssh_auth_sock": mux_ssh_auth_sock
    }


def use_existing_connection(
    playbook_dir: str,
    ssh_config_file: str,
    sca_ssh_auth_sock: str,
    mux_ssh_auth_sock: str,
    org_ssh_auth_sock: str,
    rusername: str,
    reverse: bool,
    level: Optional[int]
) -> Dict[str, Any]:
    """Use an existing connection."""
    global temp_agent_pid, temp_agent_sock, ssh_pid, mux_pid, _started_ssh_pid, _started_mux_pid

    # Check if we need a temporary agent
    has_local_agent = False
    if org_ssh_auth_sock and verify_socket_working(org_ssh_auth_sock):
        has_local_agent = True
    elif os.environ.get("SSH_AUTH_SOCK") and verify_socket_working(os.environ["SSH_AUTH_SOCK"]):
        current_sock = os.environ["SSH_AUTH_SOCK"]
        if not _is_own_socket(current_sock, sca_ssh_auth_sock, mux_ssh_auth_sock):
            has_local_agent = True

    # The level of a running connection does not change: reuse the one recorded
    # when it was set up instead of logging in to the key server on every call
    my_level = read_patched_level(playbook_dir)

    # A local key is only needed to ask for the level or to build a new multiplexer
    if not has_local_agent and (my_level is None or not verify_socket_working(mux_ssh_auth_sock)):
        # Check if mux socket has local key
        id_file = find_identity_file()
        needs_local_key = True
        if id_file and verify_socket_working(mux_ssh_auth_sock):
            id_fingerprint = get_key_fingerprint(id_file)
            if id_fingerprint and check_key_in_agent(mux_ssh_auth_sock, id_fingerprint):
                needs_local_key = False
                log_info("Mux socket already has local key, no need to create temporary agent")

        if needs_local_key and id_file:
            log_info("Creating temporary SSH agent for local key (needed for connection)...")
            try:
                temp_sock, temp_pid = setup_temp_agent(id_file)
                temp_agent_sock = temp_sock
                temp_agent_pid = temp_pid
                log_info("Temporary SSH agent created")
            except Exception as e:
                log_warn(f"Failed to create temporary agent: {e}")

    # Determine level
    if my_level is not None:
        log_debug(f"Using level {my_level} recorded for the running connection")
    else:
        id_file = find_identity_file()
        try:
            my_level = determine_security_level(
                playbook_dir, ssh_config_file,
                mux_ssh_auth_sock=mux_ssh_auth_sock,
                temp_agent_sock=temp_agent_sock,
                use_identity_file=bool(temp_agent_sock),
                identity_file=str(id_file) if id_file else None
            )
        except Exception as e:
            log_error(f"Failed to determine security level: {e}")
            sys.exit(1)

    # Patch SSH config
    patch_jump_aliases(playbook_dir, ssh_config_file, my_level)

    # Renew the SSH certificate when it is missing or half expired
    certificate = cert_file()
    if certificate is not None and needs_certificate(certificate):
        id_file = find_identity_file()
        ensure_certificate(
            key_server_ssh_cmd(playbook_dir, ssh_config_file,
                               mux_ssh_auth_sock=str(expand_path(mux_ssh_auth_sock)),
                               temp_agent_sock=temp_agent_sock,
                               use_identity_file=bool(temp_agent_sock),
                               identity_file=str(id_file) if id_file else None),
            [temp_agent_sock, org_ssh_auth_sock, str(expand_path(mux_ssh_auth_sock))],
            str(id_file) if id_file else None
        )

    # Handle level override
    if level is not None and level != MAX_LEVEL and level < my_level:
        log_warn(f"LOWER level to {level}")
        my_level = level

    # Setup multiplexer if needed
    # We need mux if we have both a local agent (temp or regular) and remote agent
    local_agent_sock = None
    if temp_agent_sock and verify_socket_working(temp_agent_sock):
        local_agent_sock = temp_agent_sock
    elif has_local_agent:
        # Use the existing local agent
        if org_ssh_auth_sock and verify_socket_working(org_ssh_auth_sock):
            local_agent_sock = org_ssh_auth_sock
        elif os.environ.get("SSH_AUTH_SOCK") and verify_socket_working(os.environ["SSH_AUTH_SOCK"]):
            current_sock = os.environ["SSH_AUTH_SOCK"]
            if not _is_own_socket(current_sock, sca_ssh_auth_sock, mux_ssh_auth_sock):
                local_agent_sock = current_sock

    # Expand socket paths before checking
    expanded_sca_sock = str(expand_path(sca_ssh_auth_sock))
    expanded_mux_sock_check = str(expand_path(mux_ssh_auth_sock))

    # Check if mux socket is already working - if so, reuse it directly
    if verify_socket_working(expanded_mux_sock_check):
        log_info("Reusing existing SSH agent multiplexer (no new process started)")
        needs_mux_setup = False
    elif local_agent_sock and verify_socket_working(expanded_sca_sock):
        # Only create new mux if we have both local and remote agents, and mux doesn't exist/work
        needs_mux_setup = True
    else:
        needs_mux_setup = False

    if needs_mux_setup:
        log_info("Setting up multiplexer for local agent + remote agent")
        org_sock_for_mux = local_agent_sock

        try:
            mux_result = setup_python_multiplexer(
                playbook_dir,
                expanded_sca_sock,
                org_sock_for_mux,
                reverse=reverse,
                watch_pid=find_socket_owner_pid(expanded_sca_sock)
            )
            omux_socket = mux_result["socket"]
            omux_pid = mux_result["pid"]
        except Exception as e:
            log_error(f"Failed to setup Python multiplexer: {e}")
            return {
                "my_level": my_level,
                "ssh_pid": None,
                "mux_pid": None,
                "started_ssh_pid": None,
                "started_mux_pid": None,
                "ssh_auth_sock": sca_ssh_auth_sock
            }

        mux_pid = omux_pid
        _started_mux_pid = omux_pid  # Track that we started this process

        _create_symlink_if_needed(omux_socket, mux_ssh_auth_sock)

        os.environ["ORG_MUX_SSH_AUTH_SOCK"] = omux_socket
        # Use expanded path for environment variable
        expanded_mux_sock = str(expand_path(mux_ssh_auth_sock))
        os.environ["SSH_AUTH_SOCK"] = expanded_mux_sock

    # Use the multiplexed socket if available, otherwise use remote agent
    # Expand paths before checking
    expanded_mux_sock = str(expand_path(mux_ssh_auth_sock))
    expanded_sca_sock = str(expand_path(sca_ssh_auth_sock))

    if verify_socket_working(expanded_mux_sock):
        log_info(f"Using existing multiplexed SSH agent (SSH_AUTH_SOCK={expanded_mux_sock})")
        final_sock = expanded_mux_sock
    elif verify_socket_working(expanded_sca_sock):
        log_info(f"Using existing remote SSH agent (SSH_AUTH_SOCK={expanded_sca_sock})")
        final_sock = expanded_sca_sock
        os.environ["MUX_SSH_AUTH_SOCK"] = expanded_sca_sock
    else:
        log_error("No working agent socket found")
        log_debug(f"Mux socket: {expanded_mux_sock} (exists: {Path(expanded_mux_sock).exists()})")
        log_debug(f"Remote socket: {expanded_sca_sock} (exists: {Path(expanded_sca_sock).exists()})")
        sys.exit(1)

    os.environ["SSH_AUTH_SOCK"] = final_sock

    # Show available keys
    log_info(f"Verifying with: 'SSH_AUTH_SOCK={final_sock} ssh-add -l'")
    _log_agent_keys(final_sock)
    show_certificate()

    # Return None for PIDs since we didn't start them (they're from existing connection)
    return {
        "my_level": my_level,
        "ssh_pid": None,  # We didn't start this, it's from existing connection
        "mux_pid": None if not needs_mux_setup else mux_pid,  # Only set if we created it
        "started_ssh_pid": None,  # We didn't start SSH agent
        "started_mux_pid": _started_mux_pid if needs_mux_setup else None,  # Only if we created mux
        "ssh_auth_sock": final_sock
    }


def _stop_failed_attempt() -> None:
    """Stop what a failed setup started, so the next attempt starts clean."""
    global _started_ssh_pid, _started_mux_pid, temp_agent_pid, temp_agent_sock
    if _started_mux_pid:
        kill_if_exists(_started_mux_pid, "SSH agent multiplexer")
    if _started_ssh_pid:
        kill_if_exists(_started_ssh_pid, "SSH agent forwarder")
    if temp_agent_pid:
        cleanup_temp_agent(temp_agent_pid, temp_agent_sock or "")
    _started_ssh_pid = _started_mux_pid = temp_agent_pid = None
    temp_agent_sock = None


def main() -> None:
    """Main entry point.

    With --retry a failed setup does not end sca: it waits and starts over,
    the wait doubling from RETRY_FIRST_DELAY up to RETRY_MAX_DELAY. Only the
    setup is retried, never the exit code of ssh or the subshell.
    """
    org_env_sock = os.environ.get("SSH_AUTH_SOCK")
    delay = RETRY_FIRST_DELAY
    while True:
        try:
            _main_once()
            return
        except _RestartRequested:
            delay = RETRY_FIRST_DELAY
            continue
        except SystemExit as e:
            retry = os.environ.get("RETRY") == "1" and e.code not in (0, None)
            if not retry or _setup_done or sca_exiting:
                raise
        _stop_failed_attempt()
        if org_env_sock is not None:
            os.environ["SSH_AUTH_SOCK"] = org_env_sock
        log_warn(f"Setup failed, retrying in {delay}s (Ctrl-C stops)")
        _sleep_unless_exiting(delay)
        if sca_exiting:
            sys.exit(130)
        delay = min(delay * 2, RETRY_MAX_DELAY)


def _main_once() -> None:
    """Set up or reuse the agent once, then run the chosen mode."""
    global sca_exiting, ssh_pid, mux_pid, temp_agent_pid, temp_agent_sock, _started_ssh_pid, _started_mux_pid
    global _agent_socks, _setup_done
    _setup_done = False

    # Set up signal handlers
    signal.signal(signal.SIGINT, cleanup_handler)
    signal.signal(signal.SIGTERM, cleanup_handler)

    # Get configuration from environment (set by Ansible-generated script)
    # Resolve playbook_dir to absolute path - if not set, use directory containing this module
    playbook_dir_env = os.environ.get("PLAYBOOK_DIR", "")
    if playbook_dir_env:
        playbook_dir = str(Path(playbook_dir_env).resolve())
    else:
        # Default to directory containing sca package (where sshagentmux.py should be)
        # Try to find it relative to the sca package location
        sca_package_dir = Path(__file__).parent.parent.resolve()
        if (sca_package_dir / "sshagentmux.py").exists():
            playbook_dir = str(sca_package_dir)
        else:
            # Fallback to current directory
            playbook_dir = str(Path.cwd().resolve())

    ssh_config_file = os.environ.get("SSH_CONFIG_FILE", "config")
    sca_ssh_auth_sock = os.environ.get("SCA_SSH_AUTH_SOCK", str(Path.home() / ".ssh" / "scadev-agent.sock"))
    mux_ssh_auth_sock = os.environ.get("MUX_SSH_AUTH_SOCK", str(Path.home() / ".ssh" / "scadev-mux.sock"))
    rusername = os.environ.get("RUSERNAME", "")
    org_ssh_auth_sock = _local_agent_socket(sca_ssh_auth_sock, mux_ssh_auth_sock)

    # Parse CLI arguments first: --help, --list, --find, --add and --kill exit
    # here with their own status and need no remote username
    os.environ.setdefault("PLAYBOOK_DIR", playbook_dir)
    cli.cli_main()

    # If RUSERNAME is not set, try to read from localvars.yml
    if not rusername:
        localvars_path = Path(playbook_dir) / "localvars.yml"
        if localvars_path.exists():
            try:
                with open(localvars_path, 'r') as f:
                    for line in f:
                        if line.strip().startswith("remote_username:"):
                            rusername = line.split(":", 1)[1].strip()
                            break
            except Exception:
                pass

    # Validate rusername
    if not rusername:
        log_error("RUSERNAME not set. Set it in environment or localvars.yml")
        log_error("Example: export RUSERNAME=wb")
        sys.exit(1)

    # Get options from environment (set by CLI)
    reverse = os.environ.get("REVERSE") == "1"
    level_str = os.environ.get("LEVEL")
    level = int(level_str) if level_str else MAX_LEVEL
    ssh_args = os.environ.get("SSH_ARGS", "")

    # Check for existing connections
    conn_status = check_existing_connections(sca_ssh_auth_sock, mux_ssh_auth_sock)
    my_socks_working = conn_status["working"]

    # Setup connection
    temp_agent_sock = None
    temp_agent_pid = None
    if not my_socks_working:
        # Validate local agent. Only a new connection needs it: this may start a
        # temporary agent and ask for the key passphrase
        try:
            agent_info = validate_local_agent(org_ssh_auth_sock)
            temp_agent_sock = agent_info.get("temp_agent_sock")
            temp_agent_pid = agent_info.get("temp_agent_pid")
            use_identity_file = agent_info.get("use_identity_file", False)
            identity_file = agent_info.get("identity_file")
        except RuntimeError as e:
            log_error(str(e))
            sys.exit(1)

        result = setup_new_connection(
            playbook_dir, ssh_config_file,
            sca_ssh_auth_sock, mux_ssh_auth_sock,
            rusername, org_ssh_auth_sock,
            agent_info.get("temp_agent_sock"),
            agent_info.get("temp_agent_pid"),
            use_identity_file, identity_file,
            reverse, level
        )
    else:
        result = use_existing_connection(
            playbook_dir, ssh_config_file,
            sca_ssh_auth_sock, mux_ssh_auth_sock,
            org_ssh_auth_sock, rusername,
            reverse, level
        )

    my_level = result["my_level"]
    ssh_pid = result.get("ssh_pid")
    mux_pid = result.get("mux_pid")
    final_ssh_auth_sock = result["ssh_auth_sock"]

    # Update ownership tracking from result (only if we started the processes)
    started_ssh = result.get("started_ssh_pid")
    started_mux = result.get("started_mux_pid")
    if started_ssh is not None:
        _started_ssh_pid = started_ssh
    if started_mux is not None:
        _started_mux_pid = started_mux

    # Set environment variables (expand ~ so subshells can use them directly)
    os.environ["SCA_SSH_AUTH_SOCK"] = str(expand_path(sca_ssh_auth_sock))
    os.environ["MUX_SSH_AUTH_SOCK"] = str(expand_path(mux_ssh_auth_sock))
    os.environ["SCA_SUBSHELL"] = "SCA-KEY"
    os.environ["SCA_USER"] = rusername
    os.environ["SCA_JUMPHOST"] = f"sca-jump-level{my_level}"
    os.environ["SCA_LEVEL"] = str(my_level)
    _agent_socks = (os.environ["SCA_SSH_AUTH_SOCK"], os.environ["MUX_SSH_AUTH_SOCK"])

    logname = os.environ.get("LOGNAME", os.environ.get("USER", ""))
    log_success(f"Hello {rusername}({logname}) you are level {my_level} and using sca-jump-level{my_level}")

    _setup_done = True
    # Execute command or start shell
    execute_command_or_shell(
        playbook_dir, ssh_config_file,
        final_ssh_auth_sock, mux_ssh_auth_sock,
        org_ssh_auth_sock, ssh_args
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        # Ctrl-C before main() installed its signal handler
        sys.exit(130)
