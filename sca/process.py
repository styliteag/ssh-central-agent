"""
Cross-platform process management utilities (standard library only).
"""
import os
import signal
import socket
import struct
import subprocess
import sys
from typing import Optional

from .logging_utils import log_info, log_debug
from .platform_utils import expand_path, is_windows

# Process name constants
PROC_SSH_RAGENT = " ragent "
PROC_PYTHON_MUX = "sshagentmux.py"


def kill_if_exists(pid: int, name: str) -> None:
    """
    Kill a process if it exists and is running.

    Args:
        pid: Process ID
        name: Process name (for logging)
    """
    if not pid:
        return

    try:
        # Use os.kill (standard library)
        os.kill(pid, signal.SIGTERM)
        log_info(f"Sent SIGTERM to {name} (PID {pid})")
    except ProcessLookupError:
        log_debug(f"Process {name} (PID {pid}) already terminated")
    except PermissionError:
        log_debug(f"Permission denied when trying to kill PID {pid}")
    except Exception as e:
        log_debug(f"Error killing process {pid}: {e}")


def kill_processes(pattern: str, name: str) -> None:
    """
    Kill processes matching a pattern in their command line.

    Args:
        pattern: Pattern to match in process command line
        name: Process name (for logging)
    """
    killed_any = False

    # Use pkill if available (Unix only)
    if not is_windows():
        try:
            result = subprocess.run(
                ["pkill", "-f", pattern],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            if result.returncode == 0:
                log_info(f"Killed {name} processes")
                killed_any = True
        except FileNotFoundError:
            log_debug("pkill not available, cannot kill processes by pattern")

    if not killed_any:
        log_debug(f"No processes found matching pattern: {pattern}")


def kill_process_by_name(process_name: str) -> None:
    """
    Kill processes by exact name.

    Args:
        process_name: Exact process name to kill
    """
    killed_any = False

    # Use pkill -x if available (Unix only)
    if not is_windows():
        try:
            result = subprocess.run(
                ["pkill", "-x", process_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            if result.returncode == 0:
                log_info(f"Killed {process_name} processes")
                killed_any = True
        except FileNotFoundError:
            log_debug("pkill not available, cannot kill processes by name")

    if not killed_any:
        log_debug(f"No processes found with name: {process_name}")


def find_socket_owner_pid(socket_path: str) -> Optional[int]:
    """
    Ask the kernel which process listens on a Unix socket.

    Args:
        socket_path: Path to the socket (symlinks are followed)

    Returns:
        PID of the listening process, or None if unknown
    """
    if not socket_path or is_windows():
        return None

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(str(expand_path(socket_path)))
            if sys.platform == "darwin":
                # SOL_LOCAL / LOCAL_PEERPID from <sys/un.h>, not exported by the socket module
                data = sock.getsockopt(0, 0x002, struct.calcsize("i"))
                pid = struct.unpack("i", data)[0]
            elif sys.platform.startswith("linux"):
                data = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                pid = struct.unpack("3i", data)[0]
            else:
                return None
    except (OSError, struct.error) as e:
        log_debug(f"Cannot determine owner of socket {socket_path}: {e}")
        return None

    return pid if pid > 0 else None


def kill_mux_for_socket(mux_socket: str) -> None:
    """
    Kill the embedded multiplexer that listens on the mux socket.

    The embedded multiplexer is a multiprocessing child: its command line does
    not contain PROC_PYTHON_MUX, so kill_processes() cannot find it.

    Args:
        mux_socket: Path to the mux socket (usually a symlink into a temp dir)
    """
    pid = find_socket_owner_pid(mux_socket)
    if not pid or pid == os.getpid():
        return

    link = expand_path(mux_socket)
    target = link.resolve()
    kill_if_exists(pid, "SSH agent multiplexer")

    # A terminated multiplexer cannot remove its own temp socket
    if target != link and target.name == "ssh_auth.sock":
        try:
            target.unlink()
            target.parent.rmdir()
        except OSError as e:
            log_debug(f"Could not remove multiplexer socket {target}: {e}")


def kill_all_sca_processes(mux_socket: Optional[str] = None) -> None:
    """
    Kill all SCA-related processes.

    Args:
        mux_socket: Path to the mux socket, to also find the embedded multiplexer
    """
    log_info("Killing all SCA-related processes")
    kill_processes(PROC_SSH_RAGENT, "SSH agent forwarder")
    kill_processes(PROC_PYTHON_MUX, "SSH agent multiplexer")
    if mux_socket:
        kill_mux_for_socket(mux_socket)


def check_ssh_agent_running() -> bool:
    """
    Check if SSH process with ragent is still running.

    Returns:
        True if SSH agent forwarder is running
    """
    # Use pgrep if available (Unix only)
    if not is_windows():
        try:
            result = subprocess.run(
                ["pgrep", "-f", PROC_SSH_RAGENT],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            return result.returncode == 0
        except FileNotFoundError:
            log_debug("pgrep not available, cannot check SSH agent")
            return False
    else:
        # On Windows, we can't easily check without external tools
        log_debug("Cannot check SSH agent running status on Windows")
        return False


def verify_remote_agent_working(socket_path: str) -> bool:
    """
    Verify socket exists, is working, and SSH process is running.

    Args:
        socket_path: Path to the socket

    Returns:
        True if socket is working and SSH process is running
    """
    from .socket_utils import verify_socket_working

    return verify_socket_working(socket_path) and check_ssh_agent_running()


def process_exists(pid: int) -> bool:
    """
    Check if a process with the given PID exists.

    Args:
        pid: Process ID

    Returns:
        True if process exists
    """
    if not pid:
        return False

    try:
        # Use os.kill with signal 0 (doesn't kill, just checks)
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, OSError):
        return False
