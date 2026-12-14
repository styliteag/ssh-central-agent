#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# vim: tabstop=4 shiftwidth=4 softtabstop=4
#
# Copyright 2015, IBM
# Copyright 2024, Wim Bonis, Stylite AG
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import argparse
import logging
import logging.handlers
import multiprocessing
import os
import pathlib
import socketserver
import struct
import sys
import tempfile
import atexit
import signal
import hashlib
import re
import socket
import threading
import queue as Queue
import time
import base64
import json
import stat
from collections.abc import Sequence
import shutil

# Windows named pipe support
if sys.platform == "win32":
    try:
        import win32file
        HAS_WIN32 = True
    except ImportError:
        HAS_WIN32 = False
else:
    HAS_WIN32 = False


class _WindowsNamedPipeSocket:
    """Wrapper for Windows named pipes to work like a socket."""
    def __init__(self, handle):
        self.handle = handle
        self._closed = False
    
    def sendall(self, data):
        """Send all data through the named pipe."""
        if self._closed:
            raise socket.error("Pipe is closed")
        try:
            win32file.WriteFile(self.handle, data)
        except Exception as e:
            raise socket.error(f"Write error: {e}")
    
    def recv(self, bufsize):
        """Receive data from the named pipe."""
        if self._closed:
            raise socket.error("Pipe is closed")
        try:
            result, data = win32file.ReadFile(self.handle, bufsize)
            return data
        except Exception as e:
            if "EOF" in str(e) or "broken pipe" in str(e).lower():
                return b""
            raise socket.error(f"Read error: {e}")
    
    def close(self):
        """Close the named pipe."""
        if not self._closed:
            try:
                win32file.CloseHandle(self.handle)
            except Exception:
                pass
            self._closed = True
    
    def __enter__(self):
        return self
    
    def __exit__(self, *args):
        self.close()

LOG = logging.getLogger(__name__)
mypid = 0


def setup_logging(name, level=logging.DEBUG):
    log = logging.getLogger()
    log.setLevel(level)
    # handler = logging.handlers.SysLogHandler(address=address)
    # handler = logging.StreamHandler(sys.stdout)
    handler = logging.FileHandler("/dev/stderr")
    # handler.setLevel(level)

    # Clean format - just the message with minimal prefix
    FORMAT = "SSH: %(message)s"
    formatter = logging.Formatter(fmt=FORMAT)
    handler.setFormatter(formatter)
    log.addHandler(handler)


# SSH agent protocol reply codes used by the multiplexer
AGENT_FAILURE = 5
AGENT_SUCCESS = 6
AGENT_EXTENSION_FAILURE = 28
# Same limit as OpenSSH (AGENT_MAX_LEN); a longer message is a protocol error
AGENT_MAX_MSG_LEN = 256 * 1024
# Most keys one agent may list (the ssh client stops at 2048 as well)
AGENT_MAX_IDENTITIES = 2048
# Extension requests that are passed on to the agents; any other gets SSH_AGENT_FAILURE.
# session-bind is what ssh sends before it asks for a signature; query lists extensions.
ALLOWED_EXTENSIONS = frozenset({"session-bind@openssh.com", "query"})

# Control items for the upstream request queue
_RESET = object()
_STOP = object()


class UpstreamSocketThread(threading.Thread):
    """
    One upstream agent. All clients share one connection to it; this thread
    sends one request at a time and pairs it with its reply.

    The upstream agent may be missing at start or restart at any time. A
    request then gets SSH_AGENT_FAILURE and a later request reconnects, so
    one broken agent never takes the multiplexer down.
    """
    SSH_AGENT_FAILURE = bytearray(struct.pack('> I B', 1, AGENT_FAILURE))
    timeout = 30          # seconds for one request (signing can be slow)
    connect_timeout = 5   # seconds to connect

    def __init__(self, socket_path: str, label: str | None = None,
                 timeout: float | None = None) -> None:
        super(UpstreamSocketThread, self).__init__()
        self._socket_path = socket_path
        self.label = label or socket_path
        self.name = f"upstream-{self.label}"
        if timeout:
            self.timeout = timeout
        self._queue = Queue.Queue()
        self.daemon = True
        self._sock = None
        self.available: bool | None = None  # None: not tried yet
        self.last_error = ""
        try:
            self._reconnect()
        except (OSError, RuntimeError) as e:
            self._mark_down(e)

    def __str__(self) -> str:
        return self._socket_path

    def submit(self, msg: bytes) -> "Queue.Queue":
        """Queue a request; the reply arrives on the returned queue."""
        response_queue = Queue.Queue(1)
        self._queue.put((msg, response_queue))
        return response_queue

    def wait(self, response_queue: "Queue.Queue",
             timeout: float | None = None) -> bytearray:
        """Wait for the reply of submit(); SSH_AGENT_FAILURE after timeout."""
        if timeout is None:
            timeout = self.timeout + self.connect_timeout
        try:
            return response_queue.get(True, timeout)
        except Queue.Empty:
            if self.available is not False:
                LOG.warning("Agent %s did not answer within %.0fs",
                            self.label, timeout)
            return self.SSH_AGENT_FAILURE

    def forward_request(self, msg: bytes,
                        timeout: float | None = None) -> bytearray:
        """
        Called by other threads submitting a request
        """
        return self.wait(self.submit(msg), timeout)

    def reset(self) -> None:
        """Drop the connection; the next request reconnects. Thread-safe."""
        self._queue.put(_RESET)

    def stop(self) -> None:
        """Close the connection and end the thread. Thread-safe."""
        self._queue.put(_STOP)

    def run(self) -> None:
        while True:
            item = self._queue.get()
            if item is _STOP:
                self._close()
                return
            if item is _RESET:
                self._close()
                continue
            request_msg, response_queue = item
            try:
                response = self._exchange(request_msg)
            except Exception as e:  # the thread must never die
                LOG.error("Agent %s: unexpected error: %s", self.label, e)
                self._close()
                response = self.SSH_AGENT_FAILURE
            response_queue.put(response)

    def _exchange(self, request_msg: bytes) -> bytearray:
        # A broken connection (agent restarted) is retried once on a new
        # connection. A timeout is not retried: a hung agent costs one timeout.
        for attempt in (1, 2):
            try:
                if self._sock is None:
                    self._reconnect()
                self._sock.sendall(request_msg)
                response_msg = self._recv_msg()
                if response_msg is None:
                    raise ConnectionError("agent closed the connection")
            except TimeoutError:
                self._close()
                self._mark_down(f"no answer within {self.timeout:.0f}s")
                return self.SSH_AGENT_FAILURE
            except (OSError, RuntimeError, ValueError) as e:
                LOG.debug("upstream agent %s error: %s", self.label, e)
                for chunk in self._hex_dump_chunks(request_msg):
                    LOG.debug("upstream agent request: %s" % chunk)
                self._close()
                if attempt == 2:
                    self._mark_down(e)
                    return self.SSH_AGENT_FAILURE
            else:
                self._mark_up()
                return response_msg
        return self.SSH_AGENT_FAILURE

    def _mark_down(self, error: object) -> None:
        self.last_error = str(error)
        if self.available is not False:
            LOG.warning("Agent %s (%s) unavailable: %s",
                        self.label, self._socket_path, error)
        self.available = False

    def _mark_up(self) -> None:
        if self.available is False:
            LOG.info("Agent %s available again", self.label)
        self.available = True
        self.last_error = ""

    def _close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _hex_dump_chunks(self, msg: bytes):
        for i in range(0, len(msg), 16):
            yield " ".join(f"{c:02x}" for c in msg[i:i + 16])

    def _reconnect(self) -> None:
        self._close()

        if sys.platform == "win32" and (
            self._socket_path.startswith("\\\\.\\pipe\\") or
            self._socket_path.startswith("\\\\")
        ):
            # Windows named pipe - need special handling
            if HAS_WIN32:
                try:
                    # Open the named pipe
                    pipe_name = self._socket_path
                    if pipe_name.startswith("\\\\.\\pipe\\"):
                        pipe_name = pipe_name[9:]  # Remove \\.\pipe\

                    handle = win32file.CreateFile(
                        f"\\\\.\\pipe\\{pipe_name}",
                        win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                        0,
                        None,
                        win32file.OPEN_EXISTING,
                        0,
                        None
                    )
                    self._sock = _WindowsNamedPipeSocket(handle)
                except Exception as e:
                    raise socket.error(f"Failed to connect to Windows named pipe {self._socket_path}: {e}")
            else:
                raise socket.error("Windows named pipe support requires pywin32 (pip install pywin32)")
        else:
            # Unix socket
            if not hasattr(socket, 'AF_UNIX'):
                raise socket.error("Unix sockets not supported on this platform")
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.connect_timeout)
            try:
                sock.connect(self._socket_path)
            except OSError:
                sock.close()
                raise
            sock.settimeout(self.timeout)
            self._sock = sock

    def _recv_msg(self) -> bytearray | None:
        """Read one agent message; None if the agent closed the connection."""
        msg_length = 4
        msg_buffer = bytearray()

        while len(msg_buffer) < msg_length:
            chunk = self._sock.recv(msg_length - len(msg_buffer))
            if not chunk:
                return None
            msg_buffer.extend(chunk)

            if msg_length == 4 and len(msg_buffer) == 4:
                body_length = struct.unpack('> I', msg_buffer)[0]
                if body_length > AGENT_MAX_MSG_LEN:
                    raise ValueError(f"agent message too long ({body_length} bytes)")
                msg_length = 4 + body_length

        return msg_buffer


class BaseAgentRequestHandler(socketserver.BaseRequestHandler):
    SSH2_AGENTC_REQUEST_IDENTITIES = 11
    SSH2_AGENT_IDENTITIES_ANSWER = 12
    SSH2_AGENTC_SIGN_REQUEST = 13
    SSH2_AGENTC_EXTENSION = 27
    PEERCRED_STRUCT = struct.Struct('= I I I')

    def handle(self):
        """
        Handle a single SSH agent session
        """
        raise Exception('Unimplemented')

    def _key_digest(self, key_blob):
        m = hashlib.md5()
        # Ensure key_blob is bytes
        if isinstance(key_blob, str):
            key_blob = key_blob.encode('utf-8')
        m.update(key_blob)

        return ':'.join(re.findall(r'.{1,2}', m.hexdigest(), re.DOTALL))

    def _key_digest_sha256(self, key_blob):
        """Generate SHA256 fingerprint of key blob (more secure than MD5)"""
        m = hashlib.sha256()
        # Ensure key_blob is bytes
        if isinstance(key_blob, str):
            key_blob = key_blob.encode('utf-8')
        m.update(key_blob)
        return 'SHA256:' + base64.b64encode(m.digest()).decode('ascii')

    def _parse_key_blob(self, key_blob):
        """
        Parse SSH key blob to extract key type and parameters
        Returns dict with key information
        """
        if not key_blob or len(key_blob) < 4:
            return {"key_type": "unknown", "key_size": 0, "error": "Invalid key blob"}
        
        # Ensure key_blob is bytes
        if isinstance(key_blob, str):
            key_blob = key_blob.encode('latin1')  # SSH blobs use binary data
        
        try:
            # First 4 bytes are length of key type string
            key_type_len = struct.unpack('>I', key_blob[0:4])[0]
            if len(key_blob) < 4 + key_type_len:
                return {"key_type": "unknown", "key_size": 0, "error": "Truncated key blob"}
            
            # Extract key type string
            key_type = key_blob[4:4+key_type_len].decode('ascii')
            
            key_info = {"key_type": key_type, "key_size": 0}
            
            # Parse key-specific parameters
            if key_type == "ssh-rsa":
                key_info.update(self._parse_rsa_key_blob(key_blob, 4 + key_type_len))
            elif key_type.startswith("ecdsa-sha2-"):
                key_info.update(self._parse_ecdsa_key_blob(key_blob, 4 + key_type_len))
            elif key_type == "ssh-ed25519":
                key_info.update(self._parse_ed25519_key_blob(key_blob, 4 + key_type_len))
            else:
                key_info["key_size"] = len(key_blob) * 8  # Rough estimate
            
            return key_info
            
        except Exception as e:
            return {"key_type": "unknown", "key_size": 0, "error": str(e)}

    def _parse_rsa_key_blob(self, key_blob, offset):
        """Parse RSA key parameters from key blob"""
        try:
            # Skip exponent length and exponent
            if offset + 4 > len(key_blob):
                return {"key_size": 0, "error": "Invalid RSA key blob"}
            
            e_len = struct.unpack('>I', key_blob[offset:offset+4])[0]
            offset += 4 + e_len
            
            # Get modulus length
            if offset + 4 > len(key_blob):
                return {"key_size": 0, "error": "Invalid RSA key blob"}
            
            n_len = struct.unpack('>I', key_blob[offset:offset+4])[0]
            # RSA key size is the modulus length in bits
            key_size = n_len * 8
            
            return {"key_size": key_size}
            
        except Exception as e:
            return {"key_size": 0, "error": str(e)}

    def _parse_ecdsa_key_blob(self, key_blob, offset):
        """Parse ECDSA key parameters from key blob"""
        try:
            # Extract curve name
            if offset + 4 > len(key_blob):
                return {"key_size": 0, "error": "Invalid ECDSA key blob"}
            
            curve_len = struct.unpack('>I', key_blob[offset:offset+4])[0]
            if offset + 4 + curve_len > len(key_blob):
                return {"key_size": 0, "error": "Invalid ECDSA key blob"}
            
            curve_name = key_blob[offset+4:offset+4+curve_len].decode('ascii')
            
            # Map curve names to key sizes
            curve_sizes = {
                "nistp256": 256,
                "nistp384": 384,
                "nistp521": 521
            }
            
            key_size = curve_sizes.get(curve_name, 0)
            return {"key_size": key_size, "curve": curve_name}
            
        except Exception as e:
            return {"key_size": 0, "error": str(e)}

    def _parse_ed25519_key_blob(self, key_blob, offset):
        """Parse Ed25519 key parameters from key blob"""
        # Ed25519 keys are always 256 bits
        return {"key_size": 256}

    def _extract_key_info_simple(self, key_blob, key_comment=None):
        """
        Simple key info extraction that works reliably
        """
        key_info = {"key_type": "unknown", "key_size": 0}
        
        # Simple key type extraction
        try:
            if len(key_blob) >= 4:
                key_type_len = struct.unpack('>I', key_blob[0:4])[0]
                if len(key_blob) >= 4 + key_type_len:
                    key_type = key_blob[4:4+key_type_len].decode('ascii')
                    key_info["key_type"] = key_type
        except Exception:
            pass
        
        # Simple comment parsing
        if key_comment:
            try:
                if isinstance(key_comment, (bytes, bytearray)):
                    comment_str = key_comment.decode('utf-8', errors='ignore')
                else:
                    comment_str = str(key_comment)
                key_info["comment"] = _printable(comment_str)
            except Exception:
                key_info["comment"] = ""
        
        return key_info

    def _extract_key_info(self, key_blob, key_comment=None):
        """
        Extract comprehensive key information including type, size, and fingerprints
        """
        key_info = self._parse_key_blob(key_blob)
        
        # Add fingerprints
        key_info["md5_fingerprint"] = self._key_digest(key_blob)
        key_info["sha256_fingerprint"] = self._key_digest_sha256(key_blob)
        
        # Parse comment if provided
        if key_comment:
            comment_info = self._parse_key_comment(key_comment)
            key_info.update(comment_info)
        
        return key_info

    def _parse_key_comment(self, key_comment):
        """
        Parse key comment to extract username and hostname
        """
        if not key_comment:
            return {"username": None, "hostname": None, "comment": ""}
        
        try:
            comment_str = key_comment.decode('utf-8') if isinstance(key_comment, bytes) else key_comment
        except UnicodeDecodeError:
            comment_str = str(key_comment)
        
        # Look for user@hostname pattern
        if '@' in comment_str:
            parts = comment_str.split('@', 1)
            if len(parts) == 2:
                username = parts[0].strip()
                hostname = parts[1].strip()
                return {"username": username, "hostname": hostname, "comment": comment_str}
        
        # If no @ found, treat entire comment as description
        return {"username": None, "hostname": None, "comment": comment_str}

    def _parse_identities(self, response):
        """
        Parse a SSH2_AGENT_IDENTITIES_ANSWER yielding each identity as a key,
        comment tuple
        """
        r_len, r_type = struct.unpack_from('> I B', response)
        offset = struct.calcsize('> I B')
        if r_type != self.SSH2_AGENT_IDENTITIES_ANSWER:
            return

        id_count = struct.unpack_from('> I', response, offset)[0]
        offset += struct.calcsize('> I')
        if id_count > AGENT_MAX_IDENTITIES:
            raise ValueError("agent lists {} keys".format(id_count))

        # _ssh_string raises ValueError when a length points behind the message
        for i in range(id_count):
            key_blob, offset = _ssh_string(response, offset)
            key_comment, offset = _ssh_string(response, offset)
            yield (key_blob, key_comment)

    def _build_identities_answer(self, identities):
        """
        Build a SSH2_AGENT_IDENTITIES_ANSWER out of a list of key, comment
        tuples
        """
        answer = bytearray(9)
        # Leave length and identity count zero for now
        struct.pack_into('> I B I', answer, 0, 0,
                         self.SSH2_AGENT_IDENTITIES_ANSWER, 0)

        identity_count = 0
        for key_blob, key_comment in identities:
            blob_length = bytearray(4)
            struct.pack_into('> I', blob_length, 0, len(key_blob))

            answer.extend(blob_length)
            answer.extend(key_blob)

            comment_length = bytearray(4)
            struct.pack_into('> I', comment_length, 0, len(key_comment))

            answer.extend(comment_length)
            answer.extend(key_comment)

            identity_count += 1

        answer_length = len(answer) - 4

        # Now we can fill in the response length and identity count
        struct.pack_into('> I', answer, 0, answer_length)
        struct.pack_into('> I', answer, 5, identity_count)

        return answer

    def _each_msg(self):
        """
        Iterate over agent protocol messages
        """
        while True:
            msg_length = 4
            msg_buffer = bytearray()

            while len(msg_buffer) < msg_length:
                recv_len = msg_length - len(msg_buffer)
                chunk = self.request.recv(recv_len)
                if not chunk:
                    return

                msg_buffer.extend(chunk)
                if msg_length == 4 and len(msg_buffer) == 4:
                    body_length = struct.unpack('> I', msg_buffer)[0]
                    if body_length > AGENT_MAX_MSG_LEN:
                        raise ValueError("client message too long ({} bytes)".format(body_length))
                    msg_length = 4 + body_length

            yield msg_buffer

#    def _fetch_process_info(self):
#        """
#        Retrieve the command line of the process
#        """
#        self.process_info = 'pid={}'.format(self.peer_pid)
#        ps_cmd = ['ps', '-o', 'args', '-ww', '-p', '{}'.format(self.peer_pid)]
#        ps_output = subprocess.check_output(ps_cmd)
#        self.process_info = ps_output.split('\n')[1]


def daemonize(target=None, pidfile=None, stdin='/dev/null', stdout='/dev/null',
              stderr='/dev/null', args=(), kwargs={}, envname=''):

    global mypid

    # if pidfile and os.path.exists(pidfile):
    #    raise RuntimeError('Already running')

    # First fork (detaches from parent)
    try:
        r, w = os.pipe()
        # print('grandparent {}'.format(os.getpid()))
        child = os.fork()
        if child > 0:
            os.close(w)
            grandchild_pid = int(os.fdopen(r).readline().strip())
            # print('grand child pid: {}'.format(grandchild_pid))
            mypid = grandchild_pid
            return
    except OSError:
        raise RuntimeError('fork #1 failed.')

    os.chdir('/')
    os.umask(0o077)
    os.setsid()

    # Second fork (relinquish session leadership)
    try:
        # print('parent {}'.format(os.getpid()))
        child = os.fork()
        if child > 0:
            os.close(r)
            # Pass child (grandchild)'s pid to parent.
            os.write(w, '{}\n'.format(child).encode())
            raise SystemExit(0)
    except OSError as e:
        raise RuntimeError('fork #2 failed with error %s' % e)

    # print('child {}'.format(os.getpid()))
    # Flush I/O buffers
    sys.stdout.flush()
    sys.stderr.flush()

    # Replace file descriptors for stdin, stdout, and stderr
    with open(stdin, 'rb', 0) as f:
        os.dup2(f.fileno(), sys.stdin.fileno())
    with open(stdout, 'ab', 0) as f:
        os.dup2(f.fileno(), sys.stdout.fileno())
    if stderr:  # None keeps the stderr we were started with
        with open(stderr, 'ab', 0) as f:
            os.dup2(f.fileno(), sys.stderr.fileno())

    if pidfile:
        # Write the PID file
        with open(pidfile, 'w') as f:
            print(os.getpid(), file=f)

        # Arrange to have the PID file removed on exit/signal
        atexit.register(lambda: os.remove(pidfile))

    # Signal handler for termination (required)
    def sigterm_handler(signo, frame):
        LOG.debug("SIGTERM received, exiting")
        sys.exit(1)

    signal.signal(signal.SIGTERM, sigterm_handler)

    target(*args, **kwargs)


# Public key fields in a certificate blob, between the nonce and the serial
CERT_SUFFIX = "-cert-v01@openssh.com"
# Hybrid post-quantum certificates are named "<key type>-cert" (OpenSSH 10.6)
CERT_SUFFIX_SHORT = "-cert"
CERT_KEY_FIELDS = {
    "ssh-rsa": 2, "ssh-dss": 4, "ssh-ed25519": 1,
    "ecdsa-sha2-nistp256": 2, "ecdsa-sha2-nistp384": 2, "ecdsa-sha2-nistp521": 2,
    "sk-ssh-ed25519@openssh.com": 2, "sk-ecdsa-sha2-nistp256@openssh.com": 3,
    "ssh-mldsa44-ed25519": 1,  # one string: ML-DSA-44 key, then the Ed25519 key
}


def _cert_base_type(name: str) -> str | None:
    """Key type certified by a certificate type name; None if it is no known certificate."""
    for suffix in (CERT_SUFFIX, CERT_SUFFIX_SHORT):
        base = name.removesuffix(suffix)
        if base != name and base in CERT_KEY_FIELDS:
            return base
    return None
SSH_MSG_USERAUTH_REQUEST = 50


def _ssh_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    """Read one SSH string at offset; returns it and the offset behind it."""
    if offset < 0 or offset + 4 > len(buf):
        raise ValueError("truncated")
    end = offset + 4 + struct.unpack_from('> I', buf, offset)[0]
    if end > len(buf):
        raise ValueError("truncated")
    return bytes(buf[offset + 4:end]), end


def _printable(raw: bytes | str, limit: int = 200) -> str:
    """Text from a client for the log: one line, no control characters."""
    text = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


def _certificate_key_id(blob: bytes) -> str:
    """Key ID of an OpenSSH certificate blob, '' when it cannot be read."""
    try:
        key_type, offset = _ssh_string(blob, 0)
        name = key_type.decode('ascii', 'replace')
        base = _cert_base_type(name)
        if base is None:
            return ""
        fields = CERT_KEY_FIELDS[base]
        for _ in range(1 + fields):  # nonce, then the public key
            _, offset = _ssh_string(blob, offset)
        key_id, _ = _ssh_string(blob, offset + 12)  # behind serial and type
    except ValueError:
        return ""
    return _printable(key_id)


def _certificate_parts(blob: bytes) -> tuple[bytes, int, int] | None:
    """
    (plain key blob, valid after, valid before) of an OpenSSH user certificate
    blob; None when it is not one.
    """
    try:
        key_type, offset = _ssh_string(blob, 0)
        name = key_type.decode('ascii', 'replace')
        base = _cert_base_type(name)
        if base is None:
            return None
        fields = CERT_KEY_FIELDS[base]
        _, offset = _ssh_string(blob, offset)  # nonce
        start = offset
        for _ in range(fields):
            _, offset = _ssh_string(blob, offset)
        # The plain key: its type name, then the same fields
        plain = struct.pack('> I', len(base)) + base.encode('ascii') + bytes(blob[start:offset])
        if offset + 12 > len(blob):
            return None
        cert_type = struct.unpack_from('> I', blob, offset + 8)[0]  # behind the serial
        _, offset = _ssh_string(blob, offset + 12)  # key ID
        _, offset = _ssh_string(blob, offset)  # principals
        if offset + 16 > len(blob):
            return None
        valid_after, valid_before = struct.unpack_from('> Q Q', blob, offset)
    except ValueError:
        return None
    if cert_type != 1:  # user certificates only
        return None
    return plain, valid_after, valid_before


def _read_certificates(path: str) -> list[bytes]:
    """Certificate blobs of an OpenSSH public key file, one per line; [] if unreadable."""
    try:
        with open(path, encoding='ascii', errors='replace') as f:
            text = f.read(64 * 1024)
    except OSError:
        return []
    blobs = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 2 or _cert_base_type(fields[0]) is None:
            continue
        try:
            blobs.append(base64.b64decode(fields[1], validate=True))
        except ValueError:
            continue
    return blobs


def _sign_request(key_blob: bytes, data: bytes, flags: int) -> bytes:
    """An SSH2_AGENTC_SIGN_REQUEST message (with its length) for key_blob."""
    body = (struct.pack('> B I', 13, len(key_blob)) + key_blob
            + struct.pack('> I', len(data)) + data + struct.pack('> I', flags))
    return struct.pack('> I', len(body)) + body


def host_key_fingerprint(blob: bytes) -> str:
    """OpenSSH SHA256 fingerprint of a public key blob."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode('ascii').rstrip("=")


class KnownHostNames:
    """
    Host names for host key fingerprints, from known_hosts files (plain host
    names only: hashed entries and @cert-authority/@revoked lines are skipped).
    The files are read again when one of them changes.
    """
    CHECK_EVERY = 10  # seconds between checks for changed files

    def __init__(self, paths: Sequence[str]) -> None:
        self.paths = list(paths)
        self.lock = threading.Lock()
        self.names: dict[str, str] = {}
        self.stamp = None
        self.checked = 0.0

    def _stamp(self):
        stamp = []
        for path in self.paths:
            try:
                st = os.stat(path)
                stamp.append((path, st.st_mtime_ns, st.st_size))
            except OSError:
                stamp.append((path, None, None))
        return stamp

    def _load(self) -> None:
        names: dict[str, str] = {}
        for path in self.paths:
            try:
                with open(path, encoding='utf-8', errors='replace') as f:
                    lines = f.readlines()
            except OSError:
                continue
            for line in lines:
                fields = line.split()
                if len(fields) < 3 or fields[0].startswith(("#", "@", "|")):
                    continue
                try:
                    blob = base64.b64decode(fields[2], validate=True)
                except ValueError:
                    continue
                name = fields[0].split(",")[0]
                m = re.fullmatch(r"\[(.+)\]:(\d+)", name)
                if m:
                    name = f"{m.group(1)}:{m.group(2)}"
                names.setdefault(host_key_fingerprint(blob), _printable(name, 100))
        self.names = names

    def lookup(self, fingerprint: str) -> str:
        """Host name for the fingerprint, '' when no file names it."""
        with self.lock:
            now = time.monotonic()
            if now - self.checked >= self.CHECK_EVERY:
                self.checked = now
                stamp = self._stamp()
                if stamp != self.stamp:
                    self.stamp = stamp
                    self._load()
            return self.names.get(fingerprint, "")


def signs_certificate_login(data: bytes) -> bool:
    """
    True when data is a login (userauth request) with a certificate. ssh signs
    for a CertificateFile certificate with the plain key, so only the data tells.
    """
    try:
        _session_id, offset = _ssh_string(data, 0)
        if data[offset] != SSH_MSG_USERAUTH_REQUEST:
            return False
        _user, offset = _ssh_string(data, offset + 1)
        _service, offset = _ssh_string(data, offset)
        method, offset = _ssh_string(data, offset)
        algorithm, _ = _ssh_string(data, offset + 1)  # behind the signature flag
    except (ValueError, IndexError):
        return False
    return method.startswith(b"publickey") and \
        algorithm.endswith((CERT_SUFFIX.encode(), CERT_SUFFIX_SHORT.encode()))


def describe_sign_data(data: bytes, host_names: "KnownHostNames | None" = None) -> str:
    """
    What a sign request is for, read from the data to be signed: a login
    (user, certificate if one is used, target host key for
    publickey-hostbound-v00 logins, named from host_names) or an ssh-keygen
    signature. Returns '' for anything else.
    """
    if data.startswith(b"SSHSIG"):
        try:
            namespace, _ = _ssh_string(data, 6)
        except ValueError:
            return "signature"
        return 'signature, namespace "{}"'.format(_printable(namespace))
    try:
        _session_id, offset = _ssh_string(data, 0)
        if data[offset] != SSH_MSG_USERAUTH_REQUEST:
            return ""
        user, offset = _ssh_string(data, offset + 1)
        _service, offset = _ssh_string(data, offset)
        method, offset = _ssh_string(data, offset)
        algorithm, offset = _ssh_string(data, offset + 1)  # behind the signature flag
        public_key, offset = _ssh_string(data, offset)
    except (ValueError, IndexError):
        return ""
    if not method.startswith(b"publickey"):
        return ""
    text = "login as {}".format(_printable(user))
    if algorithm.endswith((CERT_SUFFIX.encode(), CERT_SUFFIX_SHORT.encode())):
        key_id = _certificate_key_id(public_key)
        text += ' with certificate "{}"'.format(key_id) if key_id else " with certificate"
    if method == b"publickey-hostbound-v00@openssh.com":
        # OpenSSH 8.9+: the target's host key follows the user's key
        try:
            host_key, _ = _ssh_string(data, offset)
        except ValueError:
            return text
        fingerprint = host_key_fingerprint(host_key)
        name = host_names.lookup(fingerprint) if host_names else ""
        text += f" to host {fingerprint}" + (f" ({name})" if name else "")
    return text


class AgentMultiplexerRequestHandler(BaseAgentRequestHandler):
    """
    Handle a single SSH agent session
    """
    SSH_AGENT_FAILURE = UpstreamSocketThread.SSH_AGENT_FAILURE

    def setup(self) -> None:
        self._identity_map = {}
        self._keys_cache = {}  # Cache key info for sign requests
        self._cert_keys = {}  # certificate blob (hex) -> the plain key blob it certifies
        self.peer_pid = 0
        self.peer = self._peer_description()

    def _peer_ids(self) -> tuple[int, int] | None:
        """(pid, uid) of the connected client where the OS tells us."""
        try:
            so_peercred = getattr(socket, "SO_PEERCRED", None)
            if so_peercred is not None:
                creds = self.request.getsockopt(socket.SOL_SOCKET, so_peercred,
                                                self.PEERCRED_STRUCT.size)
                pid, uid, _gid = self.PEERCRED_STRUCT.unpack(creds)
                return pid, uid
            if sys.platform == "darwin":
                # SOL_LOCAL (0): LOCAL_PEERCRED (1) is a struct xucred
                # (version, uid, groups), LOCAL_PEERPID (2) the pid
                xucred = self.request.getsockopt(0, 0x001, 76)
                _version, uid = struct.unpack_from('= I I', xucred)
                return self.request.getsockopt(0, 0x002), uid
        except (OSError, struct.error, AttributeError):
            pass
        return None

    def _peer_command(self) -> str:
        """Command line of the client process, '' when unknown."""
        if not self.peer_pid:
            return ""
        import subprocess
        try:
            result = subprocess.run(
                ["ps", "-o", "command=", "-p", str(self.peer_pid)],
                capture_output=True, text=True, timeout=2)
        except (OSError, subprocess.SubprocessError):
            return ""
        return _printable(result.stdout.strip(), 400)

    def _peer_description(self) -> str:
        """'user (pid N)' of the connected client where the OS tells us."""
        ids = self._peer_ids()
        if ids is None:
            return ""
        pid, uid = ids
        self.peer_pid = pid
        try:
            import pwd
            user = pwd.getpwuid(uid).pw_name
        except (ImportError, KeyError):
            user = f"uid {uid}"
        return f"{user} (pid {pid})"

    def handle(self) -> None:
        """
        Handle a single SSH agent session
        """
        try:
            for request in self._each_msg():
                self.request.sendall(self._dispatch(request))
        except (TimeoutError, ConnectionError) as e:
            LOG.debug("client %s disconnected: %s", self.peer, e)
        except ValueError as e:
            LOG.warning("Dropping client %s: %s", self.peer or "", e)
        except OSError as e:
            LOG.debug("client %s connection error: %s", self.peer, e)

    def _dispatch(self, request: bytearray) -> bytearray:
        """Answer one request; any error becomes SSH_AGENT_FAILURE."""
        try:
            r_len, r_type = struct.unpack_from('> I B', request)
        except struct.error:
            return self.SSH_AGENT_FAILURE
        LOG.debug(msg=f"request: type:{r_type} len:{r_len}")
        try:
            if r_type == self.SSH2_AGENTC_REQUEST_IDENTITIES:
                LOG.debug(msg="SSH2_AGENTC_REQUEST_IDENTITIES")
                return self._merge_identities(request)
            if r_type == self.SSH2_AGENTC_EXTENSION:
                LOG.debug(msg="SSH2_AGENTC_EXTENSION")
                return self._handle_extension(request)
            if r_type == self.SSH2_AGENTC_SIGN_REQUEST:
                LOG.debug(msg="SSH2_AGENTC_SIGN_REQUEST")
                return self._handle_sign(request)
        except Exception as e:
            LOG.error("SSH_AGENT_ERROR: %s", json.dumps({
                "operation": "request_error",
                "request_type": r_type,
                "error": str(e),
            }, separators=(',', ':')))
            return self.SSH_AGENT_FAILURE
        # Adding, removing and locking keys is not possible through the mux
        LOG.debug(msg=f"Unsupported request type: {r_type}")
        return self.SSH_AGENT_FAILURE

    def _handle_sign(self, request: bytearray) -> bytearray:
        # Format: byte(type) + string(key_blob) + string(data) + uint32(flags)
        # Every length is checked against the message (_ssh_string raises ValueError, which
        # _dispatch answers with SSH_AGENT_FAILURE): the agent must get the request this
        # mux has routed and logged, not one that parses differently there.
        key_blob, offset = _ssh_string(request, 5)  # Skip message length and type
        data, offset = _ssh_string(request, offset)
        if offset + 4 != len(request):
            raise ValueError("sign request: {} bytes after the data, 4 (flags) expected".format(
                len(request) - offset))
        flags = struct.unpack_from('> I', request, offset)[0]

        hex_blob = bytes(key_blob).hex()
        agent = self._identity_map.get(hex_blob)
        if agent is None:
            # Client signs without listing first, or keys changed: list again
            self._merge_identities(bytearray(struct.pack(
                '> I B', 1, self.SSH2_AGENTC_REQUEST_IDENTITIES)))
            agent = self._identity_map.get(hex_blob)

        key_info = self._keys_cache.get(hex_blob)
        if not key_info:
            try:
                key_info = self._extract_key_info(key_blob)
            except Exception:
                key_info = self._extract_key_info_simple(key_blob)

        if agent is None:
            LOG.error("SSH_AGENT_ERROR: %s", json.dumps({
                "operation": "sign_request_error",
                "error": "key_not_found",
                "sha256_fingerprint": self._key_digest_sha256(key_blob),
                "key_type": key_info.get("key_type", "unknown")
            }, separators=(',', ':')))
            return self.SSH_AGENT_FAILURE

        key_desc = "{}".format(key_info.get('key_type', 'unknown'))
        if key_info.get('key_size', 0) > 0:
            key_desc += " {}-bit".format(key_info['key_size'])
        user_info = ""
        if key_info.get("comment"):
            user_info = " ({})".format(_printable(key_info["comment"]))
        flag_names = []
        if flags & 0x02:
            flag_names.append("RSA_SHA2_256")
        if flags & 0x04:
            flag_names.append("RSA_SHA2_512")
        LOG.debug("Sign: %s key from %s agent%s%s", key_desc, agent.label,
                  user_info, " [{}]".format(",".join(flag_names)) if flag_names else "")

        plain_blob = self._cert_keys.get(hex_blob)
        if plain_blob is not None:
            # A certificate this mux adds: the agent signs with the key it certifies
            request = _sign_request(plain_blob, data, flags)
        response = agent.forward_request(request)

        success = len(response) > 4 and response[4] != AGENT_FAILURE
        if self.server.log_signs:
            LOG.info("Sign %s: %s key%s via %s agent for %s",
                     "ok" if success else "FAILED", key_desc, user_info,
                     agent.label, self._sign_context(data))
        elif not success:
            LOG.warning("SSH sign failed for %s key from %s agent",
                        key_info.get("key_type", "unknown"), agent.label)
        if success:
            # A certificate the mux adds carries the mark of the key it certifies, plus "s";
            # so does a login with a CertificateFile certificate (ssh sends the plain key)
            is_cert = plain_blob is not None or \
                _ssh_string(key_blob, 0)[0].endswith(CERT_SUFFIX.encode()) or \
                signs_certificate_login(data)
            self.server.mark_sign(agent, plain_blob.hex() if plain_blob is not None else hex_blob,
                                  cert=is_cert)
        return response

    def _sign_context(self, data: bytes) -> str:
        """Who asked for a signature and what it is for, for the sign log."""
        context = self.peer or "unknown client"
        if self.server.log_peer_command:
            command = self._peer_command()
            if command:
                context += " [{}]".format(command)
        purpose = describe_sign_data(data, self.server.host_names)
        if purpose:
            context += ": " + purpose
        return context

    def _merge_identities(self, request: bytearray) -> bytearray:
        """
        Gather identities from all upstream agents and merge into a single
        response, keep track of where we found each identity
        """
        agents = list(self.server.agents())
        # Ask all agents at once, so a slow agent does not delay the others
        pending = [(agent, agent.submit(request)) for agent in agents]
        deadline = time.monotonic() + self.server.list_timeout

        identities = []
        identity_map = {}
        counts = []
        for agent, response_queue in pending:
            response = agent.wait(response_queue,
                                  max(0.0, deadline - time.monotonic()))
            try:
                identities_list = list(self._parse_identities(response))
            except (struct.error, ValueError) as e:
                LOG.warning("Agent %s sent a malformed key list: %s", agent.label, e)
                identities_list = []
            self.server.note_key_positions(
                agent, [bytes(key_blob).hex() for key_blob, _ in identities_list])

            count = 0
            for key_blob, key_comment in identities_list:
                hex_blob = bytes(key_blob).hex()
                if hex_blob in identity_map:
                    # The same key in two agents: offer it once, sign with the first
                    LOG.debug("Key in %s agent already offered by %s agent",
                              agent.label, identity_map[hex_blob].label)
                    continue
                identity_map[hex_blob] = agent
                key_info = self._extract_key_info_simple(key_blob, key_comment)
                self._keys_cache[hex_blob] = key_info
                self._log_new_key(hex_blob, key_info, agent)
                identities.append((key_blob, key_comment))
                count += 1
            counts.append((agent.label, count))

        identities = self._add_certificates(identities, identity_map)
        self._identity_map = identity_map
        self._log_summary(len(identities), counts)
        return self._build_identities_answer(identities)

    def _add_certificates(self, identities: list, identity_map: dict) -> list:
        """
        Put each valid certificate of the server's cert_file whose key an agent
        holds at the top of the list, so ssh (and a forwarded agent) offers it
        first. The agent that holds the key signs for it.
        """
        certificates = {plain.hex(): cert for cert, plain in self.server.certificates()}
        self._cert_keys = {}
        if not certificates:
            return identities
        offered = []
        for key_blob, key_comment in identities:
            hex_blob = bytes(key_blob).hex()
            cert = certificates.get(hex_blob)
            if cert is not None and cert.hex() not in identity_map:
                cert_hex = cert.hex()
                agent = identity_map[hex_blob]
                identity_map[cert_hex] = agent
                self._cert_keys[cert_hex] = bytes(key_blob)
                key_info = dict(self._keys_cache.get(hex_blob, {}))
                key_info["key_type"] = "{} certificate".format(key_info.get("key_type", "key"))
                self._keys_cache[cert_hex] = key_info
                key_id = _certificate_key_id(cert)
                self._log_new_key(cert_hex, dict(key_info, comment=key_id), agent)
                offered.append((cert, key_id.encode('utf-8') or key_comment))
        return offered + identities

    def _log_new_key(self, hex_blob: str, key_info: dict,
                     agent: "UpstreamSocketThread") -> None:
        key_id = f"{agent.label}:{hex_blob[-32:]}"
        with self.server.state_lock:
            if key_id in self.server.logged_keys:
                return
            self.server.logged_keys.add(key_id)
        user_info = " ({})".format(_printable(key_info["comment"])) if key_info.get("comment") else ""
        LOG.info("Found %s key in %s agent%s",
                 key_info.get('key_type', 'unknown'), agent.label, user_info)

    def _log_summary(self, total: int, counts: list) -> None:
        labels = [label for label, _ in counts]
        if labels == ["default", "alternate"]:
            summary = f"Agent: {total} identities available ({counts[0][1]} default, {counts[1][1]} alternate)"
        else:
            summary = "Agent: {} identities available ({})".format(
                total, ", ".join(f"{n} {label}" for label, n in counts))
        with self.server.state_lock:
            if self.server.last_summary == summary:
                return
            self.server.last_summary = summary
        LOG.info(summary)

    def _handle_extension(self, request: bytearray) -> bytearray:
        """
        Send an extension request (e.g. session-bind@openssh.com) to all
        agents; return the first reply that is not a failure.
        Only the extensions in ALLOWED_EXTENSIONS are passed on.
        """
        name = _printable(_ssh_string(request, 5)[0], 80)
        if name not in ALLOWED_EXTENSIONS:
            LOG.debug("Extension %s refused (not in the allowed list)", name)
            return self.SSH_AGENT_FAILURE
        pending = [(agent, agent.submit(request)) for agent in self.server.agents()]
        deadline = time.monotonic() + self.server.list_timeout
        first = None
        for agent, response_queue in pending:
            response = agent.wait(response_queue,
                                  max(0.0, deadline - time.monotonic()))
            if first is None:
                first = response
            if len(response) > 4 and response[4] not in (AGENT_FAILURE,
                                                         AGENT_EXTENSION_FAILURE):
                return response
        return first if first is not None else self.SSH_AGENT_FAILURE


class AgentMultiplexer(socketserver.ThreadingUnixStreamServer):
    """
    Serve the keys of any number of upstream agents on one socket.

    The first agent is called "default" and the second "alternate" unless
    labels are given; further agents are "agent3", "agent4", ...
    """
    timeout = 3
    daemon_threads = True
    list_timeout = 5  # seconds to wait for key lists and extension replies
    # Sign log names the command line of the client (sca --verbose, not the servers)
    log_peer_command = False

    def __init__(self, listening_sock: str, *agent_socks: str,
                 labels: Sequence[str] | None = None,
                 timeout: float | None = None,
                 list_timeout: float | None = None,
                 log_signs: bool = False,
                 sign_marks: Sequence[str] | None = None,
                 known_hosts: Sequence[str] | None = None,
                 cert_file: str | None = None) -> None:
        if not agent_socks:
            raise ValueError("at least one upstream agent socket is required")
        # XXX BaseServer is an old style class, so we need to explicitly call
        # our parents initializer
        socketserver.ThreadingUnixStreamServer.__init__(
            self, listening_sock, AgentMultiplexerRequestHandler)

        if list_timeout:
            self.list_timeout = list_timeout
        self.log_signs = log_signs
        # Names for the target host keys in the sign log
        self.host_names = KnownHostNames(known_hosts) if known_hosts else None
        labels = list(labels or [])
        self._agents = []
        for index, agent_sock in enumerate(agent_socks):
            label = labels[index] if index < len(labels) and labels[index] else \
                self._default_label(index)
            agent = UpstreamSocketThread(agent_sock, label=label, timeout=timeout)
            agent.start()
            self._agents.append(agent)
        self.default_agent = self._agents[0]
        self.alternate_agent = self._agents[1] if len(self._agents) > 1 else None

        # Server-wide state shared by all client threads
        self.state_lock = threading.Lock()
        self.logged_keys = set()
        self.last_summary = None
        # Short mark per agent (e.g. "R", "L"): each sign writes mark + key number to stderr
        self.sign_marks = {agent: mark for agent, mark in zip(self._agents, sign_marks or ())
                           if mark}
        # (mark, key blob) -> number: the key's place in its agent's key list (L2 = second
        # key of ssh-add -l on the local agent), so sca's key listing can show the same marks
        self.sign_key_numbers: dict[tuple[str, str], int] = {}
        # Certificate file (client only): its valid user certificates are offered with their keys
        self.cert_file = cert_file
        self._cert_cache: tuple[tuple[int, int] | None, list[tuple[bytes, bytes, int, int]]] = \
            (None, [])

    def certificates(self) -> list[tuple[bytes, bytes]]:
        """(certificate blob, plain key blob) of each certificate in cert_file valid now."""
        if not self.cert_file:
            return []
        try:
            st = os.stat(self.cert_file)
        except OSError:
            return []
        stamp = (st.st_mtime_ns, st.st_size)
        with self.state_lock:
            cached_stamp, parsed = self._cert_cache
            if cached_stamp != stamp:
                parsed = []
                for blob in _read_certificates(self.cert_file):
                    parts = _certificate_parts(blob)
                    if parts:
                        parsed.append((blob, *parts))
                self._cert_cache = (stamp, parsed)
        now = time.time()
        return [(blob, plain) for blob, plain, after, before in parsed if after <= now < before]

    def note_key_positions(self, agent: "UpstreamSocketThread", hex_blobs: list[str]) -> None:
        """Number the keys of agent's key list for its sign marks: first key 1, second 2, ..."""
        mark = self.sign_marks.get(agent)
        if not mark:
            return
        with self.state_lock:
            for number, hex_blob in enumerate(hex_blobs, 1):
                self.sign_key_numbers[(mark, hex_blob)] = number

    def mark_sign(self, agent: "UpstreamSocketThread", hex_blob: str, cert: bool = False) -> None:
        """Write the mark of agent and key (R1, L1, R2, ...) to stderr, no newline.

        A signature for a certificate gets an "s" (signed key): L2s.
        """
        mark = self.sign_marks.get(agent)
        if not mark:
            return
        with self.state_lock:
            number = self.sign_key_numbers.get((mark, hex_blob))
            if number is None:
                # Not in a key list seen so far: the next number after the known ones
                number = 1 + max((n for (m, _), n in self.sign_key_numbers.items() if m == mark),
                                 default=0)
                self.sign_key_numbers[(mark, hex_blob)] = number
        try:
            sys.stderr.write(f"{mark}{number}{'s' if cert else ''}")
            sys.stderr.flush()
        except (OSError, ValueError):
            pass

    @staticmethod
    def _default_label(index: int) -> str:
        if index < 2:
            return ("default", "alternate")[index]
        return f"agent{index + 1}"

    def agents(self):
        return iter(self._agents)

    def reset_agents(self) -> None:
        """Drop all upstream connections; they reconnect on the next request."""
        for agent in self._agents:
            agent.reset()

    def stop_agents(self) -> None:
        for agent in self._agents:
            agent.stop()

    def status(self) -> str:
        parts = []
        for agent in self._agents:
            state = {None: "not used yet", True: "up", False: "DOWN"}[agent.available]
            if agent.available is False and agent.last_error:
                state += f" ({agent.last_error})"
            parts.append(f"{agent.label}={state}")
        return "Upstream agents: " + ", ".join(parts)


def _install_exit_signals() -> None:
    """Turn SIGTERM/SIGHUP/SIGINT into SystemExit so cleanup code runs."""
    if threading.current_thread() is not threading.main_thread():
        return

    def _exit(signo, frame):
        LOG.debug("Signal %s received, exiting", signo)
        sys.exit(0)

    for name in ("SIGTERM", "SIGHUP", "SIGINT"):
        signo = getattr(signal, name, None)
        if signo is not None:
            signal.signal(signo, _exit)


def start_agent_mux(ready_pipeout, parent_pid, upstream_socket,
                    alternative_socket, log_signs: bool = False,
                    sign_marks: Sequence[str] | None = None,
                    cert_file: str | None = None):
    # generate unique socket path
    if sys.platform == "win32":
        # On Windows, use a named pipe or TCP socket
        # For now, use a named pipe path format
        pipe_name = f"ssh_auth_{os.getpid()}"
        sock_path = f"\\\\.\\pipe\\{pipe_name}"
        # Note: Full Windows named pipe server support would require
        # implementing a custom server class. For now, this is a placeholder.
        # The multiplexer will work for connecting to Windows named pipes,
        # but creating a listening server on Windows needs additional work.
        LOG.warning("Windows named pipe server creation not fully implemented")
        LOG.warning("Multiplexer can connect to Windows named pipes but cannot create a server")
        # Fallback: use TCP localhost socket on Windows
        import socket as sock_module
        tcp_socket = sock_module.socket(sock_module.AF_INET, sock_module.SOCK_STREAM)
        tcp_socket.bind(('127.0.0.1', 0))
        tcp_socket.listen(1)
        sock_path = f"tcp://127.0.0.1:{tcp_socket.getsockname()[1]}"
        LOG.info("Using TCP socket on Windows: %s", sock_path)
    else:
        sock_dir = tempfile.mkdtemp()
        sock_path = sock_dir + '/ssh_auth.sock'

    # pass all sockets to AgentMultiplexer
    # Note: On Windows, AgentMultiplexer uses UnixStreamServer which won't work
    # This needs a Windows-compatible server implementation
    if sys.platform == "win32":
        LOG.error("Windows server support not fully implemented")
        LOG.error("The multiplexer server requires Unix sockets or a Windows named pipe server implementation")
        raise NotImplementedError("Windows server support requires additional implementation")

    server = AgentMultiplexer(sock_path, upstream_socket, alternative_socket,
                              log_signs=log_signs, sign_marks=sign_marks, cert_file=cert_file)
    server.log_peer_command = log_signs

    # Let parent know the socket is ready
    ready_pipeout.send(sock_path)
    ready_pipeout.close()

    _install_exit_signals()
    try:
        while check_pid(parent_pid):
            server.handle_request()
    finally:
        server.server_close()
        server.stop_agents()
        if sys.platform != "win32":
            for remove, path in ((os.unlink, sock_path), (os.rmdir, sock_dir)):
                try:
                    remove(path)
                except OSError:
                    pass


def check_pid(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    else:
        return True


def same_socket(sock1, sock2):
    return os.path.realpath(sock1) != os.path.realpath(sock2)


def socket_working(sock):
    """
    Check if a socket (Unix socket or Windows named pipe) is working.
    """
    if not sock:
        return False
    
    # Windows named pipe check
    if sys.platform == "win32" and (sock.startswith("\\\\.\\pipe\\") or sock.startswith("\\\\")):
        if HAS_WIN32:
            try:
                pipe_name = sock
                if pipe_name.startswith("\\\\.\\pipe\\"):
                    pipe_name = pipe_name[9:]
                handle = win32file.CreateFile(
                    f"\\\\.\\pipe\\{pipe_name}",
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None
                )
                win32file.CloseHandle(handle)
                return True
            except Exception:
                return False
        else:
            # Without pywin32, we can't properly check Windows named pipes
            # Return True optimistically (caller should handle errors)
            return True
    
    # Unix socket check - use original logic for compatibility
    try:
        r = os.path.realpath(sock)
        p = pathlib.Path(r)
        if p.is_socket():
            return True
        else:
            LOG.error("%s no Socket", r)
            return False
    except Exception:
        return False
    r = os.path.realpath(sock)

    p = pathlib.Path(r)

    if p.is_socket():
        return True
    else:
        LOG.error("%s no Socket", r)
        return False


# ---------------------------------------------------------------------------
# Server mode: a long-running multiplexer on a fixed socket (e.g. under
# systemd) that serves the keys of any number of upstream agents to all
# users allowed to open the socket.
# ---------------------------------------------------------------------------

def setup_server_logging(level: int = logging.INFO) -> None:
    """Log to stderr as a stream (works when stderr is the journal socket)."""
    log = logging.getLogger()
    log.setLevel(level)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(fmt="%(levelname)s %(message)s"))
    log.addHandler(handler)


def parse_upstream_spec(spec: str) -> tuple[str, str]:
    """'LABEL=PATH' or 'PATH' -> (label, path); label may be ''."""
    label, sep, path = spec.partition('=')
    if sep and label and '/' not in label:
        return label.strip(), path.strip()
    return "", spec.strip()


def read_upstream_config(config_path: str) -> list[tuple[str, str]]:
    """
    Read upstream agents from a file: one per line, "LABEL PATH" or "PATH".
    Empty lines and lines starting with # are ignored.
    """
    upstreams = []
    with open(config_path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            fields = line.split()
            if len(fields) == 1:
                upstreams.append(("", fields[0]))
            elif len(fields) == 2:
                upstreams.append((fields[0], fields[1]))
            else:
                raise ValueError(f"{config_path}:{number}: expected 'LABEL PATH' or 'PATH'")
    return upstreams


def _socket_in_use(path: str) -> bool:
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(1)
    try:
        probe.connect(path)
        return True
    except OSError:
        return False
    finally:
        probe.close()


def _prepare_listen_path(path: str) -> None:
    """Remove a stale socket; refuse to touch anything else."""
    parent = os.path.dirname(path)
    if not os.path.isdir(parent):
        raise RuntimeError(f"directory {parent} does not exist")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise RuntimeError(f"{path} exists and is not a socket")
    if _socket_in_use(path):
        raise RuntimeError(f"{path} is in use by another process")
    LOG.info("Removing stale socket %s", path)
    os.unlink(path)


def run_server(listen_path: str, upstreams: Sequence[tuple[str, str]],
               socket_mode: int = 0o660, socket_group: str | None = None,
               timeout: float | None = None,
               list_timeout: float | None = None,
               log_signs: bool = False,
               known_hosts: Sequence[str] | None = None) -> int:
    """
    Serve the keys of all upstream agents on listen_path until SIGTERM or
    SIGINT. SIGHUP drops all upstream connections (they reconnect on the
    next request), SIGUSR1 logs the state of each upstream agent.

    Returns the exit code: 0 after a clean stop, 1 on a runtime error,
    2 on a configuration error.
    """
    if sys.platform == "win32":
        LOG.error("Server mode needs Unix sockets")
        return 2
    if not os.path.isabs(listen_path):
        LOG.error("Listen path must be absolute: %s", listen_path)
        return 2
    if not upstreams:
        LOG.error("No upstream agents given (use --upstream or --config)")
        return 2
    for label, path in upstreams:
        if not os.path.isabs(path):
            LOG.error("Upstream path must be absolute: %s", path)
            return 2

    gid = -1
    if socket_group:
        try:
            import grp
            gid = grp.getgrnam(socket_group).gr_gid
        except KeyError:
            LOG.error("Unknown group: %s", socket_group)
            return 2

    try:
        _prepare_listen_path(listen_path)
    except (RuntimeError, OSError) as e:
        LOG.error("Cannot use %s: %s", listen_path, e)
        return 1

    # Create the socket with no access for others; open it up after chown
    old_umask = os.umask(0o177)
    try:
        server = AgentMultiplexer(listen_path, *[path for _, path in upstreams],
                                  labels=[label or os.path.basename(path)
                                          for label, path in upstreams],
                                  timeout=timeout, list_timeout=list_timeout,
                                  log_signs=log_signs, known_hosts=known_hosts)
    except OSError as e:
        LOG.error("Cannot listen on %s: %s", listen_path, e)
        return 1
    finally:
        os.umask(old_umask)
    listen_inode = os.lstat(listen_path).st_ino

    def _remove_own_socket() -> None:
        try:
            if os.lstat(listen_path).st_ino == listen_inode:
                os.unlink(listen_path)
        except OSError:
            pass

    try:
        if gid != -1:
            os.chown(listen_path, -1, gid)
        os.chmod(listen_path, socket_mode)
    except OSError as e:
        LOG.error("Cannot set owner/mode of %s: %s", listen_path, e)
        server.server_close()
        server.stop_agents()
        _remove_own_socket()
        return 1

    stop_event = threading.Event()
    stop_reason = []

    def _on_stop(signo, frame):
        stop_reason.append(signal.Signals(signo).name)
        stop_event.set()

    def _on_reset(signo, frame):
        LOG.info("SIGHUP: reconnecting all upstream agents")
        server.reset_agents()

    def _on_status(signo, frame):
        LOG.info(server.status())

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)
    signal.signal(signal.SIGHUP, _on_reset)
    signal.signal(signal.SIGUSR1, _on_status)

    serve_thread = threading.Thread(target=server.serve_forever,
                                    kwargs={"poll_interval": 0.5},
                                    name="mux-server", daemon=True)
    serve_thread.start()
    LOG.info("Listening on %s (mode %04o%s) for %d upstream agents: %s",
             listen_path, socket_mode,
             f", group {socket_group}" if socket_group else "",
             len(upstreams),
             ", ".join(f"{agent.label}={agent}" for agent in server.agents()))
    LOG.info(server.status())

    exit_code = 0
    try:
        while not stop_event.wait(1):
            if not serve_thread.is_alive():
                LOG.error("Server loop ended unexpectedly")
                exit_code = 1
                break
    finally:
        if serve_thread.is_alive():
            server.shutdown()
        server.server_close()
        server.stop_agents()
        _remove_own_socket()
        LOG.info("Stopped%s", f" ({stop_reason[0]})" if stop_reason else "")
    return exit_code


def main():
    # fetch alternate socket path from command line
    parser = argparse.ArgumentParser()
    parser.add_argument('--foreground', '-f', action='store_true',
                        help="Start in foreground")
    parser.add_argument('--debug', '-d', action='store_true',
                        help="Enable debug logging")
    parser.add_argument('--socket',
                        help='alternative SSH agent socket')
    parser.add_argument('--envname', default="",
                        help='prefix of the ENV variable on stdout')
    server = parser.add_argument_group(
        'server mode',
        'Serve the keys of several agents on one fixed socket until SIGTERM. '
        'SIGHUP reconnects the upstream agents, SIGUSR1 logs their state.')
    server.add_argument('--listen', metavar='PATH',
                        help='listen on PATH (absolute) instead of the client mode')
    server.add_argument('--upstream', action='append', default=[],
                        metavar='[LABEL=]PATH',
                        help='upstream agent socket; repeat for more agents, '
                             'keys are offered in this order')
    server.add_argument('--config', metavar='FILE',
                        help='read upstream agents from FILE, one '
                             '"LABEL PATH" or "PATH" per line (after --upstream)')
    server.add_argument('--socket-mode', default='0660', metavar='MODE',
                        help='octal mode of the listening socket (default 0660)')
    server.add_argument('--socket-group', metavar='GROUP',
                        help='group of the listening socket')
    server.add_argument('--timeout', type=float, default=30, metavar='SEC',
                        help='seconds an upstream agent may take per request (default 30)')
    server.add_argument('--list-timeout', type=float, default=5, metavar='SEC',
                        help='seconds to wait for key lists (default 5)')
    server.add_argument('--log-signs', action='store_true',
                        help='log every sign request with key, agent and client user')
    server.add_argument('--known-hosts', action='append', default=[], metavar='FILE',
                        help='known_hosts file naming the target host keys in the sign log '
                             '(plain host names; may be repeated; read again when changed)')
    parser.add_argument('--sign-marks', metavar='MARKS', default='',
                        help='one letter per agent (SSH_AUTH_SOCK first, then --socket), '
                             'e.g. RL: each sign writes letter + count (R1, L1, ...) to stderr')

    parser.add_argument('--cert-file', metavar='FILE',
                        help='OpenSSH certificate file (e.g. ~/.ssh/scadev-cert.pub): each valid '
                             'user certificate in it is offered with the agent key it certifies; '
                             'read again when it changes')

    args, extra_args = parser.parse_known_args()

    if extra_args and extra_args[0] == '--':
        extra_args = extra_args[1:]

    level = logging.INFO
    if args.debug:
        level = logging.DEBUG

    if args.listen:
        setup_server_logging(level)
        if extra_args:
            parser.error(f"unexpected arguments in server mode: {' '.join(extra_args)}")
        try:
            socket_mode = int(args.socket_mode, 8)
        except ValueError:
            parser.error("--socket-mode must be an octal number, e.g. 0660")
        upstreams = [parse_upstream_spec(spec) for spec in args.upstream]
        if args.config:
            try:
                upstreams.extend(read_upstream_config(args.config))
            except (OSError, ValueError) as e:
                LOG.error("Cannot read %s: %s", args.config, e)
                sys.exit(2)
        sys.exit(run_server(args.listen, upstreams, socket_mode=socket_mode,
                            socket_group=args.socket_group, timeout=args.timeout,
                            list_timeout=args.list_timeout, log_signs=args.log_signs,
                            known_hosts=args.known_hosts))

    if not args.socket:
        parser.error("--socket is required (or --listen for server mode)")
    setup_logging("sshagentmux", level)

    LOG.debug("Starting sshagentmux")

    # use specified socket if SSH_AUTH_SOCK is not present in environment
    sock_path = args.socket

    if socket_working(os.environ.get('SSH_AUTH_SOCK', '')):
        if socket_working(args.socket):
            # Both Sockets are working
            LOG.debug("Sockets: %s and %s",
                      os.environ['SSH_AUTH_SOCK'], args.socket)
            upstream_socket = os.environ['SSH_AUTH_SOCK']
            # Save original parent pid so we can detect when it exits
            parent_pid = os.getppid()
            if extra_args:
                parent_pid = os.getpid()
            # Start proxy process and wait for it to creating auth socket
            # Using a pipe for compatibility with OpenBSD
            ready_pipein, ready_pipeout = multiprocessing.Pipe()
            daemonize(target=start_agent_mux,
                      # stderr=os.path.expanduser('~/.sshagentmux.log'),
                      # pidfile="/tmp/sshagentmux.pid",
                      # --log-signs: the sign log goes to our stderr
                      stderr=None if args.log_signs or args.sign_marks else '/dev/null',
                      envname=args.envname,
                      args=(ready_pipeout, parent_pid, upstream_socket,
                            args.socket, args.log_signs,
                            list(args.sign_marks) if args.sign_marks else None,
                            os.path.expanduser(args.cert_file) if args.cert_file else None)
                      )
            # Wait for server to setup listening socket
            sock_path = ready_pipein.recv()
            ready_pipein.close()
            ready_pipeout.close()
            if not os.path.exists(sock_path):
                LOG.info('Agent Multiplexer failed to create auth socket')
                sys.exit(1)
        else:
            # Only SSH_AUTH_SOCK is working
            LOG.debug("Just using SSH_AUTH_SOCK")
            sock_path = os.environ['SSH_AUTH_SOCK']

    else:
        # SSH_AUTHSOCK is not working
        LOG.debug("Just using %s", args.socket)
        sock_path = args.socket

    # Behave like ssh-agent(1)
    if extra_args:
        # start command if specified in extra_args
        os.environ['SSH_AUTH_SOCK'] = sock_path
        LOG.debug("Setting SSH_AUTH_SOCK=%s", sock_path)
        LOG.debug("extra_args: %r", extra_args)
        LOG.debug("Attempting to execute command: %s", extra_args[0])

        # Check if the command exists
        cmd_path = shutil.which(extra_args[0])
        if cmd_path:
            LOG.debug("Command found at: %s", cmd_path)
        else:
            LOG.error("Command not found: %r", extra_args[0])
            LOG.error("extra_args was: %r", extra_args)
            LOG.error("PATH: %s", os.environ.get('PATH', ''))
            sys.exit(1)

        os.execvp(extra_args[0], extra_args)
        os.kill(mypid, signal.SIGKILL)
    else:
        # print how to setup environment (same behavior as ssh-agent)
        print('{:s}SSH_AUTH_SOCK={:s};export {:s}SSH_AUTH_SOCK;'
              '{:s}SSH_AGENT_PID={:d};export {:s}SSH_AGENT_PID;'
              .format(
                    args.envname, sock_path, args.envname,
                    args.envname, mypid, args.envname
                ))
    if args.foreground:
        LOG.debug("Waiting for parent to exit")
        try:
            while check_pid(mypid):
                time.sleep(1)
        except KeyboardInterrupt:
            LOG.debug("Parent interrupted")
            os.kill(mypid, signal.SIGKILL)
        LOG.debug("Parent exited")
    LOG.debug("Main exited")

if __name__ == '__main__':
    main()
