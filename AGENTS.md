# AGENTS.md

## Project Overview
**SCA** (**SSH Central Agent**) is a multi-level SSH access system. It allows users to connect to remote hosts via a centralized jump host infrastructure while maintaining access to both local and remote SSH keys through a custom agent multiplexer.

The system implements SSH agent multiplexing to combine local and remote SSH keys (e.g., a local YubiKey agent and a remote server agent) into a single socket, allowing users to maintain their authentication while accessing different security levels.

This file covers the client. The server side is in `sca-server/README.md`; the overall picture and the machine recipes are in `docs/` (start with `docs/architecture.md`).

## Architecture
The system relies on three main pillars:

1.  **Level-Based Access Control**: Users are assigned security levels (1-3) that determine which jump hosts they can access. Access is enforced via specific jump hosts (e.g., `sca-jmp-level1`).
2.  **SSH Agent Multiplexing**: The Python multiplexer (`sca/agentmux.py`, embedded in `sca`; standalone twin `sshagentmux.py`) acts as a proxy, combining multiple SSH agents into a single socket. This allows authentication challenges to be satisfied by keys from either source.
3.  **Dynamic Configuration**: The installer (`sca/install.py`, Python stdlib only) renders Jinja-style templates into split SSH config files (`config_single` for Host blocks, `config_match` for Match blocks) that are included from `~/.ssh/config` alongside per-host files from `hosts/`.

### Key Architecture Patterns
-   **Socket-based Communication**: Uses Unix sockets for SSH agent communication (`~/.ssh/scadev-agent.sock`, `~/.ssh/scadev-mux.sock`).
-   **Multi-level Jump Hosts**: `sca-jmp-level1` through `sca-jmp-level3`, reached at the key server address on ports 9901-9903. `sca` points the alias `sca-jump` at the one for the user's level (`sca/config.py:patch_jump_aliases`).
-   **Host Aliasing**: Multiple aliases per host for different connection modes (`*_my`, `*_local`, `*_remote`, `*_org`, `*_mux`, `*_direct`, `*_jump`, `*_nojump`, `*_proxy`, `*_noproxy`).
-   **Environment Variable Passing**: Uses `SCA_*` environment variables for configuration state.

## Key Components & File Structure

### Core Scripts
-   **`sca`** (SSH Central Agent): Python entry point (package `sca/`). It sets up the environment, starts the embedded multiplexer (`sca/agentmux.py`), and runs ssh or the subshell.
-   **`sca.sh`**: Legacy bash entry point generated from templates for compatibility.
-   **`sshagentmux.py`**: Standalone twin of `sca/agentmux.py`. Used by `sca.sh` and, in server mode (`--listen`), on the key server and the vTPM backend. It implements the SSH agent protocol to forward signing requests to the appropriate upstream agent.
-   **`functions.sh`** - Legacy bash implementation behind `sca.sh`; kept in user-visible parity with `sca/`.
-   **`addhost`** - Script that appends a host entry to a file in `hosts/` (used by `sca --add`).

### Configuration Management
-   **`sca/install.py`**: Installer (`python3 -m sca.install [--check] [--diff]`): renders templates via `sca/template.py` with variables from `sca/localvars.py`, updates rc files, bindir links and `~/.ssh/config` includes.
-   **`config_single`**: **Generated** SSH config with Host blocks (sca-key, jump levels, wildcard suffix patterns). Loaded first via `~/.ssh/config`. **Do not edit directly.**
-   **`config_match`**: **Generated** SSH config with Match blocks (common settings for tagged hosts). Loaded last via `~/.ssh/config`. **Do not edit directly.**
-   **`hosts/`**: Directory containing individual host configuration files (plain `ssh_config`, private, gitignored). Loaded between `config_single` and `config_match`.
-   **`localvars.yml`**: Local settings read by the installer (key server, username, paths); gitignored. Example: `localvars-example.yml`.
-   **`templates/`**: Jinja2 templates (`config_single.j2`, `config_match.j2`, `sca.sh.j2`, `sca.py.j2`, etc.) used to generate the final files.

#### SSH Config Load Order in `~/.ssh/config`
```
Include .../config_single   ← Host blocks (sca-key, jmp-levels, suffix wildcards)
Include .../hosts/*          ← Individual host files
Include .../config_match     ← Match blocks (applied after all hosts are defined)
```
Internal SCA connections (sca-key, agent forwarding) use `-F config_single` directly. User SSH connections use `~/.ssh/config` which includes all three.

## Development & Usage Guidelines

### The `sca` Script (SSH Central Agent)
This is the primary tool for interaction. It runs ssh (or a subshell with `-s`) with the multiplexed agent.

> [!WARNING]
> The Python entrypoint `sca` is generated from `templates/sca.py.j2` and the bash entrypoint `sca.sh` is generated from `templates/sca.sh.j2`. **Do not edit generated scripts directly.** Make changes in the templates and regenerate.

**Common Commands:**
```bash
# Connect to a host (default behavior - positional args are SSH args)
./sca <hostname>
./sca user@<hostname>

# sca options go before the host; everything from the host on is passed to ssh
./sca <hostname> ls -l

# Connect using specific key (default: mux)
./sca --key=local user@<hostname>
./sca --key=remote user@<hostname>

# Open a subshell with MUX agent environment set
./sca -s
./sca --shell
./sca --shell --key=local

# List all configured hosts
./sca --list

# Find a specific host
./sca --find <hostname>

# Start and wait for connection (useful for background agents); prints a dot
# per check and per signature R1, R2, ... / L1, ... (key's place in that agent's ssh-add -l, "s" for a certificate: L2s;
# the key listing and certificate box show the same marks, see sca/keymarks.py)
./sca --wait

# Same, but never give up: a failed setup or restart waits (5s, doubling to
# 60s) and tries again; only the setup is retried, never ssh's exit code
./sca --wait --retry

# Show the connection state without changing anything (exit 0 if usable);
# --json adds every socket, the local agent and the certificate
./sca --status
./sca --status --json

# Kill all agents and remote connections
./sca --kill

# Leave the agent running after ssh or the subshell exits (default: a run
# that started the agent stops it again on exit)
./sca --keep <hostname>

# Log every sign request the multiplexer answers: which key from which agent
# (takes effect when the multiplexer starts; no short form, -V is --version)
./sca --wait --verbose

```

**Note**: The system automatically multiplexes temporary agents (created from identity files) with the remote agent when both are available. This ensures that both local and remote keys are available through the multiplexed socket.

### Configuration Management
**Important**: `config_single` and `config_match` are generated files. Never edit them directly.
1.  **Modify**: Edit templates (`templates/config_single.j2`, `templates/config_match.j2`), `localvars.yml` or files in `hosts/`.
2.  **Apply**: Run `python3 -m sca.install` (preview with `--check --diff`) to regenerate the configuration.

Templates are limited to the Jinja subset `sca/template.py` renders (`{{ name.attr }}`, `if [not] name`/`else`, `for … in name` with `loop.last`, comments). Derived values belong in `sca/localvars.py:derive_facts`.

### Custom SSH Key for SCA Connections

You can specify a custom SSH key to use for connecting to the SCA system (the `sca-key` host) by setting `my_ssh_key` in `localvars.yml`:

```yaml
# In localvars.yml
my_ssh_key: ~/.ssh/id_ed25519_wb
```

This key will be:
- Used for the initial connection to the SCA key server (`sca-key` host)
- Automatically detected by `find_identity_file()` if no local agent is found
- Only used for `sca-key`, not for jump hosts (which use the multiplexed agent); on SCA hosts it is set as `IdentityFile` only so that ssh can use the SSH certificate

**Recommendation**: Use a dedicated key for SCA connections (not your default `id_ed25519` or `id_rsa`) to avoid frequent passphrase prompts, since this key is only needed for the initial connection to the SCA system.

### SSH Certificates

`sca/certificate.py` (twin: `ensure_certificate` and helpers in `functions.sh`) asks the key
server for a short-lived user certificate: `ssh … -o "SetEnv SCA_NOLEVEL=1" sca-key sca-cert`
with the public keys of the agents and of the identity file on stdin; the server certifies
only the key the user logged in with. It runs after a new connection, on reuse when the
file is older than 6 h, and in `--wait` mode (failed attempts at most every
`CERT_RETRY_SECONDS`). Failures only log. `SCA_CERT_FILE` / `sca_cert_file` sets the path
(default `~/.ssh/scadev-cert.pub`, `none` disables). `config_match` sets `CertificateFile`
for `Match tagged sca-host` and, when `my_ssh_key` is set, `IdentityFile`, because ssh needs
the private key of the certified key (from the agent or the file). The multiplexer
(`AgentMultiplexer(cert_file=…)`, `sshagentmux.py --cert-file`) reads the file when it
changes and lists first each valid user certificate whose key an agent holds; a sign
request for the certificate goes to that key's agent as a request for the plain key. So the
certificate also reaches a forwarded agent, for keys that are no file (1Password). Server side:
`sca-server/README.md`.

### Adding a New Host
1.  Create or edit a file in `hosts/`.
2.  Follow the `addhost` pattern: `Host <name> <name>_* sca-<name> sca-<name>_*`, `Tag sca-host`, `Tag File-<file>` (format and suffixes: `README.md`, "Host Entries").
3.  No regeneration needed: `hosts/*` is included live by `~/.ssh/config`.

## State machines

`sca` keeps no state object. Every run reads the state again from socket files, the process
table and two files, and acts on what it finds. The names below are defined in `sca/state.py`
and printed by `sca --status --json` (`sca/status.py`, bash twin `sca_status()`); use these
words in code, messages and docs.

| Machine | States | Read from | Named in |
|---|---|---|---|
| Agent chain | `ready` (mux socket answers), `remote-only` (remote agent answers and a forwarder runs), `stale` (socket files or a forwarder left over, nothing answers), `down` | both sockets, `pgrep -f " ragent "` | `state.ChainState`, rule in `state.classify()` |
| One agent socket | `unset`, `missing`, `dead`, `empty` (agent alive, no keys: `ssh-add -l` exits 1), `ready` | `ssh-add -l` exit status | `state.AgentState`, `state.probe_agent()` |
| Run mode | `env` (`-e`), `ssh` (a host), `subshell` (`-s` or nothing), `wait` (`-w`); if several are set, the first in this order wins | `SHELL_MODE`, `SSH_MODE`, `SUBSHELL_MODE`, `WAIT` | `state.RunMode`, `state.run_mode()` |
| Certificate | `disabled`, `missing`, `unreadable`, `expired`, `renewal-due` (older than 6 h), `valid` | `SCA_CERT_FILE`, file age, `ssh-keygen -L` | `status._certificate()` |

What a run does with the chain state (`connection.check_existing_connections()`): `ready` and
`remote-only` reuse the connection (`remote-only` also removes a dead mux socket and rebuilds
the multiplexer if there is a local agent); `stale` and `down` stop what is left and set up a
new connection.

Still implicit, spread over flags, globals and exceptions; read the code before changing them:

- **Setup, retry, restart** (`__main__.main()`): `_setup_done`, `sca_exiting`, `_RestartRequested`
  and `SystemExit` decide between retry, restart and exit. Without `--retry` a restart in wait
  mode calls `main()` again from inside the loop.
- **Ownership** (`_started_ssh_pid`, `_started_mux_pid`, `temp_agent_pid`, `KEEP`): a run stops
  only what it started. Three functions do it, each for another phase: `cleanup_handler`
  (signal), `_stop_started_agent` (after ssh or the subshell), `_stop_failed_attempt` (`--retry`).
- **Local key source** (`connection.validate_local_agent()`): local agent with keys, or a
  temporary agent from the identity file (no agent, or an empty one), or an error.
- **`--key` socket choice** (`__main__._select_socket_for_key()`), with fallbacks per mode.
- **Jump level** (`config.py`): `.sca-jump-level`, its age against `config_single`, and the
  `-sca-magic-jump` markers. `use_existing_connection()` reads the level from it.
- **Multiplexer upstream** (`UpstreamSocketThread.available`): `None` not used yet, `True` up,
  `False` down; `SIGUSR1` logs it in server mode.

## Environment Variables
Key environment variables used throughout the system:
-   `SCA_SUBSHELL`: Indicates running in sca subshell (e.g., `SCA-KEY`).
-   `SCA_LEVEL`: The current user's security level (1-3).
-   `SCA_USER`: Remote username.
-   `SCA_JUMPHOST`: Current jump host.
-   `LOCAL_SSH_AUTH_SOCK`: Original SSH agent socket.
-   `MUX_SSH_AUTH_SOCK`: Multiplexed agent socket.
-   `SCA_SSH_AUTH_SOCK`: Remote agent socket.
-   `SCA_CERT_FILE`: SSH certificate file (`none` disables certificates).

## Security & Debugging

### Security Considerations
-   **Never log or expose SSH agent sockets or key material.**
-   Levels are enforced on the key server (Unix group `level-N` on the agent socket) and on the jump hosts (certificate principals).
-   Hosts that are not directly reachable are reached through the jump host of the user's level.

### Debugging
-   **Verbose Output**: Use `./sca --debug` or `./sca -d` to see script execution flow.
-   **Connection State**: `./sca --status --json` names the state of the chain, of each socket and of the certificate (read-only).
-   **Agent Status**: Check `ssh-add -l` inside the subshell to see available keys.
-   **Socket Check**: Monitor socket files in `~/.ssh/scadev-*`.
-   **Multiplexer Logs**: the multiplexer logs to stderr. Check for "SSH_AGENT_ERROR" or signing failures; `--verbose` logs every sign request.
-   **SSH Config Test**: `ssh -G <hostname>` (uses `~/.ssh/config` which includes all SCA config files)
-   **Identity File Detection**: If no local agent is found, the script automatically looks for identity files. It checks:
    1. The key specified in `my_ssh_key` from the SSH config (if set in `localvars.yml`)
    2. Standard locations: `~/.ssh/id_ed25519`, `~/.ssh/id_rsa`, `~/.ssh/id_ecdsa`

## Deep Dive: the multiplexer

The multiplexer (`sca/agentmux.py` and its twin `sshagentmux.py`) is the heart of the multi-agent capability. It acts as a transparent proxy that sits between the SSH client and two upstream agents.

### Core Logic
1.  **Initialization**:
    *   Takes an existing `SSH_AUTH_SOCK` (Default Agent) and a second socket path via `--socket` (Alternate Agent).
    *   Creates a new listening socket (the "Mux Socket").
    *   Spawns two threads (`UpstreamSocketThread`), one for each upstream agent, to maintain persistent connections.

2.  **Request Handling**:
    *   **Listing Keys (`SSH2_AGENTC_REQUEST_IDENTITIES`)**:
        *   When the client asks for keys, the multiplexer forwards the request to **both** agents.
        *   It merges the returned keys into a single list.
        *   **Crucially**, it builds an internal `_identity_map` that maps each key's blob to the specific agent that owns it.
    *   **Signing Data (`SSH2_AGENTC_SIGN_REQUEST`)**:
        *   When the client wants to sign data (authenticate), it sends the key blob.
        *   The multiplexer looks up the key in `_identity_map`.
        *   It forwards the signing request **only** to the correct agent.
    *   **Extensions**: Forwarded to the default agent.

3.  **Key Identification**:
    *   The script parses raw SSH key blobs to extract metadata (Type, Size, Fingerprint, Comment).
    *   This allows for detailed logging of which key is being used and from which agent.

4.  **Logging**:
    *   Logs are written to stderr.
    *   Look for `SSH: Found ... key` to see key discovery.
    *   Look for `SSH: Sign: ...` to see authentication attempts.

## External multiplexers

`sca` (Python) supports only the built-in multiplexer. The legacy `sca.sh` still accepts
`--mux=rust` and then uses [ssh-agent-mux](https://github.com/overhacked/ssh-agent-mux)
(`setup_rust_multiplexer` in `functions.sh`). That path is not maintained and is not in the
help text; do not extend it.
