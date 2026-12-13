# AGENTS.md

## Project Overview
**SSH Secure Gateway (SCA)** - where **SCA** stands for **SSH Central Agent** - is a sophisticated, secure, multi-level SSH access system. It allows users to connect to remote hosts via a centralized jump host infrastructure while maintaining access to both local and remote SSH keys through a custom agent multiplexer.

The system implements SSH agent multiplexing to combine local and remote SSH keys (e.g., a local YubiKey agent and a remote server agent) into a single socket, allowing users to maintain their authentication while accessing different security levels.

## Architecture
The system relies on three main pillars:

1.  **Level-Based Access Control**: Users are assigned security levels (0-3) that determine which jump hosts they can access. Access is enforced via specific jump hosts (e.g., `sca-jmp-level1`).
2.  **SSH Agent Multiplexing**: The `sshagentmux.py` Python daemon acts as a proxy, combining multiple SSH agents into a single socket. This allows authentication challenges to be satisfied by keys from either source.
3.  **Dynamic Configuration**: The system uses Ansible and Jinja2 templates to generate split SSH config files (`config_single` for Host blocks, `config_match` for Match blocks) that are included from `~/.ssh/config` alongside per-host files from `hosts/`.

### Key Architecture Patterns
-   **Socket-based Communication**: Uses Unix sockets for SSH agent communication (`~/.ssh/scadev-agent.sock`, `~/.ssh/scadev-mux.sock`).
-   **Multi-level Jump Hosts**: `sca-jmp-level0` through `sca-jmp-level3`.
-   **Host Aliasing**: Multiple aliases per host for different connection modes (`*_my`, `*_local`, `*_org`, `*_mux`, `*_direct`).
-   **Environment Variable Passing**: Uses `SCA_*` environment variables for configuration state.

## Key Components & File Structure

### Core Scripts
-   **`sca`** (SSH Central Agent): Python entry point. It sets up the environment, starts `sshagentmux.py`, and manages the SSH subshell.
-   **`sca.sh`**: Legacy bash entry point generated from templates for compatibility.
-   **`sshagentmux.py`**: The core logic for the agent multiplexer. It implements the SSH agent protocol to forward signing requests to the appropriate upstream agent.
-   **`functions.sh`** - Shell functions for host management (list, find, add, connect).
-   **`addhost`** - Script to add new hosts to the configuration.

### Configuration Management
-   **`sca/install.py`**: Installer (`python3 -m sca.install [--check] [--diff]`): renders templates via `sca/template.py` with variables from `sca/localvars.py`, updates rc files, bindir links and `~/.ssh/config` includes.
-   **`playbook.yml`**: Legacy Ansible equivalent of the installer, kept until it is retired; must produce identical files.
-   **`config_single`**: **Generated** SSH config with Host blocks (sca-key, jump levels, wildcard suffix patterns). Loaded first via `~/.ssh/config`. **Do not edit directly.**
-   **`config_match`**: **Generated** SSH config with Match blocks (common settings for tagged hosts). Loaded last via `~/.ssh/config`. **Do not edit directly.**
-   **`hosts/`**: Directory containing individual host configuration files (plain `ssh_config`, private, gitignored). Loaded between `config_single` and `config_match`.
-   **`localvars.yml`**: Local variable overrides for Ansible deployment.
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
This is the primary tool for interaction. It creates a subshell with `SSH_AUTH_SOCK` pointing to the multiplexer.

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

# Start and wait for connection (useful for background agents)
./sca --wait

# Same, but never give up: a failed setup or restart waits (5s, doubling to
# 60s) and tries again; only the setup is retried, never ssh's exit code
./sca --wait --retry

# Kill all agents and remote connections
./sca --kill

# Leave the agent running after ssh or the subshell exits (default: a run
# that started the agent stops it again on exit)
./sca --keep <hostname>

# Log every sign request the multiplexer answers: which key from which agent
# (takes effect when the multiplexer starts; no short form, -v is --version)
./sca --wait --verbose

# Multiplexer is Python only (sshagentmux.py)
```

**Note**: The system automatically multiplexes temporary agents (created from identity files) with the remote agent when both are available. This ensures that both local and remote keys are available through the multiplexed socket.

### Configuration Management
**Important**: `config_single` and `config_match` are generated files. Never edit them directly.
1.  **Modify**: Edit templates (`templates/config_single.j2`, `templates/config_match.j2`), `localvars.yml`, files in `hosts/`, or `playbook.yml`.
2.  **Apply**: Run `python3 -m sca.install` (preview with `--check --diff`) to regenerate the configuration.

Templates are limited to the Jinja subset `sca/template.py` renders (`{{ name.attr }}`, `if [not] name`/`else`, `for … in name` with `loop.last`, comments). Derived values belong in `sca/localvars.py:derive_facts` and the matching `set_fact` tasks in `playbook.yml`.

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
the private key of the certified key (from the agent or the file). Server side:
`sca-server/README.md`.

### Adding a New Host
1.  Create or edit a file in `hosts/`.
2.  Follow the `addhost` pattern: `Host <name> <name>_* sca-<name> sca-<name>_*`, `Tag sca-host`, `Tag File-<file>` (format and suffixes: `README.md`, "Host Entries").
3.  No regeneration needed: `hosts/*` is included live by `~/.ssh/config`.

## Environment Variables
Key environment variables used throughout the system:
-   `SCA_SUBSHELL`: Indicates running in sca subshell (e.g., `SCA-KEY`).
-   `SCA_LEVEL`: The current user's security level (0-3).
-   `SCA_USER`: Remote username.
-   `SCA_JUMPHOST`: Current jump host.
-   `LOCAL_SSH_AUTH_SOCK`: Original SSH agent socket.
-   `MUX_SSH_AUTH_SOCK`: Multiplexed agent socket.
-   `SCA_SSH_AUTH_SOCK`: Remote agent socket.
-   `SCA_CERT_FILE`: SSH certificate file (`none` disables certificates).

## Security & Debugging

### Security Considerations
-   **Never log or expose SSH agent sockets or key material.**
-   User level permissions are enforced at the jump host level.
-   All connections route through controlled jump hosts.

### Debugging
-   **Verbose Output**: Use `./sca --debug` or `./sca -d` to see script execution flow.
-   **Agent Status**: Check `ssh-add -l` inside the subshell to see available keys.
-   **Socket Check**: Monitor socket files in `~/.ssh/scadev-*`.
-   **Multiplexer Logs**: `sshagentmux.py` logs to stderr. Check for "SSH_AGENT_ERROR" or signing failures.
-   **SSH Config Test**: `ssh -G <hostname>` (uses `~/.ssh/config` which includes all SCA config files)
-   **Identity File Detection**: If no local agent is found, the script automatically looks for identity files. It checks:
    1. The key specified in `my_ssh_key` from the SSH config (if set in `localvars.yml`)
    2. Standard locations: `~/.ssh/id_ed25519`, `~/.ssh/id_rsa`, `~/.ssh/id_ecdsa`

## Deep Dive: sshagentmux.py

The `sshagentmux.py` script is the heart of the multi-agent capability. It acts as a transparent proxy that sits between the SSH client and two upstream agents.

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

## Using ssh-agent-mux (Rust)

**Note**: Rust multiplexer support is currently only available in the legacy bash version (`sca.sh`). The Python version (`sca`) only supports the built-in Python multiplexer.

The legacy bash `sca.sh` script supports using `ssh-agent-mux` (a Rust-based alternative) instead of the built-in Python multiplexer. This is recommended for better performance and stability.

`ssh-agent-mux` combines multiple SSH agents' keys into a single agent, allowing you to use keys from different sources (like 1Password, YubiKey, or standard ssh-agent) simultaneously.

### Installation

**Option 1: From crates.io (recommended)**
```bash
cargo install ssh-agent-mux
```

**Option 2: Binary releases**
Download from [GitHub releases](https://github.com/overhacked/ssh-agent-mux/releases)

**Option 3: Build from source**
```bash
git clone https://github.com/overhacked/ssh-agent-mux.git
cd ssh-agent-mux/
cargo build --release
# Binary will be at target/release/ssh-agent-mux
```

### Configuration

Create `~/.config/ssh-agent-mux/ssh-agent-mux.toml`:

```toml
# Socket paths of upstream SSH agents to combine keys from
# The order affects which key is tried first for authentication
agent_sock_paths = [
    # Your local SSH agent (check with: echo $SSH_AUTH_SOCK)
    "~/.ssh/agent.sock",  # Replace with your actual local agent path
    # The remote agent from ssh-secure-gateway
    "~/.ssh/scadev-agent.sock",
]

# ssh-agent-mux's own socket path (default: ~/.ssh/ssh-agent-mux.sock)
# Your SSH client will connect to this socket
listen_path = "~/.ssh/ssh-agent-mux.sock"

# Log level: error, warn, info, or debug
log_level = "warn"
```

**Important**: 
- Use absolute paths or `~` for home directory
- The order of `agent_sock_paths` determines which keys are tried first
- Replace the first agent path with your actual local agent socket (find it with `echo $SSH_AUTH_SOCK`)

### Running the Service

**macOS:**
```bash
# Install and start the service (auto-starts on installation)
ssh-agent-mux --install-service
```

**Linux (systemd):**
```bash
# Install the service
ssh-agent-mux --install-service

# Enable and start the service
systemctl --user enable --now ssh-agent-mux.service
# OR
ssh-agent-mux --restart-service
```

### Usage in sca

**Note**: The Python version of `sca` currently only supports the built-in Python multiplexer (`sshagentmux.py`). Rust multiplexer support (`ssh-agent-mux`) is not yet implemented in the Python port.

The Python implementation always uses the embedded Python multiplexer. If you need Rust multiplexer support, use the legacy bash version (`sca.sh`).

### Verifying Setup

Check that ssh-agent-mux is running:
```bash
# Check if the process is running
pgrep -x ssh-agent-mux

# List keys available through ssh-agent-mux
SSH_AUTH_SOCK=~/.ssh/ssh-agent-mux.sock ssh-add -l
```

### Configuring Logging (macOS)

By default, `ssh-agent-mux` on macOS logs to the system log. To enable file-based logging for easier access, edit the launchd plist file:

**Edit `~/Library/LaunchAgents/net.ross-williams.ssh-agent-mux.plist`** and add these keys inside the `<dict>` section:

```xml
<key>StandardOutPath</key>
<string>/Users/YOUR_USERNAME/Library/Logs/ssh-agent-mux.log</string>
<key>StandardErrorPath</key>
<string>/Users/YOUR_USERNAME/Library/Logs/ssh-agent-mux.err.log</string>
```

Replace `YOUR_USERNAME` with your actual username, or use `$HOME`:

```bash
# Quick way to add logging to the plist
PLIST=~/Library/LaunchAgents/net.ross-williams.ssh-agent-mux.plist
if [ -f "$PLIST" ]; then
    # Backup first
    cp "$PLIST" "$PLIST.bak"
    
    # Add logging paths (insert before closing </dict>)
    sed -i '' '/<\/dict>/i\
    <key>StandardOutPath</key>\
    <string>'"$HOME"'/Library/Logs/ssh-agent-mux.log</string>\
    <key>StandardErrorPath</key>\
    <string>'"$HOME"'/Library/Logs/ssh-agent-mux.err.log</string>
    ' "$PLIST"
    
    # Restart the service
    launchctl kickstart -k gui/$(id -u)/net.ross-williams.ssh-agent-mux
fi
```

After adding these keys, you can easily view logs with:
```bash
tail -f ~/Library/Logs/ssh-agent-mux.log
tail -f ~/Library/Logs/ssh-agent-mux.err.log
```

### Debugging

**View logs:**

**macOS (launchd):**
```bash
# Check service status
launchctl list | grep ssh-agent-mux

# View logs (stdout/stderr go to system log)
log stream --predicate 'process == "ssh-agent-mux"' --level debug

# Or view recent logs
log show --predicate 'process == "ssh-agent-mux"' --last 1h

# Alternative: if running manually, logs go to stderr
# You can redirect to a file when starting:
# ssh-agent-mux 2>> ~/.config/ssh-agent-mux/ssh-agent-mux.log
```

**Linux (systemd):**
```bash
# Check service status
systemctl --user status ssh-agent-mux

# View logs
journalctl --user -u ssh-agent-mux

# Follow logs in real-time
journalctl --user -u ssh-agent-mux -f

# View logs with more detail
journalctl --user -u ssh-agent-mux -n 100
```

**Increase log verbosity:**

Edit `~/.config/ssh-agent-mux/ssh-agent-mux.toml` and set:
```toml
log_level = "debug"
```

Then restart the service:
```bash
# macOS
launchctl kickstart -k gui/$(id -u)/net.ross-williams.ssh-agent-mux

# Linux
systemctl --user restart ssh-agent-mux
```

**Common issues:**
- If keys aren't showing up, verify all `agent_sock_paths` are correct and accessible
- Ensure `~/.ssh/scadev-agent.sock` exists when `sca` is running
- Check that your local agent socket path is correct (it may change on macOS)
