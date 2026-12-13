# SSH Central Agent (SCA)

**SCA** stands for **SSH Central Agent** - a sophisticated SSH gateway system that provides secure, multi-level SSH access to remote hosts through a centralized jump host infrastructure.

## What is SCA?

The **SSH Central Agent (SCA)** is a gateway system that:

- **Centralizes SSH agent management** - Combines local and remote SSH keys into a single, unified agent
- **Provides multi-level access control** - Routes connections through security-level-based jump hosts (levels 0-3)
- **Enables seamless authentication** - Allows you to use keys from different sources (local YubiKey, remote server agents, etc.) simultaneously
- **Manages secure connections** - Handles SSH agent forwarding and multiplexing automatically

The `sca` command creates a subshell environment where your SSH client can access both local and remote SSH keys through a single agent socket, making it easy to connect to hosts across different security zones without manually managing multiple SSH agents.

## Use Case: Centralized YubiKey Access via SSH Gateway

A common enterprise deployment pattern involves:

1. **Key server**: One central server (`sca-key`) that holds the hardware-backed SSH keys (YubiKeys and/or a vTPM), one set of keys per security level, and serves them through an SSH agent per level
2. **SSH Gateway Hosts**: Multi-level jump hosts (`sca-jmp-level1`, `sca-jmp-level2`, `sca-jmp-level3`) that route connections to protected infrastructure based on security levels
3. **Local Agent Access**: Users log in to the key server with their own key. The key server forwards the agent socket of their security level to their local machine

### How It Works

When you run `sca`, it:
- Connects to the key server using your local credentials and reads your security level from your groups there (`level-1` … `level-3`)
- Forwards the key server's agent for that level to a local socket (`~/.ssh/scadev-agent.sock`). Signing requests go to the remote YubiKey(s) or vTPM
- Multiplexes this remote agent with your local agent (`~/.ssh/scadev-mux.sock`), giving you access to both sets of keys seamlessly
- Points the `sca-jump` alias at the jump host of your level, so hosts that are not directly reachable are reached through it

**Multiple keys per level**: A level can have several keys (several YubiKeys, a vTPM key, or both). All of them become available through the forwarded agent socket. This allows for redundancy, different key types, or a migration from one to the other.

### Benefits

- **Centralized Security**: YubiKeys remain physically secured at the key server, never leaving the controlled environment
- **Multi-Level Architecture**: Different security levels (1-x) can have their own YubiKey(s), allowing for granular access control and separation of concerns
- **Scalable Key Management**: Each level can have one or more YubiKeys, supporting redundancy, different key types, or multiple security roles
- **No Physical Access Required**: Users don't need direct physical access to the YubiKeys - authentication happens remotely through the gateway
- **Seamless Experience**: Once connected via `sca`, you can use YubiKey-protected keys just like local keys - no manual intervention needed
- **Multi-User Access**: Multiple authorized users at the same security level can access the same secure keys simultaneously through their own gateway connections
- **Audit Trail**: All authentication attempts go through the centralized gateway, providing better security monitoring and logging
- **Key Protection**: Private keys never leave the secure server - only signing operations are forwarded, keeping the actual key material safe

This architecture is ideal for organizations that need to provide secure SSH access to sensitive infrastructure while maintaining strict control over hardware security keys across multiple security levels.

## Deployment Overview

A complete deployment has four roles. This repository contains the client and the
templates for the server side.

```
your machine                key server (sca-key)                 jump hosts              targets
────────────                ────────────────────                 ──────────              ───────
sca ── ssh (your key) ────► sshd: account + groups level-N
   ◄── agent socket ─────── agent per level (YubiKey / vTPM)
   ◄── certificate ──────── user CA (optional)

ssh <host> ─────────────────────────────────────────────────────► sca-jmp-levelN ───────► <host>
            (signed by the level key through the forwarded agent)
```

| Role | What it does | Set up with |
|---|---|---|
| **Client** (your machine) | runs `sca`, merges local and remote agent | this README, [Quick Start](#quick-start) |
| **Key server** | user accounts, level groups, agent per level, optional user CA | [sca-server/README.md](sca-server/README.md) |
| **Jump hosts** (one per level) | SSH hop into the protected networks | [sca-server/README.md](sca-server/README.md#jump-hosts) |
| **Targets** | the hosts you administer; they trust the level keys or the user CA | [sca-server/README.md](sca-server/README.md#targets) |

Admins: [docs/architecture.md](docs/architecture.md) has the full picture (YubiKey hub,
vTPM backend, user CA, relay to the jump hosts). The recipes in [docs/](docs/) show one
concrete way to build each machine.

Order for a new deployment:

1. Admin: set up the key server (and the vTPM backend, if used).
2. Admin: set up the jump hosts and roll the level public keys (or the user CA) out to the targets.
3. Admin: create an account on the key server for each user, with the user's public key
   and the level groups.
4. User: install the client (below) and add host entries.

**You only want to use an existing deployment?** Then you need step 4 only. Ask your
admin for: the address and port of the key server, your username there, and access to
the private hosts repository (if your team has one). Send the admin the public key you
will log in with.

**Interested in Enterprise Deployment?**

If your company is interested in implementing this SSH gateway architecture with centralized YubiKey management, we can help with setup and deployment. Please contact us for assistance with:

- Architecture design and planning
- Jump host and YubiKey server configuration
- Security level implementation
- Custom deployment requirements

## Quick Start

### Prerequisites

On your machine (macOS or Linux):

- **Python 3.12 or later** (`python3 --version`). No pip packages are needed.
- **OpenSSH 9.4 or later** (`ssh -V`). The generated config uses `Tag` and `Match tagged`.
- **socat**. Host entries first try a direct connection with `socat` and fall back to the jump host.
- **An account on the key server**, with your public key and a level group (see
  [Deployment Overview](#deployment-overview)).

1. **Generate an SSH key** (if you don't have one):

```bash
# Standard key
ssh-keygen -t ed25519 -C your_email@example.com -f ~/.ssh/id_ed25519 -N yourpassword

# Or with YubiKey
ssh-keygen -t ecdsa-sk -O no-touch-required -C "your_email@example.com (notouch+passphrase)" -f ~/.ssh/id_your_sk

# Recommended: Create a dedicated key for SCA connections
ssh-keygen -t ed25519 -C "sca-connection" -f ~/.ssh/id_ed25519_sca -N yourpassword
```

2. **Ensure your SSH agent is running** (optional):

```bash
# Check if agent is running
ssh-add -l

# If not, start it
eval $(ssh-agent)

# Add your key
ssh-add ~/.ssh/id_ed25519
```

**Note**: If you don't have a local SSH agent running, `sca` will automatically detect and use identity files (like `~/.ssh/id_ed25519`) by creating a temporary agent. This ensures you only need to enter your passphrase once.

### Installation

**Recommended location:** Check out the repository in `~/.ssh/sca`. The installer will adapt to any location, but `~/.ssh/sca` is the recommended path.

**First-time setup:**

1. **Clone the repository:**
   ```bash
   git clone https://github.com/styliteag/ssh-central-agent ~/.ssh/sca
   # or: git clone git@github.com:styliteag/ssh-central-agent.git ~/.ssh/sca
   cd ~/.ssh/sca
   ```

2. **Create the hosts directory:**
   The `hosts` directory holds your host entries (see [Host Entries](#host-entries)). It
   is private and not part of this repository. It can be:
   - A clone of or a symlink to a private repository (recommended for teams, see [SETUP.md](SETUP.md))
   - An empty directory that you fill yourself
   
   ```bash
   # Option 1: Create empty directory
   mkdir hosts
   
   # Option 2: Clone private repo as hosts directory
   git clone <private-hosts-repo-url> hosts
   ```

3. **Configure your settings** (required):
   ```bash
   cp localvars-example.yml localvars.yml
   ```
   Edit `localvars.yml`. The example file contains placeholders; nothing connects until
   you replace them:

   | Setting | Meaning |
   |---|---|
   | `sca_key_server` | host or `host:port` of the key server, or a list tried in order (required) |
   | `sca_key_server_port` | port for entries without `:port` (required) |
   | `remote_username` | your username on the key server and the jump hosts (required) |
   | `my_ssh_key` | key file for the key server login, e.g. `~/.ssh/id_ed25519_sca` (optional) |
   | `bindir`, `bindir_become` | where the `sca` command is linked (default `/usr/local/bin`); set `bindir_become: True` if that needs sudo |

   The other settings are explained in `localvars-example.yml`.

4. **Run the installer** (Python stdlib only, no Ansible needed):
   ```bash
   ./install.py --check --diff   # preview, writes nothing
   ./install.py
   ```
   `ansible-playbook playbook.yml` still works and produces the same files.

   The installer changes files outside the repository. Run the preview first. It:
   - Generates `sca.py`, `sca.sh`, `config_single` and `config_match` in the repository
   - Links `sca` and `sca.sh` into `bindir` (must be in your `PATH`)
   - Adds three `Include` lines to `~/.ssh/config` (load order: `config_single` → `hosts/*` → `config_match`)
   - Adds a marked block to `~/.zshrc` and `~/.bashrc` if they exist (see [Shell Integration](#shell-integration)); a backup copy ending in `~` is kept

   Run it again after every `git pull` and after every change to `localvars.yml`.

5. **Check the result:**
   ```bash
   sca --version                                        # the command is in your PATH
   ssh -G sca-key | grep -E '^(user|hostname|port) '    # shows your key server and username
   sca -s                                               # connects; asks for your key passphrase
   ssh-add -l                                           # inside the subshell: your keys and the level keys
   ```
   `Could not determine your security level` means the login worked but your account on
   the key server has no `level-N` group. `Permission denied` means the key server does
   not know your public key. Ask your admin in both cases.

**Note:** The installer adapts to wherever you've checked out the repository.

### Usage

Start a shell with access to remote keys using the SSH Central Agent:

```bash
sca -s
```

Or use `eval \`sca -e\`` to set the SSH agent in your current shell (similar to `ssh-agent -s`):

```bash
eval `sca -e --key=local`
# Now SSH_AUTH_SOCK is set in your current shell
ssh-add -l  # List available keys
```

**Show version information:**
```bash
sca -v          # Show version and socket paths
sca --version   # Same as above
sca --help      # Show help message
```

**Direct SSH Connection:**

Positional arguments are automatically treated as SSH arguments - `sca` is an SSH tool by default:

```bash
sca user@hostname                    # Connect using multiplexed agent (default)
sca user@hostname ls -l              # Run a command on the host
sca --key=local user@hostname        # Connect using local agent
sca --key=remote user@hostname       # Connect using remote agent
```

SCA options go **before** the hostname. Everything from the hostname on is passed to `ssh` unchanged, so `sca host ls -l` or `sca host -v` behave as with plain `ssh`. An SCA option right after the hostname (`sca host --key=local`) is rejected with a hint.

SSH options placed before the hostname need `--` when they would otherwise be read as SCA options (`-v`, `-l`, `-e`, `-w`, `-s`, `-d`, `-r`, `-h`). Using `--` is always safe:

```bash
sca --key=remote -- -p9922 root@10.20.3.254 hostname
sca --key=local -- -o StrictHostKeyChecking=no user@host
sca --key=mux -- -p9922 -v user@hostname
```

All arguments after `--` are passed directly to `ssh`, so you can use any SSH options:

```bash
sca --key=local -- -p9922 -v user@hostname
sca --key=mux -- user@hostname "command to run"
```

**Subshell Mode:**

Use `-s` or `--shell` to open a subshell with the MUX agent environment set, instead of connecting to a host:

```bash
sca -s                               # Open subshell with MUX agent environment
sca --shell                          # Same as above
sca --shell --key=local              # Subshell with local agent only
```

With `--key`, the subshell's `SSH_AUTH_SOCK` is the chosen agent. Hosts whose SSH config sets `IdentityAgent` (the SCA hosts and jump hosts) still use the multiplexed agent.

### Command Options

**Key Selection** (`--key` applies to direct connections, to `-e` and to the subshell):
```bash
sca --key=local user@host    # Local agent only
sca --key=remote user@host   # Remote agent only
sca --key=mux user@host      # Multiplexed agent (local + remote, default)
```

**Host Management:**
```bash
sca --list              # List all configured hosts
sca --find hostname     # Find and display information about a specific host
sca --add hostname      # Add a new host to the configuration
```

**Direct SSH Connection (default):**
```bash
sca user@host                          # Connect using multiplexed agent (default)
sca user@host ls -l                    # Everything after the host is passed to ssh
sca --key=local user@host              # Connect using local agent
sca --key=remote user@host             # Connect using remote agent
sca --key=remote -- -p9922 root@10.20.3.254 hostname  # Use -- for SSH options starting with -
sca --key=mux -- -p9922 user@host     # Connect using multiplexed agent with options
```

When ssh or the subshell exits, sca stops the agent it started for that run.
An agent that was already running is reused and left alone. `--keep` leaves a
newly started agent running, so later `sca` calls reuse it without asking for
the key again.

**Subshell Mode:**
```bash
sca -s                                 # Open subshell with MUX agent environment
sca --shell                            # Same as above
sca --shell --key=local                # Subshell with local agent only
```

**Advanced Options:**
```bash
sca -s                  # Open a subshell with the MUX agent environment set
sca -e --key=local      # Output env vars for eval (use with eval \`sca -e --key=local\`)
sca --wait              # Run in background and monitor connection, restart if needed
sca --wait --retry      # Same, but a failed setup or restart waits and tries again
sca --kill              # Kill all agents and connections, remove socket files
sca --keep user@host    # Leave the agent running after ssh or the subshell exits
sca -d                  # Enable debug mode (verbose output)
sca --wait --verbose    # Log every sign request: which key from which agent
sca -r                  # Reverse the order of agents when multiplexing
sca -l 2                # Set security level (0-3, default: auto-detect)
sca -v, --version       # Show version information and exit
sca -h, --help          # Show help message and exit
```

**Combined Options:**
```bash
sca -dr --key=local     # Debug mode + reverse agent order
sca --wait --key=local  # Background monitoring mode
```

## Host Entries

Host entries are ordinary `ssh_config` blocks in files under `hosts/`. One file per
customer or group is a good layout; the default file is `hosts/kunden`. ssh reads
`hosts/*` on every connection, so a new entry works at once, without the installer.

```
Host web1 web1_* sca-web1 sca-web1_*
    user root
    hostname 192.0.2.10
    port 22
    Tag sca-host
    Tag File-kunden
```

- The `Host` line must list all four patterns. `web1_*` and `sca-web1_*` make the suffixes below work.
- `Tag sca-host` applies the common SCA settings from `config_match`: the multiplexed
  agent, the SSH certificate, and "try direct, else through `sca-jump`".
- `Tag File-<file>` names the file the entry is in.

Create an entry by hand or with:

```bash
sca --add web1                               # appends to hosts/kunden: root@web1, port 22
./addhost [file] name [ip] [port] [user]     # from the repository root, all fields
sca --find web1                              # show the entry
ssh -G web1 | grep -E '^(user|hostname|port) '   # what ssh will use
```

Then connect with `sca web1`, or with plain `ssh web1` inside `sca -s`.

### Suffixes

Add a suffix to the host name to change how one connection is made. The host entry stays
the same.

| Suffix | Effect |
|---|---|
| `web1` | default: multiplexed agent; direct if reachable, else through the jump host |
| `web1_direct` | no jump host and no proxy command |
| `web1_jump` | always through the jump host (`ProxyJump sca-jump`) |
| `web1_nojump` | no `ProxyJump` |
| `web1_proxy` | through the jump host with `ProxyCommand` (`ssh -W`) |
| `web1_noproxy` | no `ProxyCommand` |
| `web1_my` | direct if reachable, else through the jump host |
| `web1_local` | your local agent; forwards the remote agent to the host |
| `web1_remote` | the remote agent only, also forwarded to the host |
| `web1_mux` | the multiplexed agent, also forwarded to the host |
| `web1_org` | the agent in `$ORG_SSH_AUTH_SOCK` |

`sca-jump` is the jump host of your security level. `sca` sets this alias on its first run.

## Python and Bash Entrypoints

The installer generates two entrypoints:
- **`sca`** → Python implementation (generated from `templates/sca.py.j2`)
- **`sca.sh`** → Legacy bash implementation (generated from `templates/sca.sh.j2`)

Use `sca`. Keep `sca.sh` only for legacy workflows or comparison.

## SSH Agent Multiplexing

The system uses the built-in Python multiplexer (`sshagentmux.py`) to combine local and remote SSH agents into a single socket. No external multiplexer is supported.

## SSH Certificates

If the key server offers certificates (see [sca-server/README.md](sca-server/README.md#ssh-user-certificates-optional)),
`sca` fetches one for the key you log in to the key server with and stores it in
`~/.ssh/scadev-cert.pub` (setting `sca_cert_file`, `none` disables it). The certificate is
valid for at most 12 hours; `sca` renews it when it is older than 6 hours: on start, when it
reuses a connection, and in `--wait` mode. Its principals are your groups on the key server,
so a target can trust a group (`cert-authority,principals="customer-a" …`) instead of keys.

The SCA hosts use it through `CertificateFile` in `config_match` (ssh ignores a missing file).
Failures only log a warning; the level keys keep working.

```bash
ssh-keygen -L -f ~/.ssh/scadev-cert.pub   # principals and validity
```

## Shell Integration

The installer adds this block to `~/.zshrc` and `~/.bashrc`, between
`(sca-ssh-gateway) ANSIBLE MANAGED BLOCK` markers. You do not need to add it yourself. It
is shown here so you know what it does: inside an `sca` subshell it marks the prompt and
points `SSH_AUTH_SOCK` at the SCA agent; outside it remembers your own agent.

```bash
# SCA-KEY subshell integration (SSH Central Agent)
if [ -n "$SCA_SUBSHELL" ] ; then
  PS1="$PS1($SCA_SUBSHELL) "
  if [ -n "$MUX_SSH_AUTH_SOCK" ] ; then
    export SSH_AUTH_SOCK=$MUX_SSH_AUTH_SOCK
  elif [ -n "$SCA_SSH_AUTH_SOCK" ] ; then
    export SSH_AUTH_SOCK=$SCA_SSH_AUTH_SOCK
  fi
else
  export LOCAL_SSH_AUTH_SOCK=$SSH_AUTH_SOCK
fi
```

## Troubleshooting

**Check agent status:**
```bash
ssh-add -l
```

**View socket files:**
```bash
ls -la ~/.ssh/scadev-*
```

**Kill and restart:**
```bash
sca --kill
sca
```

## Documentation

See [AGENTS.md](AGENTS.md) for detailed documentation including:
- Architecture overview
- Configuration management
- Debugging guide
- Multiplexer details (Python only)

The server side (key server with YubiKeys and/or a vTPM backend, per-level agent mux,
installation) is documented in [sca-server/README.md](sca-server/README.md).

For admins, in [docs/](docs/):

| Document | Content |
|---|---|
| [architecture.md](docs/architecture.md) | all roles, trust and data flow |
| [recipe-key-server.md](docs/recipe-key-server.md) | building the key server |
| [recipe-yubikeys.md](docs/recipe-yubikeys.md) | preparing the YubiKeys, USB hub |
| [recipe-vtpm-backend.md](docs/recipe-vtpm-backend.md) | the vTPM VM and the rules for its TPM state |
| [recipe-jump-hosts.md](docs/recipe-jump-hosts.md) | creating and replacing jump hosts |
| [operations.md](docs/operations.md) | what each restart breaks, maintenance order, server troubleshooting |
| [move-key-server.md](docs/move-key-server.md) | moving the key server to a new machine |

## macOS Notes

`sca` needs OpenSSH 9.4 or later. Check which `ssh` is first in your `PATH`:

```bash
which ssh
ssh -V
# Should show: OpenSSH_9.4 or later
```

If the built-in OpenSSH is older, install a newer one (e.g. `brew install openssh`) and
use its `ssh-agent` as well:

```bash
pkill ssh-agent
eval $("$(brew --prefix)/bin/ssh-agent")
ssh-add ~/.ssh/id_xx_sk
```
