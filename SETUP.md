# Setup Guide: Private Hosts Repository

This repository is public. Your host entries (names, addresses, ports) are not: they live
in the `hosts/` directory, which is gitignored here. This guide covers how a team shares
that directory through a private repository.

Installing the client itself is described in [README.md](README.md#installation); the
format of a host entry in [README.md](README.md#host-entries).

## Layouts

Run these from the repository root (recommended: `~/.ssh/sca`).

**Option A: clone the private repository as `hosts`**

```bash
git clone ssh://git@git.example.com/your-project/ssh-central-agent-hosts.git hosts
```

**Option B: clone it elsewhere and symlink**

```bash
git clone ssh://git@git.example.com/your-project/ssh-central-agent-hosts.git ~/sca-hosts
ln -s ~/sca-hosts hosts
```

**Option C: empty directory** (no private repository yet)

```bash
mkdir hosts
```

You can turn it into a repository later (`git init` inside `hosts/`).

Do not copy a hosts directory between machines; clone it, so that everyone gets updates.

## Directory Structure

```
~/.ssh/sca/                  # this repository
├── hosts/                   # private repository (clone or symlink), gitignored
│   ├── kunden               # default file for `sca --add` and `./addhost`
│   ├── customer-a           # one file per customer or group
│   └── internal
├── localvars.yml            # your settings, gitignored
├── install.py
├── templates/
└── ...
```

Each file in `hosts/` is a plain `ssh_config` file with one `Host` block per host. The file
name is free; it appears in the entry as `Tag File-<file>`.

## Updating

**This repository:**

```bash
cd ~/.ssh/sca
git pull
./install.py --check --diff   # preview
./install.py
```

**The hosts repository:**

```bash
cd ~/.ssh/sca/hosts    # also works through the symlink
git pull
```

No installer run is needed after a hosts update: `~/.ssh/config` includes `hosts/*` and
ssh reads it on every connection.

## Notes

- Never commit host entries or `localvars.yml` to the public repository.
- Both repositories are updated independently.
- The installer adapts to the location of the checkout; `~/.ssh/sca` is the recommended one.
