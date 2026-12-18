# sca-server: the key server behind `sca`

The `sca` client (repository root) forwards one agent socket from the **key server**
(`sca-key` in the client config) to the user's machine. This directory holds the server
side: how the key server serves hardware-backed SSH keys per **security level**, from
YubiKeys and/or from a vTPM backend, merged into one agent per level.

Everything here is templates and documentation. Nothing installs itself: `render.py`
writes rendered files to `out/`, you copy them by hand.

```
client (sca)                key server                                       vTPM backend (optional)
────────────                ──────────                                       ───────────────────────
ssh -L …:/home/<user>/yubikey-agent.sock ──► ~/yubikey-agent.sock (symlink set by bash.bashrc)
                                                 │
                                                 ▼
                                    /run/sca-mux/level-N/agent.sock  (group level-N, 0660)
                                    sca-mux@N  (sshagentmux.py --listen, read-only)
                                      ├─ vtpm:    /run/sca-mux/vtpm-N/agent.sock
                                      │           sca-vtpm-bridge@N (socat) → vtpm-connect N → ssh ──► sshd: forced socat
                                      │                                                                │
                                      │                                         sca-agent-ro@N (read-only mux, sign log)
                                      │                                         sca-agent@N (ssh-agent + tpm2-pkcs11) → vTPM
                                      └─ yubikey: /run/yubikey-agent/yubikey-agent-levelN.sock
                                                  yubikey-agent-levelN → pcscd → YubiKey (local USB or USB-over-IP)
```

You can run the key server with YubiKeys only, vTPM only, or both (both: e.g. during a
migration). The mux takes any number of upstream agents per level.

## Contract with the client (do not rename)

| Item | Value |
|---|---|
| Level query | `ssh -o SetEnv=SCA_NOLEVEL=1 sca-key groups` → the user's groups `level-1` … `level-N` |
| Agent session | `ssh -L <local>:/home/<user>/yubikey-agent.sock -o SetEnv=SCA_LEVEL=N sca-key ragent <info>` |
| Environment | only `SCA_LEVEL`, `SCA_NOLEVEL` (sshd `AcceptEnv … SCA_LEVEL SCA_NOLEVEL SCA_LOCALUSER`, no wildcard) |
| Command word | `ragent` (the client cleans up processes matching `" ragent "`) |
| Socket path | `/home/<user>/yubikey-agent.sock` (a symlink, the name is historic) |
| Certificate (optional) | `ssh -o SetEnv=SCA_NOLEVEL=1 sca-key sca-cert` with public keys on stdin → one certificate line on stdout |

## Security model

| Hop | Protection |
|---|---|
| Key server login | user's own SSH key |
| Mux socket | Unix group `level-N` (file permissions); a level-2 user cannot open the level-3 socket |
| Mux | only list and sign; add, remove and lock are refused; signs are logged with user and pid |
| Bridge socket | 0600, only the level's mux user |
| Tunnel to backend | own key per level, pinned host key, `from=<key server>`, forced `socat`, no shell, no PTY, no forwarding |
| Backend | read-only mux in front of each agent; one user, store and PIN per level |
| Private keys | YubiKey: never leave the card. vTPM: stored wrapped by the TPM; only this TPM can use them |

Rules that keep the levels apart:

- **Root on the backend can use every level.** Allow only top-level keys (or admin keys)
  in the backend's `/root/.ssh/authorized_keys`, never a level-1/level-2 key, and restrict
  them with `from="<key server>"`. The same applies to root on the key server.
- The vTPM state and the PIN files are part of every backup, snapshot and clone of the
  backend VM. Whoever can read those can copy the keys. Exclude the VM from backups or
  limit backup access accordingly.
- Users get the highest level they are a member of (`SCA_LEVEL` can pick a lower one).

## Files

| Path | Purpose |
|---|---|
| `config.example.env` | settings (copy to `config.env`, gitignored) |
| `render.py` | renders `*.in` with the settings into `out/` (`@LEVEL@` files once per level) |
| `key-server/sshd_config.sca` | sshd settings the client needs |
| `key-server/ragent` | the session command |
| `key-server/bash.bashrc.sca` | socket selection per level (mux first, YubiKey socket as fallback) |
| `key-server/yubikey-agent-level@LEVEL@.service.in`, `pcscd.service.d/` | YubiKey agents |
| `key-server/sca-mux@.service.in`, `level-@LEVEL@.conf.in` | the per-level mux and its upstream list |
| `key-server/sca-vtpm-bridge@.service.in`, `vtpm-connect.in` | bridge to the vTPM backend |
| `vtpm-backend/sca-agent@.service.in`, `load.in`, `askpass` | ssh-agent per level with the TPM keys |
| `vtpm-backend/sca-agent-ro@.service.in` | read-only mux in front of each backend agent |
| `vtpm-backend/sshd_config.d/…`, `sca-fwd/…` | tunnel login per level |
| `../sshagentmux.py` | the mux itself (same file on key server and backend) |
| `key-server/ca/` | certificate broker, `sca-cert` command, `principals.conf` |
| `manage/sca-manage` | users, keys, groups and jump hosts from one desired-state file |
| `key-server/haproxy/sca-level@LEVEL@.cfg.in` | relay: key server port 990N → level-N jump host (HAProxy) |
| `key-server/contrib/` | examples: `virtualhereclient.service` (USB-over-IP client), `sign-check` (sign test per level and CA) |
| `status/` | optional status page: collector, static page, units (see `status/README.md`) |
| `vtpm-backend/ca/`, `sshd_config.d/61-sca-ca.conf.in`, `sca-fwd/authorized_keys-ca.in` | user CA: signer, CA agent, tunnel login, watch (second look at issued certificates) |

## Installation

Tested with Ubuntu 26.04 (key server) and Debian 13 (backend), OpenSSH 10, Python 3.12+.
Commands run as root. `N` stands for each level (1, 2, 3); repeat per level.

Order: key server (sections 0–2), vTPM backend and mux if used (3–5), verify (6), then
[jump hosts](#jump-hosts) and [targets](#targets), then certificates if used (7–9). After
that the users install the client (root `README.md`).

### 0. Render the files

```sh
cd sca-server
cp config.example.env config.env      # set addresses, prefixes, levels
python3 render.py                     # → out/key-server/…, out/vtpm-backend/…
```

### 1. Key server: base

```sh
apt install openssh-server socat python3
for N in 1 2 3; do groupadd level-$N; done
usermod -aG level-1,level-2,level-3 alice     # a level-3 user: member of all levels up to 3
usermod -aG level-1,level-2 bob               # a level-2 user
```

Each user needs an account on the key server, their public key, and at least one level
group. The client reads the level from the groups; without a `level-N` group it stops with
`Could not determine your security level`. By hand:

```sh
useradd --create-home --shell /bin/bash alice
install -d -m 0700 -o alice -g alice /home/alice/.ssh
install -m 0600 -o alice -g alice alice.pub /home/alice/.ssh/authorized_keys   # the key alice sent you
```

or with [`sca-manage`](#sca-manage-users-keys-groups-jump-hosts), which keeps users, keys and
groups in one file. The shell must be bash: `bash.bashrc.sca` selects the agent socket.
The username is what the user sets as `remote_username` in the client's `localvars.yml`;
the key server's address and sshd port are `sca_key_server` and `sca_key_server_port`.

- Merge `out/key-server/sshd_config.sca` into `/etc/ssh/sshd_config`, `sshd -t`, `systemctl reload ssh`.
- `install -m 0755 out/key-server/ragent /usr/local/bin/ragent`.
- Add `out/key-server/bash.bashrc.sca` to `/etc/bash.bashrc`, above the line that returns
  for non-interactive shells. bash sources it for the `ragent` session as well.

### 2. Key server: YubiKeys (optional)

One YubiKey per level, each with an SSH key in its PIV slot.

1. Attach the cards: locally by USB, or from a USB hub over the network (USB-over-IP,
   e.g. VirtualHere). Secure a network hub: firewall, authentication, no public exposure.
2. `apt install pcscd`; install a `yubikey-agent` build that supports `-cardserial`
   (needed to bind one agent to one card), e.g. the fork
   [styliteag/yubikey-agent](https://github.com/styliteag/yubikey-agent); build steps and a
   check in [`docs/recipe-yubikeys.md`](../docs/recipe-yubikeys.md). Create the key on each card once
   (`yubikey-agent -setup`, card by card).
3. Per level, `/etc/yubikey-agent/levelN.env` (root 0600, not in git):
   ```
   YUBIKEY_SERIAL=<card serial>
   YUBIKEY_NAME=<label shown as key comment>
   ```
4. Install the units and start them:
   ```sh
   install -m 0644 out/key-server/yubikey-agent-levelN.service /etc/systemd/system/
   install -D -m 0644 out/key-server/pcscd.service.d/sca.conf /etc/systemd/system/pcscd.service.d/sca.conf
   systemctl daemon-reload && systemctl enable --now yubikey-agent-level1 yubikey-agent-level2 yubikey-agent-level3
   ls -l /run/yubikey-agent/        # sockets root:level-N 0770
   ```

YubiKeys only? Then sections 3–5 are optional: set `SCA_MUX_ORDER="yubikey"` and still
use the mux (read-only, sign log), or skip it and bash.bashrc uses the YubiKey sockets.

### 3. vTPM backend (optional)

A VM with a TPM 2.0 (e.g. Proxmox vTPM), Debian 13.

```sh
apt install openssh-server socat python3 tpm2-tools libtpm2-pkcs11-1 libtpm2-pkcs11-tools
ls -l /dev/tpmrm0
```

Persistent primary key (once; skip if `tpm2_getcap handles-persistent` already shows it):

```sh
tpm2_createprimary -C o -g sha256 -G ecc -c /root/primary.ctx
tpm2_evictcontrol -C o -c /root/primary.ctx 0x81000001 && rm /root/primary.ctx
```

Per level N: group, user, store, PINs, key:

```sh
groupadd --system sca-lN
useradd --system --gid sca-lN --home-dir /var/lib/sca-vtpm/level-N --create-home \
        --shell /bin/sh --comment "SCA level N vTPM agent and tunnel login" scafwdN
chmod 0700 /var/lib/sca-vtpm/level-N
install -d -m 0700 /etc/sca-agent
( umask 077; openssl rand -hex 16 > /etc/sca-agent/level-N.userpin; openssl rand -hex 16 > /etc/sca-agent/level-N.sopin )
S=/var/lib/sca-vtpm/level-N
runuser -u scafwdN -g tss -- tpm2_ptool init --primary-handle=0x81000001 --path=$S
runuser -u scafwdN -g tss -- tpm2_ptool addtoken --pid=1 --label=sca-level-N \
        --userpin="$(cat /etc/sca-agent/level-N.userpin)" --sopin="$(cat /etc/sca-agent/level-N.sopin)" --path=$S
runuser -u scafwdN -g tss -- tpm2_ptool addkey --label=sca-level-N --key-label=sca-level-N-vtpm-YYYYMM \
        --algorithm=ecc384 --userpin="$(cat /etc/sca-agent/level-N.userpin)" --path=$S
```

Notes: the shell is `/bin/sh` because sshd runs the forced command through the login
shell. The PINs appear briefly in the process list during `tpm2_ptool`; run it on a host
without other users. TPMs do not support Ed25519; use ECDSA P-384 (`ecc384`) or RSA.

Agents, read-only muxes and the tunnel login:

```sh
install -D -m 0755 out/vtpm-backend/load    /usr/local/libexec/sca-agent/load
install -D -m 0755 out/vtpm-backend/askpass /usr/local/libexec/sca-agent/askpass
install -D -m 0644 ../sshagentmux.py        /usr/local/lib/sca-mux/sshagentmux.py
install -m 0644 out/vtpm-backend/sca-agent@.service out/vtpm-backend/sca-agent-ro@.service /etc/systemd/system/
install -m 0644 out/vtpm-backend/sshd_config.d/60-sca-fwd-levelN.conf /etc/ssh/sshd_config.d/
install -d -m 0755 /etc/ssh/sca-fwd     # tunnel keys are added in section 4
systemctl daemon-reload
systemctl enable --now sca-agent@1 sca-agent@2 sca-agent@3 sca-agent-ro@1 sca-agent-ro@2 sca-agent-ro@3
runuser -u scafwdN -- env SSH_AUTH_SOCK=/run/sca-mux-levelN/agent.sock ssh-add -l   # one key per level
sshd -t && systemctl reload ssh
```

Lock down root on the backend (see Security model): only top-level/admin keys in
`/root/.ssh/authorized_keys`, each with `from="<key server address>"`.

### 4. Key server: bridge to the backend

```sh
install -d -m 0755 /etc/sca-mux
for N in 1 2 3; do ssh-keygen -t ed25519 -N '' -C "sca tunnel level $N" -f /etc/sca-mux/tunnel-level$N; done
```

- Pin the backend host key: compare `ssh-keyscan -p <port> <backend>` with the
  fingerprint shown on the backend's console (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`),
  then write the scanned line to `/etc/sca-mux/known_hosts`. Never skip this check.
- On the backend, per level: put the key from `/etc/sca-mux/tunnel-levelN.pub` into
  `out/vtpm-backend/sca-fwd/authorized_keys-levelN` (replace the marker) and install it as
  `/etc/ssh/sca-fwd/scafwdN` (root 0644).
- On the key server:
  ```sh
  install -D -m 0755 out/key-server/vtpm-connect /usr/local/libexec/sca-mux/vtpm-connect
  install -m 0644 out/key-server/sca-vtpm-bridge@.service /etc/systemd/system/
  ```

### 5. Key server: the mux per level

```sh
for N in 1 2 3; do
  useradd --system --gid level-$N --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin scamux$N
  install -m 0644 out/key-server/level-$N.conf /etc/sca-mux/level-$N.conf
done
install -D -m 0644 ../sshagentmux.py /usr/local/lib/sca-mux/sshagentmux.py
install -m 0644 out/key-server/sca-mux@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now sca-vtpm-bridge@1 sca-vtpm-bridge@2 sca-vtpm-bridge@3 sca-mux@1 sca-mux@2 sca-mux@3
```

Optional: name the target hosts in the mux sign log. For logins of OpenSSH 8.9+ clients to 8.9+
servers the mux logs the target's host key; `/etc/sca-mux/target-hosts` (known_hosts format, plain
names, first name shown, read again when it changes) turns it into a name. It only names hosts:
keep it apart from `/etc/sca-mux/known_hosts`, which pins the vTPM backend for the bridges.

Drop `vtpm` or `yubikey` lines from `/etc/sca-mux/level-N.conf` if you have only one
source (and skip the bridge units without a backend).

### 6. Verify

Run as an unprivileged member of the level, e.g. `runuser -u nobody -g level-N --`:

```sh
SSH_AUTH_SOCK=/run/sca-mux/level-N/agent.sock ssh-add -l    # all keys of level N, in SCA_MUX_ORDER
SSH_AUTH_SOCK=/run/sca-mux/level-N/agent.sock ssh-add -D    # must fail: "Failed to remove all identities"
```

- A member of level N−1 only: opening `/run/sca-mux/level-N/agent.sock` → `Permission denied`.
- Sign test: `ssh-keygen -Y sign -f <public key file> -n test < file`, then `ssh-keygen -Y verify`.
- Stop `sca-vtpm-bridge@N`: the mux keeps serving the YubiKey key; start it again.
- From a client: `sca` shows the keys of the user's level; log in to a target with each key.
- `journalctl -u sca-mux@N` logs each sign with key, source agent, user and pid.

## Jump hosts

A jump host is the SSH hop from the user's machine into the networks of one level. The
client config (`templates/config_single.j2`) fixes where it looks for them:

| Client alias | Address | Port |
|---|---|---|
| `sca-jmp-level1` | key server address | 9901 |
| `sca-jmp-level2` | key server address | 9902 |
| `sca-jmp-level3` | key server address | 9903 |

The user's level decides which one the alias `sca-jump` points to. Users log in with
`remote_username`, so the account names on the jump hosts are the same as on the key server.

So the key server address must accept SSH for level N on port 990N. Two ways:

- **Separate jump host per level (recommended).** The jump hosts are their own machines.
  `sca-manage` sets them up (accounts, user CA, sshd on port 9922 by default, firewall).
  Its firewall admits SSH only from `jump_sources`, the key server address. A relay on the
  key server passes port 990N on to the level-N jump host: HAProxy in TCP mode, one
  snippet per level from `key-server/haproxy/` (addresses from `SCA_JUMP_HOST_L<N>` and
  `SCA_JUMP_PORT` in `config.env`). SSH stays end-to-end, so the client sees the jump
  host's own host key, and the jump host sees the key server as the source.
  ```sh
  apt install haproxy
  install -d /etc/haproxy/conf.d
  install -m 0644 out/key-server/haproxy/sca-level*.cfg /etc/haproxy/conf.d/
  # Debian/Ubuntu: in /etc/default/haproxy set (edit an existing EXTRAOPTS line, do not add a second):
  #   EXTRAOPTS="-S /run/haproxy-master.sock -f /etc/haproxy/conf.d"
  grep -n '^EXTRAOPTS' /etc/default/haproxy                     # exactly one line, with -f /etc/haproxy/conf.d
  haproxy -c -f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d && systemctl restart haproxy
  ss -tln | grep -E ':990[1-3] '
  ```
  When you replace a jump host, give the new one the old host keys (or tell the users):
  clients pin the key under `[key server]:990N`, not under the jump host's address.
- **sshd on the key server itself**, listening on 9901–9903 as well. Simple, but all
  levels then share one machine and one network position.

Users log in to jump hosts set up by `sca-manage` with their SSH certificate, so the
[certificate setup](#ssh-user-certificates-optional) (sections 7 and 8) is required for
them. The jump host must reach the targets of its level on their SSH ports, and only those.

Verify from a client, inside `sca -s`:

```sh
ssh -G sca-jump | grep -E '^(user|hostname|port) '   # key server address, port 990N
ssh sca-jump true                                    # login works
```

## Targets

A target is any host the users administer. It needs one of these in the `authorized_keys`
of the account the users log in to (often `root`):

- **The level's public keys.** List them on the key server and add each line:
  ```sh
  SSH_AUTH_SOCK=/run/sca-mux/level-N/agent.sock ssh-add -L
  ```
  A target for level 2 gets the level-2 keys. Give it the level-3 keys as well if level-3
  users may log in: users get the agent of their highest level only.
- **The user CA**, if you use certificates: one `cert-authority` line, see section 9.

The users then add the target as a host entry on their machine (root `README.md`, "Host
Entries"). Keep those entries in a private repository that the team shares.

## SSH user certificates (optional)

With certificates, a target trusts **groups** instead of individual keys. One line per
target replaces the per-user and per-level keys:

```
cert-authority,principals="level-3" ecdsa-sha2-nistp384 AAAA… sca-user-ca
```

`sca` fetches a short-lived certificate (at most 12 h) for the key the user logs in to the
key server with, stores it in `~/.ssh/scadev-cert.pub` and renews it after 6 h. The
principals are the user's Unix groups on the key server that are listed in
`/etc/sca-ca/principals.conf`. Any group works, so customers can be modelled n:n
(`customer-a`, `customer-b`). The level keys keep working; certificates are an addition.

```
client: sca ── ssh sca-key sca-cert ──► sca-cert ──► /run/sca-ca/broker.sock (sca-ca-broker)
                                                        │ SO_PEERCRED → sshd login → journal: login key
                                                        │ principals = groups ∩ principals.conf
                                                        └─ ssh (tunnel key) ──► CA host: forced command "sign"
                                                                                  └─ ssh-keygen -s ca.pub -U → CA agent → vTPM
```

| Hop | Protection |
|---|---|
| Caller | kernel `SO_PEERCRED`; root is refused; 20 requests per user and hour |
| Key binding | only the key in sshd's "Accepted publickey" journal line of the caller's session is signed; `ExposeAuthInfo` is not used because the user can write that file |
| Principals | only groups listed in `principals.conf` |
| Tunnel | own key, `from=<key server>`, pinned host key, forced command, no PTY or forwarding |
| Signer | validates everything again: ≤12 h, ≤32 principals, allowed key types, no certificate as input; logs each certificate with serial |
| CA key | in the vTPM of the CA host, used through an ssh-agent that serves only the CA user |

### 7. CA host (vTPM backend)

```sh
useradd --system --home-dir /var/lib/sca-vtpm/ca --create-home --shell /bin/sh --user-group @SCA_CA_USER@
mkdir -p /etc/sca-ca /usr/local/libexec/sca-ca /var/lib/sca-ca-state
chown @SCA_CA_USER@: /var/lib/sca-ca-state
install -m 0755 vtpm-backend/ca/sign /usr/local/libexec/sca-ca/sign
# CA key in its own tpm2-pkcs11 store (as @SCA_CA_USER@, TPM2_PKCS11_STORE=/var/lib/sca-vtpm/ca):
#   tpm2_ptool init / addtoken / addkey --algorithm=ecc384 (PINs into /etc/sca-agent/ca.*, 0600)
# export the public key into /etc/sca-ca/ca.pub, then:
install -m 0644 vtpm-backend/ca/cas.conf /etc/sca-ca/cas.conf
install -m 0644 out/vtpm-backend/ca/sca-ca-agent.service /etc/systemd/system/
install -m 0644 out/vtpm-backend/sshd_config.d/61-sca-ca.conf /etc/ssh/sshd_config.d/
systemctl daemon-reload && systemctl enable --now sca-ca-agent
sshd -t && systemctl reload ssh
```

The CA public key is **not secret**: it is what the targets get. ECDSA P-384 because a TPM
cannot hold Ed25519 or ML-DSA keys.

**The signer trusts the key server.** It checks the form of a request (names, at most 32
principals, at most 12 hours, key type), not whether the account may have these principals:
that is decided by the broker on the key server. Whoever controls the broker (or is root on
the key server) can get a certificate for any account and any key. The watch is the second
look. It runs on the CA host, reads the signer's log and compares every issued certificate
with a list that is kept **by hand on the CA host**:

```sh
install -m 0755 vtpm-backend/ca/watch /usr/local/libexec/sca-ca/watch
install -m 0644 vtpm-backend/ca/watch.conf /etc/sca-ca/watch.conf      # then list the accounts
install -m 0644 vtpm-backend/ca/sca-ca-watch.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now sca-ca-watch
```

- `watch.conf`: one line per account with the most principals it may get. Change it together
  with a user's level or groups, otherwise the next certificate is reported.
- A finding is raised for an unknown account, a principal that is not allowed, and a key not
  seen before for the account (once per key; the first certificate of every user is one).
- Findings go to the journal (`journalctl -t sca-ca-watch`, priority alert) and to
  `/var/lib/sca-ca-watch/state.json`. If `/etc/sca-ca/watch-alert` exists (root-owned,
  executable), it is run with the finding on stdin: use it to send a mail or a message.
- Once someone has checked a finding, root on the CA host acknowledges it:
  `watch --ack SERIAL --by NAME --note TEXT` (`--list` shows all findings with id and state,
  `--unack` takes it back; an id from `--list` picks a single finding). Acknowledgements go to
  `/var/lib/sca-ca-watch/acks.json` and the journal; the finding stays. The status page turns red
  only for open findings and lists acknowledged ones in grey.
- The first start takes the certificates already in the journal as the baseline.
- Limit: someone who is root on the CA host can stop the watch. If root on the key server
  can log in as root on the CA host, only a message that has already left the host helps.

### 8. Key server: broker

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin --groups systemd-journal sca-ca
install -d -m 0755 /etc/sca-ca /usr/local/libexec/sca-ca
ssh-keygen -t ed25519 -N '' -C sca-ca-tunnel -f /etc/sca-ca/tunnel   # root 0600; unit passes it as a credential
install -m 0644 key-server/ca/principals.conf /etc/sca-ca/principals.conf
install -m 0755 out/key-server/ca/sca-ca-broker /usr/local/libexec/sca-ca/sca-ca-broker
install -m 0755 key-server/ca/sca-cert /usr/local/bin/sca-cert
install -m 0644 key-server/ca/sca-ca-broker.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now sca-ca-broker
```

On the CA host, put the content of `out/vtpm-backend/sca-fwd/authorized_keys-ca` (with
`/etc/sca-ca/tunnel.pub` filled in) into `/etc/ssh/sca-fwd/@SCA_CA_USER@`. The broker
uses the backend host key pinned in `SCA_VTPM_KNOWN_HOSTS`.

Groups: create a Unix group per principal (`groupadd customer-a`), list it in
`principals.conf`, add users (`gpasswd -a <user> customer-a`). Changes apply to the next
certificate; nothing needs a restart.

### 9. Targets and verification

Either per account in `authorized_keys` (no sshd change):

```
cert-authority,principals="level-3,customer-a" <content of ca.pub>
```

or for the whole host: `TrustedUserCAKeys /etc/ssh/sca-user-ca.pub` plus an
`AuthorizedPrincipalsCommand` (see `sca-manage`, which sets this up on jump hosts).
`principals=` matches if the certificate has **any** of the listed principals.

**Principals are groups, not users.** `cert-authority,principals="level-3"` on a *shared*
account (e.g. root) admits every level-3 member, which is the intent. On *personal*
accounts do not use group principals alone (`AuthorizedPrincipalsFile` with `level-1` for
every user would let any level-1 member log in as any other): bind the account to the
certificate's key ID, which the signer sets to `<user>@…`:

```
AuthorizedPrincipalsCommand /usr/local/libexec/sca-principals %u %i
AuthorizedPrincipalsCommandUser nobody
```

The command prints the account's principals only if the key ID starts with `<account>@`.

Verify as a user who is in a listed group:

```sh
ssh-add -L | ssh -o SetEnv=SCA_NOLEVEL=1 sca-key sca-cert > /tmp/c.pub && ssh-keygen -L -f /tmp/c.pub
```

- Another key than the login key, more than 12 h, or a user without a listed group: refused.
- `journalctl -t sca-ca-sign` on the CA host logs every certificate (serial, identity, principals).
- On the client, `sca` prints `Got SSH certificate … for <principals> (valid until …)`;
  `ssh -v <target>` shows `Server accepts key: …scadev-cert.pub ED25519-CERT`.

Notes:

- sshd reads `authorized_keys` and `AuthorizedPrincipalsFile` as the target user: the
  files must be readable by that user.
- There is no revocation list yet; the short lifetime limits a stolen certificate. Removing
  a user from a group takes effect at the next renewal (at most 12 h).
- For a key file without an agent, ssh needs `IdentityFile` next to `CertificateFile`; the
  client config sets both.

## sca-manage (users, keys, groups, jump hosts)

`manage/sca-manage` (Python stdlib, run as root on the key server) keeps users, their login
keys, certificate groups and jump hosts in one TOML file (default `/etc/sca/manage.toml`;
keep it in a private git repository, never in this one).

```toml
removed_users = ["olduser"]

[settings]
jump_sources = ["192.0.2.3"]          # key server address: the only source allowed on jump hosts
jump_nameservers = ["192.0.2.53", "9.9.9.9", "2620:fe::fe"]   # optional: /etc/resolv.conf (max 3)
jump_search = ["example.internal"]

[groups.customer-a]
description = ""

[users.alice]
fullname = "Alice"
level = 3                             # member of level-1 .. level-3
groups = ["customer-a"]
keys = ["ssh-ed25519 AAAA… alice@laptop"]   # login keys for the key server

[hosts.jump-l1]
address = "192.0.2.21"
port = 9922
groups = ["level-1"]                  # which groups this jump host admits (level-N or customer groups)
listen = [9922]                       # optional: sshd ports on the host (default: settings.jump_port, 9922)
personal_keys = false                 # optional; false: certificates only (sshd ignores users' authorized_keys); true: personal keys allowed too (transition)
```

```sh
sca-manage import [--ansible DIR]     # first import from the live key server
sca-manage list | user … | key … | group … | host …   # edit the file
sca-manage check                       # read-only; exit 0 in sync, 1 differs, 2 error; --json
sca-manage diff                        # what apply would change
sca-manage apply [--host NAME] [--yes]
```

- **Key server:** users, Unix groups and members, `authorized_keys` (exclusive), `principals.conf`.
- **Jump hosts** (over ssh as root; the script runs there with `python3 -`): accounts for the
  members of the host's groups, the user CA, `AuthorizedPrincipalsCommand` bound to the
  certificate key ID, sshd drop-in, nftables (SSH only from `jump_sources`), unattended-upgrades,
  and `/etc/resolv.conf` if `jump_nameservers` is set.
  Users log in with their `sca` certificate; no personal keys on jump hosts.
- Every changed file is backed up to `/root/backup/sca-manage/<time>/` on the node; removed
  users' homes are archived there.
- The state file is checked before anything is sent to a node (names, addresses, ports, address
  lists, paths, unknown keys; the CA file must hold only public keys). If `sshd -t` or `nft -c`
  rejects a new file on a node, the previous files are put back and nothing is activated.

## Operations

- **Add a source or change the order:** edit `/etc/sca-mux/level-N.conf`, `systemctl restart sca-mux@N`
  (about one second; open client connections reconnect).
- **Rotate a vTPM key:** `tpm2_ptool addkey` a new key in the level store,
  `systemctl restart sca-agent@N`, roll the public key out to the targets, then remove the old key.
- **Retire YubiKeys:** remove the `yubikey` line from the level configs and restart the muxes.
- **Status:** `systemctl kill -s USR1 sca-mux@N` logs the state of each upstream.
- **Rollback:** restore `/etc/bash.bashrc` with the YubiKey-only selection; disable
  `sca-mux@*` and `sca-vtpm-bridge@*`. bash.bashrc already falls back to the YubiKey socket
  when a mux socket is missing.

## Pitfalls (found while building this)

1. **OpenSSH `ssh-agent` answers only its own uid (and root).** Group permissions on the
   socket are not enough. Hence the backend agent runs as the level's tunnel user.
2. **sshd refuses Unix-socket forwarding** when `AllowTcpForwarding no` or `PermitOpen none`
   is set. Enabling it would also allow TCP forwarding, so the backend uses a forced
   `socat` command instead of `ssh -L`.
3. **`ForceCommand` runs through the login shell**: a `nologin` shell breaks it.
4. **A `Match` block in a `sshd_config.d` file ends at the end of that file.**
5. **`ssh-add -s` loads all tokens of a tpm2-pkcs11 store**: one store per level.
6. **Key order matters:** ssh offers keys in mux order; every rejected key counts toward the
   target's `MaxAuthTries`. Keep only a few keys per level.
7. **Do not print yubikey-agent unit lines or key comments in shared logs:** they can contain
   card serials.
8. **USB-over-IP client IPC files are world-writable** (VirtualHere: `/tmp/vhclient*`, created
   0666 by the client itself). Every SCA user has a shell on the key server and could detach the
   YubiKeys or attach them elsewhere, or pre-create the paths before a client restart. Run the
   client with `PrivateTmp=yes`, as `key-server/contrib/virtualhereclient.service` does; root
   then reaches it with `nsenter`. A `chmod` after start is not enough (race, pre-created files).

## Post-quantum keys

`ssh-mldsa44-ed25519` is enabled in OpenSSH 10.6, but TPMs (and swtpm/libtpms) and
YubiKeys cannot hold ML-DSA keys yet, and TPMs cannot do Ed25519. The mux passes unknown key
types through, so such a key can later be added as one more upstream. Key exchange in
OpenSSH 10 is already post-quantum (`mlkem768x25519-sha256`).

Certificates: the signer accepts hybrid user keys (ML-DSA hybrids such as `ssh-mldsa44-ed25519`)
and can serve several CAs from `cas.conf`. A PQ CA key (software key, since the TPM cannot
hold it) can be added once all targets run OpenSSH ≥ 10.6.
