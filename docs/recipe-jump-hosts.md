# Recipe: jump hosts

One jump host per level, admitting users by SSH certificate (principal `level-N`), reached by
clients through the relay on the key server (port 990N). `sca-manage` configures everything on
the host; see [`sca-server/README.md`](../sca-server/README.md) "Jump hosts" and "sca-manage".

## Create the VM

- Debian 13 (Python 3.8+ is enough for `sca-manage`'s node part), small, static address.
- Golden image with cloud-init: disable it after the first boot, or at least stop it from
  regenerating SSH host keys (`ssh_deletekeys: false`, `ssh_genkeytypes: []`).
- Root login for the key server only: its root key in `/root/.ssh/authorized_keys` with
  `from="<key server address>"`.
- Pin the host key on the key server: compare `ssh-keyscan` with the fingerprint shown on
  the VM's console, then add it to root's `known_hosts`. Never skip this check.
- Publish the jump host's fingerprints to the users: clients meet the same host key on first
  use under `[key server]:990N` and should compare it.

## Hand it to sca-manage

```sh
sca-manage host add jump-l1 --address 192.0.2.21 --groups level-1 --listen 9922
sca-manage diff --host jump-l1
sca-manage apply --host jump-l1
sca-manage check
```

`apply` creates the users of the host's groups, installs the user CA and the principals
command, writes the sshd drop-in (certificate login, no passwords), the nftables firewall
(SSH only from `jump_sources`), resolv.conf if configured, and enables unattended upgrades.
Unmanaged local accounts are reported, not removed.

Then add the host to the relay (`SCA_JUMP_HOST_L<N>`, render, install the HAProxy snippet).

## Replacing a jump host

Clients pin the jump host's host key under `[key server]:990N`. A new host with new keys makes
every client stop with a host key warning. Either:

- copy the old host's SSH host keys to the new host before switching the relay (keep the new
  host's own keys as a backup), and keep the old host off the network afterwards; or
- announce the new fingerprint and let users update their `known_hosts`.

During a transition, `personal_keys = true` on the host in the `sca-manage` file also installs
the users' own keys, for clients that do not send certificates yet. Turn it off when all
clients are updated.

## Check

From a client, inside `sca -s`:

```sh
ssh -G sca-jump | grep -E '^(hostname|port) '
ssh -v sca-jump true 2>&1 | grep -E 'Server accepts key|CERT'
```
