# Moving the key server to a new machine

How to replace the key server (new VM, new OS) without changing anything on clients, the vTPM
backend, the jump hosts or the targets. This describes the procedure; it is not a script.
Test each step against your own setup before relying on it.

## Idea

Everything else trusts the key server by **address** and **host key**: clients pin its host
key, the vTPM backend and the jump hosts admit it by source address (`from=`, firewall), an
overlay VPN identifies it by its peer identity. Build the new machine on a temporary address,
then let it take over the old identity in one short cutover.

## Identity to take over

- IPv4 and IPv6 addresses of every interface (and routes).
- SSH host keys (`/etc/ssh/ssh_host_*`).
- Overlay VPN peer state (for example NetBird's state directory), so it keeps its peer
  address.
- Root's SSH keys and `known_hosts` (used for the backend tunnels, the jump hosts and
  `sca-manage`), and the tunnel keys in `/etc/sca-mux/` and `/etc/sca-ca/`.
- Users and groups with the **same UIDs and GIDs** (files in homes, `principals.conf`),
  their keys, the `sca-manage` desired-state file.
- USB-over-IP client configuration, if the YubiKeys are remote.

Service accounts (mux users, broker user) may get new system UIDs; their files are
root-owned.

## Phases

1. **Prepare** (no impact): install packages, accounts, units, configs on the new machine at a
   temporary address; keep all SCA services disabled. Things you cannot test yet: the
   YubiKey hub (a second client would take the cards away from the old server), the backend
   tunnels and jump hosts (they admit only the old address).
2. **Copy data** (repeatable): homes, `/etc/sca*`, the management checkout, the overlay
   config. Run it again just before the cutover.
3. **Cutover** (users lose agent access for a few minutes):
   1. On the old server: stop the SCA services and the overlay VPN; final data sync; copy the
      host keys and the VPN state to the new machine. From now on, connect to the new
      machine's temporary address with a temporary known_hosts entry holding the OLD host
      key; never turn off host key checking.
   2. Start a detached job on the new machine that waits until the old addresses stop
      answering, then writes the final network config, enables the services and reboots.
   3. Power off the old server.
4. **Verify**: addresses, host key, overlay peer connected, each level's mux lists its keys,
   a sign test per level, a certificate issued, jump hosts through the relay, `sca-manage
   check`, a real user login.

## Rollback

Power off the new machine (or move it back to the temporary address) and power on the old
one. Change nothing on the old server until the new one is accepted, and never run both with
the same identity: the old one must stay off afterwards.
