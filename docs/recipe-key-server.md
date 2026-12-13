# Recipe: key server

One concrete way to build the key server on Debian 13. The SCA parts (accounts, agents, mux,
broker, relay) follow [`sca-server/README.md`](../sca-server/README.md) sections 0–8; this page
adds the machine around them. Items marked *(option)* are how one installation does it, not
requirements of SCA.

## Machine

- A small VM is enough (2 vCPU, 2–4 GB RAM, 20–30 GB disk). It runs no workloads; uptime
  matters, because every restart of the agents interrupts all users.
- Static addresses. The vTPM backend and the jump hosts admit the key server by address
  (`from=` on keys, firewall source), and clients pin its host key: keep address and host
  keys stable for the life of the service (see [move-key-server.md](move-key-server.md)).
- Golden images: check that cloud-init does not regenerate host keys or rewrite the network
  on reboot, or disable it.

## Base system

```sh
apt install openssh-server socat python3 git pcscd haproxy unattended-upgrades
```

- **sshd.** Merge `out/key-server/sshd_config.sca` (README section 1). Choose a port other than
  22 if you like; clients set it as `sca_key_server_port`. Key-only login.
- **Accounts.** Users, keys and groups with `sca-manage` (README "sca-manage"), or by hand
  (README section 1). The login shell must be bash.
- **Unattended upgrades.** Enable them, but no automatic reboot:
  ```
  // /etc/apt/apt.conf.d/20auto-upgrades
  APT::Periodic::Enable "1";
  APT::Periodic::Update-Package-Lists "1";
  APT::Periodic::Unattended-Upgrade "1";
  ```
  Pitfall: some golden images set `APT::Periodic::Enable "0"` in `10periodic` and mask
  `apt-daily.service` / `apt-daily-upgrade.service`. Then nothing runs despite the config:
  `systemctl unmask apt-daily.service apt-daily-upgrade.service`, enable both timers, and
  check `apt-config dump | grep Periodic`. A package upgrade restarts its service (for
  example pcscd); a kernel upgrade waits for a reboot you schedule.
- **IPv6 without SLAAC.** With a static IPv6 address, `autoconf 0` in ifupdown comes too late:
  the kernel forms a SLAAC address when the link comes up. Set
  `net.ipv6.conf.default.autoconf = 0` and `net.ipv6.conf.eth0.autoconf = 0` in
  `/etc/sysctl.d/`.

## SCA services

Follow README sections 1–8 in order: base, YubiKeys, vTPM backend, bridge, mux, verify,
CA host, broker. Then the relay to the jump hosts (README "Jump hosts"): HAProxy snippets
from `out/key-server/haproxy/`.

## Optional parts used by one installation

- *(option)* **Firewall**: UFW or nftables with incoming deny; allow the sshd port and
  9901–9903 from the user networks.
- *(option)* **NetBird** (or another overlay VPN) so users reach the key server from anywhere.
  NetBird's DNS integration needs systemd-resolved; set the upstream DNS in
  `/etc/systemd/resolved.conf.d/` so the host also resolves without the overlay.
- *(option)* **USB-over-IP client** for a remote YubiKey hub, see
  [recipe-yubikeys.md](recipe-yubikeys.md).
- *(option)* **Status page**: [`sca-server/status/`](../sca-server/status/README.md), served by
  any static web server on an internal address (example: Caddy with an internal ACME CA).

## Check

```sh
systemctl --failed
for N in 1 2 3; do SSH_AUTH_SOCK=/run/sca-mux/level-$N/agent.sock ssh-add -l; done   # 2 keys each with YubiKey + vTPM
ss -tln | grep -E ':990[1-3] '
sca-manage check
```
