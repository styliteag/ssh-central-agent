# Operations

Day-to-day running of an SCA installation: what each restart breaks, maintenance order, and
server-side troubleshooting. Routine commands for the mux, keys and rollback are in
[`sca-server/README.md`](../sca-server/README.md) "Operations"; client problems are in the root
`README.md`.

## What each restart breaks

| Restart / outage | Effect for users | Recovers by itself? |
|---|---|---|
| `sca-mux@N` | Level N agent gone for about a second; open client connections reconnect | yes |
| `yubikey-agent-levelN`, `pcscd` | YubiKey key of level N missing; the mux keeps serving the vTPM key | yes, after restart |
| USB-over-IP client or hub | All YubiKey keys missing until the cards are attached again | client: yes; hub: needs it to boot |
| `sca-vtpm-bridge@N` or the vTPM backend | vTPM key of level N missing; YubiKey key still served; no new certificates | yes, when the backend is back |
| `sca-ca-broker` | No new certificates; existing ones stay valid until they expire (≤ 12 h) | yes |
| key server sshd | No new logins to the key server; sessions with forwarded agents stay | yes |
| key server reboot, network change | All agents, certificates and the jump host relay gone for all users | after boot |
| HAProxy | Jump host connections through 990N drop; agents unaffected | yes |
| a jump host | That level's hop gone; key server and agents unaffected | after boot |

Users notice an interruption as "Could not open a connection to your authentication agent"
or keys missing in `ssh-add -l`; `sca` reconnects in its `--wait` loop.

## Maintenance order

1. Jump hosts, one at a time (only their level is affected).
2. vTPM backend (YubiKey keys keep working; certificates pause).
3. USB hub only in a window with physical access.
4. Key server last, announced: it interrupts everyone.

Check after each step: `sca-manage check`, and on the key server
`sca-sign-check --ca-host <backend>` (signs with every key of every level and with the CA;
prints OK/FAIL only). Install it once:
`install -m 0755 sca-server/key-server/contrib/sign-check /usr/local/sbin/sca-sign-check`.

## Known problems

- **Enabling unattended upgrades starts them at once.** The apt timers catch up on missed runs,
  so the first upgrade (and the service restarts it brings, for example `pcscd`, which drops the
  YubiKey keys for a moment) begins right after you enable them. Enable them in a maintenance
  window, and check `systemctl list-timers apt-daily*`.
- **A second USB-over-IP client takes the cards away.** Only one client can use a device on the
  hub. A test machine (for example a new key server during a move) that attaches the cards takes
  them from the production key server. Use the hub from one key server at a time.
- **USB-over-IP client restart = all YubiKey keys gone for 10-20 s.** Do not restart it from cron;
  rely on its own auto-use and reconnect (see `sca-server/key-server/contrib/virtualhereclient.service`).
- **Golden images:** cloud-init can regenerate SSH host keys or rewrite the network on reboot, and
  some images disable apt's periodic jobs. See [recipe-key-server.md](recipe-key-server.md).

## Certificates

- The client renews its certificate when the file is older than 6 h (validity ≤ 12 h,
  starting 5 minutes in the past). Clock skew beyond a few minutes breaks certificate logins:
  keep NTP running on the key server, the backend and the jump hosts.
- `journalctl -u sca-ca-broker` shows `issued:`, `refused:` and `error:` lines with user and
  login key fingerprint.
- To change who gets which principals: edit the user's groups (`sca-manage user set-groups`)
  and `principals.conf`; the next certificate carries the change.

## Troubleshooting (server side)

| Symptom | Check |
|---|---|
| Client: "Could not determine your security level" | user is in a `level-N` group on the key server; login shell is bash |
| Mux lists 1 key instead of 2 | `systemctl status sca-vtpm-bridge@N yubikey-agent-levelN`; `systemctl kill -s USR1 sca-mux@N` logs each upstream |
| vTPM key missing | backend reachable from the key server; `sca-agent@N` active on the backend; the tunnel key's `from=` matches the key server address |
| YubiKey key missing | `pcsc_scan` shows the card; USB-over-IP client attached the device; the serial in `/etc/yubikey-agent/levelN.env` |
| No certificate ("no certificate groups") | the user's groups appear in `principals.conf` |
| Jump host refuses the certificate | `sca-manage check --host <jump host>`; principals command present; key ID starts with the account name; clocks in sync |
| Jump host: host key warning on clients | the host was replaced without its old host keys (see [recipe-jump-hosts.md](recipe-jump-hosts.md)) |
| Nothing works after a key server move | addresses, host keys and overlay identity taken over (see [move-key-server.md](move-key-server.md)) |

Never paste yubikey-agent unit lines, key comments or `ssh-add -l` output from the key server
into tickets or chats without masking: they can contain card serials.
