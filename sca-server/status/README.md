# Status page (optional)

A static status page for an SCA key server: a collector writes `status.json` every minute, and
`index.html` renders it in the browser. No backend, no external resources.

What it shows: SSH agent key counts per level (YubiKey, vTPM, mux), key server units and health,
remote hosts (uptime, kernel, failed and watched units, reboot needed, time sync), TCP reachability,
the certificate broker (issued/errors in 24 h, CA backend unit), the findings of the CA watch
(optional; also listed on `ca-watch.html`; only open findings turn it red, findings acknowledged
with `watch --ack` on the CA host stay listed in grey), `sca-manage check` drift, and users
(online sessions, last login, recent logins with certificate or key).

What it never shows: key material, key comments (yubikey-agent puts the card serial there),
fingerprints, certificate key IDs or serials. Only counts, states, names and times.

The page lists user names, hosts and login times. Serve it on an internal network only.

## Files

| File | Install to |
|---|---|
| `sca-status-collect` | `/usr/local/libexec/sca-status-collect` (0755) |
| `status.example.toml` | `/etc/sca-status/status.toml` (adjust) |
| `index.html` | `/var/www/sca-status/index.html` |
| `ca-watch.html` | `/var/www/sca-status/ca-watch.html` (only with `[ca_watch]` in `status.toml`) |
| `sca-status.service`, `sca-status.timer` | `/etc/systemd/system/` |
| `Caddyfile.example` | one way to serve it; any static web server works |

## Activity log (optional)

`sca-activity-collect` keeps an append-only log of what happens on the key server and the jump hosts,
one JSON object per line (`/var/log/sca/events.jsonl`): every signature of the agent muxes (`sign`:
user, level, YubiKey or vTPM, key type, what for), SSH logins and session ends on the key server and
the jump hosts (`login`, `logout`: user, address, key or certificate with key ID and serial),
connections that ended during authentication (`login_failed`), HAProxy relay connections (`relay`),
agent sessions of the sca clients (`agent_session`, from `ragent`) and certificate errors.
`activity.html` shows it for 10 minutes up to everything logged (`activity.html#1h`, `#30d`, …).

It reads new journal entries every minute (journal cursors in its state file) and never writes key
material, key comments (card serials) or fingerprints of user keys. For logins of OpenSSH 8.9+ clients
to OpenSSH 8.9+ servers (publickey-hostbound) the mux logs the target's host key; `--known-hosts FILE`
on the mux (and `known_hosts` in `activity.toml`) names it. Requirements on the key server:

- the muxes run with `--log-signs` (the `sca-mux@.service` template does);
- the YubiKey sockets are open to the mux users only (the `yubikey-agent-level@LEVEL@` template),
  otherwise users can sign without passing a mux;
- the HAProxy frontends log `bsrc=%bi:%bp` (the `sca-level@LEVEL@.cfg` template): jump hosts see
  every login from the key server, the backend source port names the client.

| File | Install to |
|---|---|
| `sca-activity-collect` | `/usr/local/libexec/sca-activity-collect` (0755) |
| `activity.example.toml` | `/etc/sca-activity/activity.toml` (adjust) |
| `activity.html` | `/var/www/sca-status/activity.html` (the status page links it when data exists) |
| `sca-activity.service`, `sca-activity.timer` | `/etc/systemd/system/` |
| `sca-activity.logrotate` | `/etc/logrotate.d/sca-activity` (keeps 90 days) |

```sh
install -D -m 0755 sca-activity-collect /usr/local/libexec/sca-activity-collect
install -D -m 0644 activity.example.toml /etc/sca-activity/activity.toml   # then edit it
install -m 0644 activity.html /var/www/sca-status/activity.html
install -m 0644 sca-activity.service sca-activity.timer /etc/systemd/system/
install -m 0644 sca-activity.logrotate /etc/logrotate.d/sca-activity
systemctl daemon-reload && systemctl enable --now sca-activity.timer
```

The log holds user names, addresses and times: keep `/var/log/sca` at 0750 and serve the page on an
internal network only.

## Install (key server, as root)

```sh
install -D -m 0755 sca-status-collect /usr/local/libexec/sca-status-collect
install -D -m 0644 status.example.toml /etc/sca-status/status.toml   # then edit it
install -D -m 0644 index.html /var/www/sca-status/index.html
install -m 0644 ca-watch.html /var/www/sca-status/ca-watch.html     # with [ca_watch] only
install -m 0644 sca-status.service sca-status.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now sca-status.timer
systemctl start sca-status.service && cat /var/www/sca-status/status.json | head
```

Remote hosts are probed as root over SSH with `BatchMode=yes`: pin their host keys in root's
`known_hosts` (after checking the fingerprints) before adding them. The probe is read-only
(hostname, uptime, kernel, failed units, unit states, logind sessions, sshd "Accepted" lines).
Users meet the jump hosts' host keys under `[key server]:990N` on first use; publish the
fingerprints you checked so they can compare.

Requirements: Python 3.11+ (tomllib), `ssh-add`, `loginctl`, `journalctl`; `netbird` only if enabled.
To check the page without a browser trust store, serve the directory on 127.0.0.1
(`python3 -m http.server --bind 127.0.0.1 -d /var/www/sca-status 8080`) and take a screenshot with a
headless browser.
