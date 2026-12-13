# Status page (optional)

A static status page for an SCA key server: a collector writes `status.json` every minute, and
`index.html` renders it in the browser. No backend, no external resources.

What it shows: SSH agent key counts per level (YubiKey, vTPM, mux), key server units and health,
remote hosts (uptime, kernel, failed and watched units, reboot needed, time sync), TCP reachability,
the certificate broker (issued/errors in 24 h, CA backend unit), the findings of the CA watch
(optional; also listed on `ca-watch.html`), `sca-manage check` drift, and users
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
