# Recipe: YubiKeys and the USB hub

One YubiKey per level, each with an SSH key in its PIV applet, served by `yubikey-agent`
on the key server. Unit templates and the per-level config are in
[`sca-server/README.md`](../sca-server/README.md) section 2; this page covers preparing the
cards and attaching them.

## Get yubikey-agent with -cardserial

Upstream `yubikey-agent` (and distribution packages) serve whichever card they find first and
have no `-cardserial` option, so the per-level units fail with "flag provided but not
defined". Use the fork [styliteag/yubikey-agent](https://github.com/styliteag/yubikey-agent),
which adds `-cardserial`, `-name`, `-pin-policy` and `-touch-policy`:

```sh
apt install golang-go libpcsclite-dev pcscd
git clone https://github.com/styliteag/yubikey-agent.git && cd yubikey-agent
go build -o yubikey-agent . && install -m 0755 yubikey-agent /usr/bin/yubikey-agent
yubikey-agent -h 2>&1 | grep -q cardserial && echo ok      # must print ok
```

## Prepare the cards (once per card, on an admin workstation or the key server)

1. Use a dedicated YubiKey per level and label it on the outside (level, date). Keep a
   record of which card serves which level, outside any public repository.
2. Generate the key on the card (one card attached at a time): `yubikey-agent -setup
   -cardserial=<serial> -touch-policy=… -pin-policy=…`, or
   `ykman piv` with an explicit PIN, PUK, management key, PIN policy and touch policy.
   Check what your tool sets for the touch policy (see "Touch" below) before you start.
   The private key cannot be exported; plan for a lost card as "replace the key on all
   targets".
3. Store PIN and PUK in your password manager. Do not write them into this repository, unit
   files or shell history.
4. Note the public key (`ssh-add -L` against the agent later) for the targets.

`yubikey-agent` binds one agent to one card by serial (`-cardserial`, from
`/etc/yubikey-agent/levelN.env`, root 0600, not in git). It also puts the card serial into
the key comment, and every user sees that comment in `ssh-add -l`. If that matters to you,
set a neutral `YUBIKEY_NAME`; the serial stays only in the env file.

Touch: with touch policy "always", every signature needs a physical touch. That fits a key
on a desk, not a card in a remote hub, where nobody can touch it. Choose the policy before
generating the key; it cannot be changed afterwards without a new key.

## Attach the cards

- **Locally:** USB ports of the key server (bare metal, or USB passthrough to the VM).
  Simplest; ties the key server to one physical host.
- **USB-over-IP hub** *(option)*: a small device (for example a Raspberry Pi with
  VirtualHere server) holds the cards; the key server runs the matching client and attaches
  them as local USB devices, so pcscd sees them as usual.
  - Firewall the hub: only the key server may reach the USB-over-IP port. Use the product's
    authentication if it has one. Never expose it publicly.
  - The client must attach the cards automatically after a restart (a systemd unit with
    auto-use of the devices). Check with `pcsc_scan` or `ykman list` after a reboot.
  - A licence key or account data of the USB-over-IP product does not belong in a repository.

### USB-over-IP client on the key server

Example unit: [`sca-server/key-server/contrib/virtualhereclient.service`](../sca-server/key-server/contrib/virtualhereclient.service).

- Attach the cards with the client's persistent auto-use, not with `USE` commands from cron:
  each client restart detaches all cards for 10-20 s.
- **Hide the client's IPC files from other users.** The VirtualHere client controls itself
  through files in `/tmp` that it creates world-writable. Every SCA user has a shell on the key
  server, so any of them could detach the YubiKeys or attach them to another machine, or create
  the paths first and own them. Run the client with `PrivateTmp=yes` (as the example unit
  does): its `/tmp` is then a directory only root can enter. Root runs client commands with
  `nsenter -t <client PID> -m vhclientx86_64 -t LIST`. Check as a normal user that
  `vhclientx86_64 -t LIST` fails, also after pre-creating `/tmp/vhclient` as a FIFO.

## Keep the hub boring

The hub is a single point of failure for the YubiKey half of every level, and often in a
data centre without hands nearby. Keep it minimal: no unattended upgrades with reboots, no
experiments, changes only in a maintenance window with someone who can reach it physically.
A hub that does not boot again means a trip to the rack. The vTPM keys keep working while the
hub is away (mux order), so targets that trust both keys of a level stay reachable.

## Check

```sh
systemctl status pcscd yubikey-agent-level1 yubikey-agent-level2 yubikey-agent-level3
for N in 1 2 3; do SSH_AUTH_SOCK=/run/yubikey-agent/yubikey-agent-level$N.sock ssh-add -l; done   # one key each
```
