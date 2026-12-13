# Architecture

How the parts of an SCA installation fit together. The root `README.md` has the short
overview for users; this page is the full picture for admins. Setup steps are in
[`sca-server/README.md`](../sca-server/README.md); the recipes in this folder show one
concrete way to build each machine.

```
 user's machine                key server                        backends
 ┌────────────┐  ssh (own key) ┌──────────────────────────┐
 │ sca client │───────────────▶│ sshd + ragent            │
 │ (agent mux)│◀── agent ──────│ per level: mux ──┬──────▶│ YubiKey agent ◀─ pcscd ◀─ USB / USB-over-IP hub
 │            │   forwarding   │                  └──────▶│ vTPM bridge ──ssh──▶ vTPM backend: ssh-agent (TPM keys)
 │            │                │ certificate broker ─ssh──────────────────────▶ vTPM backend: CA agent (TPM key)
 │            │  ssh :990N     │ relay (HAProxy) :990N ───▶ jump host level N ──▶ targets of level N
 └────────────┘───────────────▶└──────────────────────────┘
```

## Roles

| Role | What it does | Recipe |
|---|---|---|
| Key server | Users log in with their own key. Serves one SSH agent per level (mux of YubiKey and vTPM key), issues short-lived user certificates, relays ports 990N to the jump hosts, runs `sca-manage`. | [recipe-key-server.md](recipe-key-server.md) |
| YubiKeys + hub | One YubiKey per level with a PIV key. Attached locally or via a USB-over-IP hub. | [recipe-yubikeys.md](recipe-yubikeys.md) |
| vTPM backend | VM with a TPM 2.0. Holds one key per level and the user CA key; the private keys never leave the TPM. Reached only from the key server over SSH tunnels. | [recipe-vtpm-backend.md](recipe-vtpm-backend.md) |
| Jump hosts | One per level. Admit users by certificate (principal `level-N`), reach the targets of that level. Managed by `sca-manage`. | [recipe-jump-hosts.md](recipe-jump-hosts.md) |
| Targets | Trust the level keys (or the user CA with principals) in `authorized_keys`. | `sca-server/README.md`, section "Targets" |

## Trust and data flow

- **Levels.** A level is a trust tier. Level N's keys open the targets of level N. A user
  gets one agent: the highest level among their `level-N` groups, or a lower one chosen with
  `SCA_LEVEL` (`bash.bashrc.sca`). So a target of level N must trust the keys of level N
  **and of every higher level** whose users should reach it. The mux offers the YubiKey key
  and the vTPM key of the level, so a target may trust either or both.
- **Agent forwarding only.** Private keys stay in the YubiKey or the TPM. The key server
  forwards signing requests; the mux allows sign and list only (no add, remove or lock) and
  logs every signature with user and pid.
- **Certificates.** The broker on the key server identifies the caller by the socket peer
  (SO_PEERCRED) and the SSH login key from the sshd journal, picks principals from the
  caller's Unix groups listed in `principals.conf`, and asks the CA agent on the vTPM
  backend to sign. The key ID is `<user>@sca <time>`; validity at most 12 h.
- **Principal binding on jump hosts.** Principals are group names, so a group principal in
  an `AuthorizedPrincipalsFile` would let any member log in as any other member.
  `sca-manage` therefore installs an `AuthorizedPrincipalsCommand` that prints the
  principals only when the certificate's key ID starts with `<account>@`.
- **Network.** The vTPM backend and the jump hosts accept SSH only from the key server
  address. The relay keeps SSH end-to-end: clients see the jump host's host key under
  `[key server]:990N`.

## What each restart breaks

See [operations.md](operations.md).

## See also

- [decisions.md](decisions.md): why it is built this way, and the rejected alternatives.
- [checklists.md](checklists.md): new user, removal, key and card replacement, maintenance.
