# Checklists

Short lists for recurring tasks. The commands behind each step are in
[`sca-server/README.md`](../sca-server/README.md) and the recipes in this folder.

## New user

1. The user sends their public SSH key (only the `.pub`; refuse anything containing "PRIVATE KEY").
2. `sca-manage user add NAME --level N [--groups …] --fullname "…"`, then
   `sca-manage key add NAME` (paste the key).
3. `sca-manage diff`, then `sca-manage apply` (key server and the jump hosts of the user's groups).
4. The user installs the client (root `README.md`) with `remote_username = NAME`, and compares the
   key server's host key fingerprint you sent them on first connect.
5. Check with the user: `sca` lists the level's keys and shows a valid certificate; `ssh sca-jump true` works.

## Remove a user

1. `sca-manage user remove NAME` (adds the name to `removed_users`), `diff`, `apply`.
   Homes are archived under `/root/backup/sca-manage/<time>/` on each node.
2. Running sessions are not cut: end them with `loginctl terminate-user NAME` on the key server and
   the jump hosts. A certificate already issued stays valid until it expires (≤ 12 h) but no
   longer has an account to log in to on managed jump hosts; targets that trust the CA directly
   accept it until it expires.
3. Remove the user's personal keys from targets that have them.

## New jump host

See [recipe-jump-hosts.md](recipe-jump-hosts.md): VM, root key with `from=`, pin the host key,
`sca-manage host add`, `apply`, relay snippet, publish the host key fingerprint to the users.

## Rotate a vTPM key (per level)

1. `tpm2_ptool addkey` a new key with a new label in the level's store; restart `sca-agent@N`.
2. The level's mux now lists the new key too: roll its public key out to the targets.
3. Test a login with the new key, then remove the old key from the targets and from the store.
4. `sca-sign-check --levels N` for the level (installed from `contrib/`, see operations.md).

## Replace a YubiKey (lost, broken or rotated)

1. Prepare the new card: key generated on the card with `yubikey-agent -setup -cardserial=<new>`
   and the same PIN/touch policy as before ([recipe-yubikeys.md](recipe-yubikeys.md)).
2. Attach it (local USB or hub), set the new serial in `/etc/yubikey-agent/levelN.env`
   (root 0600, never in git), `systemctl restart yubikey-agent-levelN`. Only that level's
   YubiKey key is briefly gone; the vTPM key keeps working.
3. Roll the new public key out to the targets, test a login, remove the old key from the targets.
4. Lost card: remove its key from all targets at once; the PIN protects it only until it is
   guessed or the retry counter is reset.

## Before and after maintenance

`systemctl --failed` on every host, `sca-manage check`, `sca-sign-check --ca-host <backend>` on
the key server. Compare the results before and after.
