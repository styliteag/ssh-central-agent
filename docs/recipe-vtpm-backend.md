# Recipe: vTPM backend

A VM with a virtual TPM 2.0 that holds one SSH key per level and the user CA key. The keys are
created inside the TPM and cannot be exported. Software and keys:
[`sca-server/README.md`](../sca-server/README.md) sections 3, 4 and 7. This page covers the VM
(example: Proxmox VE) and the rules that keep the TPM state, and with it the keys, alive.

## Create the VM (Proxmox example)

- Debian 13, small (1–2 vCPU, 1–2 GB RAM, 10–20 GB disk), static address.
- Add a TPM state disk: TPM version 2.0 (`tpmstate0`), on storage that is backed up and
  survives a node failure (shared storage, if the cluster has HA).
- UEFI (OVMF) is not required for the TPM; the guest only needs `/dev/tpmrm0`.
- Network: reachable only from the key server (firewall on the VM and/or the network).
  Nothing else talks to it.

Then inside the guest: `ls -l /dev/tpmrm0`, and continue with README section 3.

## Rules for the TPM state (write them into the VM's notes)

1. **Never delete or recreate `tpmstate0`.** That destroys the keys for good; every target
   that trusts them must be changed, and all certificates become unverifiable.
2. **Never clone the VM or turn it into a template.** A clone carries a copy of the TPM state,
   that is a second copy of every key.
3. **Every backup contains the TPM state.** A restore is a copy of the keys. Protect backups
   accordingly and restore only in place of the original, never next to it.
4. **A reboot or stop interrupts** the vTPM agents (the mux keeps serving the YubiKey keys)
   and certificate issuing. Plan it like a key server restart.

Live migration within a cluster keeps the TPM state (tested on Proxmox VE with the state
on shared storage: about 30 ms pause, agents and CA kept signing). Test it once in your
environment with the live keys: sign through each level and through the CA before and after.

## Lock it down

- Root login only with admin keys restricted by `from="<key server address>"`.
- The tunnel logins (`scafwdN`, `scaca`) are forced commands with `from=` (README sections 4
  and 7); they cannot open a shell.
- No other services. Unattended security upgrades are fine; schedule the reboots.
- If a configuration management tool manages `authorized_keys` on your hosts, exclude this VM
  (or mark root's file read-only for it): a sync that drops the `from=` restrictions or the
  tunnel keys cuts the key server off.

## Key rotation

Create the new key with a new label (`sca-level-N-vtpm-YYYYMM`), add its public key to the
targets, switch the agent to it (README section 3), then remove the old key from the targets.
For the CA: a new CA key means new `cert-authority` lines on every target and jump host.

## Check

```sh
# on the backend
systemctl status 'sca-agent@*' 'sca-agent-ro@*' sca-ca-agent
# on the key server
for N in 1 2 3; do SSH_AUTH_SOCK=/run/sca-mux/vtpm-$N/agent.sock ssh-add -l; done   # one key each
```
