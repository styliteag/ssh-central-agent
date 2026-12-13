# Design decisions

Why SCA is built the way it is, and which obvious alternative was rejected. Read this before
changing one of these parts; most of the rejected alternatives look simpler at first.

## One agent and one token store per level on the vTPM backend

- **Reason:** A single agent with all keys would give a level-1 user the level-3 key. OpenSSH `ssh-agent` answers only its own uid, so each level's agent runs as that level's tunnel user.
- **Rejected:** One shared vTPM socket, or a filtering proxy in front of one store (more code, same result).

## Forced-command bridge (`socat`) to the backend, no `ssh -L`

- **Reason:** OpenSSH ties Unix-socket forwarding to `AllowTcpForwarding`; enabling it would let a tunnel key holder pivot over TCP from the backend.
- **Rejected:** Socket forwarding with `ssh -L`; TCP/TLS between key server and backend (more to secure).

## Mux per level on the key server offering the YubiKey key and the vTPM key

- **Reason:** Users and the client contract stay the same (one forwarded agent); keys can be added, reordered or retired by editing a config file; the mux refuses add/remove/lock and logs each signature.
- **Rejected:** A mux on every client (changes every client and the contract); a third-party mux (extra runtime and packaging).

## Short-lived SSH user certificates from a TPM-held CA

- **Reason:** A target trusts the CA with one line; membership changes need no target change; ≤ 12 h validity replaces revocation lists; the CA private key never exists as a file. Also eases a later switch to a post-quantum CA (one line per target).
- **Rejected:** Per-group shared keys only (shared secrets, keys multiply with groups, `MaxAuthTries`); CA key as a file on the key server (copyable by root or backups); external CA products (new runtime); long-lived certificates (need revocation).

## Certificates only for the user's own login key

- **Reason:** A certificate is public: on a shared key, every key holder could use any member's certificate. The broker takes the login key from the sshd journal, not from a user-writable file (`ExposeAuthInfo` writes one).
- **Rejected:** Certifying a shared level key; trusting `ExposeAuthInfo`.

## Principals = Unix groups listed in `principals.conf`, bound to the key ID on jump hosts

- **Reason:** Group principals in an `AuthorizedPrincipalsFile` let any member log in as any other member of the group. The `AuthorizedPrincipalsCommand` also requires the key ID (`<user>@…`, set by the signer) to name the target account. Groups not listed (e.g. `sudo`) never become principals.
- **Rejected:** Plain `AuthorizedPrincipalsFile` with group names.

## TCP relay (HAProxy) from the key server to the jump hosts

- **Reason:** SSH stays end-to-end: the key server cannot see or alter the session, the jump host sees one fixed source, clients pin the jump host's own key under `[key server]:990N`. The client contract (port 990N on the key server address) stays fixed while jump hosts move.
- **Rejected:** `ProxyJump` through the key server (every user needs a hop account there and the key server terminates more sessions); exposing the jump hosts directly (more addresses to open and pin).

## `sca-manage` with one desired-state file for users, keys, groups and jump hosts

- **Reason:** Review and history in git, drift check (`check`), one apply step; stdlib only, no vault on the key server. Unmanaged accounts are reported, not removed.
- **Rejected:** Ansible playbooks with a vault (drift, extra runtime); imperative commands that change live state at once (no review, no drift check); personal keys on jump hosts (every key change touches every host).

## `SCA_*` is the only environment interface between client and key server (`AcceptEnv LANG LC_* SCA_LEVEL SCA_NOLEVEL SCA_LOCALUSER`)

- **Reason:** One documented contract; nothing else from the client's environment reaches the server.
- **Rejected:** Accepting other prefixes for compatibility. Accepting the wildcard `SCA_*`: a client could then set
  `SCA_MANAGE_CONFIG` or `SCA_STATUS_CONFIG`, which the server tools read when root runs them.

## Moving the key server keeps its identity (addresses, host keys, overlay peer, root's keys, UIDs)

- **Reason:** Clients, the backend, the jump hosts and the hub all trust it by address and host key; a new identity means touching every one of them. The old machine must never return to the network.
- **Rejected:** A new address and host key with announcements to every client and peer.
