# SMB failover capabilities

Core's `mount_converge` owns failover: it elects the source, rewrites the
autofs map, and sequences hosts. This plugin provides the SMB steps it
delegates (`src/failover.rs`).

| Tool | Runs on | Mutates | Purpose |
|---|---|---|---|
| `smb.server-health --source //H/S --mountpoint M` | client | no | Timed **read-only** probe, then requires every SMB layer at `M` to come from `//H/S`. Returns `healthy` / `wedged` / `down` / `unknown`. |
| `smb.consumer-remount --mountpoint M --from //A/S --to //B/S --username U --password-secret N` + `consumers` | client | yes | Moves a pinned mount around the consumers that bind it at start. |

What core calls for a failover from A to B: its own autofs map rewrite,
drain, and autofs restart; then `smb.consumer-remount` on each client per
pinned mountpoint; then `smb.server-health --source //B/S` for each moved
mountpoint.

Guarantees:

- **Credentials:** an inline `username=` (and optional `domain=`) plus the
  orca secret `--password-secret`. The password goes to `mount.cifs` in its
  `PASSWD` environment variable: never argv, never a credentials file.
  `--options` may not carry any credential option.
- **Dry run checks the secret exists**, so it fails where the execute would.
- **Unresolvable hosts refuse.** Hosts are compared by resolved address and
  share names case-insensitively.
- **consumer-remount** is admin-only (dry runs too) and dry-run unless
  `--execute`. It refuses when the mountpoint is mounted from anything but
  `--from`, or when `--from` and `--to` are on the same server. It records
  which consumers are running, stops only those, drains every layer, mounts
  `--to`, verifies the source and a read, and starts them again. Any failure
  unmounts the target, remounts `--from`, starts the consumers that were
  running, and returns an error listing completed steps, rollback actions,
  and rollback errors.
- **Consumers** are `{kind: pct|systemd|docker, id}`; the id must be a single
  target (digits for `pct`).
