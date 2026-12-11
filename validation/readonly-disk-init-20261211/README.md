# Read-only disk-init integration: qualification and retention

The local read-only runtime and snapshot campaigns completed successfully before
the execution environment disconnected. This commit preserves the tested source
and a compact result record; it does not contain the complete read-only raw
archive.

## Completed local execution

- One frozen runtime image passed ten PC/Q35 boots with explicitly read-only file
  and raw backends. Four independent disk programs completed 308 actual syscalls
  and 308 CPL3 returns. The remaining six cases retained their expected refusal
  boundaries.
- Eight boots passed memory admission, exposed the actual offered RO bit and
  negotiated feature value 32, and each completed 8,192 native sector reads.
  Their complete 4 MiB snapshots matched the disks. All ten disks stayed unchanged.
- A separate six-boot snapshot campaign completed 32,802 native reads across
  subrange, maximum-range and capacity-refusal cases.
- The same native image passed the separate writable-media campaign. Its complete
  build, host bridge tests and ten writable boots are retained in
  [the native frame-bridge capsule](../native-vfs-frame-bridge-20261211/README.md).

The common image SHA-256 is
`5fa2b3a3c9471faf64b0b84aff003b90f45b01a8710de74259b1e7ac7516cd0c`.

## Interrupted archive publication

The local read-only archive was created and its 3,376 regular members were
reread before upload. The executor went offline while GitHub publication was
reading the artifact manifest; the archive itself was not uploaded. Its expected
identity is 21,267,780 bytes and SHA-256
`165a95fc3f6d677b9d77ed21c52fb27d22bd124f7f5f493e8adf47cab0e8bcef`.
The intended local path was
`/tmp/heptakernel-1810f6ec/validation/readonly-disk-init-20261211/originals.tar.xz`.
This identity records what must be recovered; it is not a claim that those bytes
are available remotely. No missing archive or manifest is represented as retained.

`summary.json` is a recovery/result record, not a replacement for raw guest
observations. Recover the exact archive after executor restoration, or rerun the
ordinary read-only campaign and retain its newly identified artifacts. The
workflow added in this change also reproduces both media modes; its outcome must
be checked separately.

See [the integration contract](../../docs/readonly-disk-init.md) for commands and
scope. Mounted ext2, disk writeback, process ownership, scheduling and full Linux
acceptance remain open. Full Linux acceptance is **HOLD**.
