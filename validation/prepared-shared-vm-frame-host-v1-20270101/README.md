# Prepared VM frame — complete retained host observations

The completed R2 campaign records **158 native frame calls** against the
real 49-object component: 118 independent cases, 14 calls retaining their
live roots, 20 guard-boundary cases and six inaccessible-root shape cases.
All resident results compare complete frame/user/system bytes, for a total
of **13,098,752 bytes**. Five original child receipts record exit codes
`-11, -11, 0, 0, 0`; the two deliberate terminal probes each counted zero
subject calls. No privileged instruction or physical memory operation ran.

The [host contract](../../docs/native-disk-init-prepared-shared-vm-frame-host-v1.md)
describes the independent expected-state model and the limits of this
campaign. This publication preserves existing observations; packaging and
later saved-record checks do not rerun the native subject.

## Retained files and dependency

- `summary.json` gives the measured counts, archive digest and scope.
- `manifest.json` lists every original absolute path, byte length, SHA-256
  and POSIX mode in this capsule, and binds its component dependency.
- `native-evidence.tar.xz` retains the complete successful R2 output, its
  original source snapshots and compressed full-root traces, the earlier
  R1 failure, the current two host source files, and three saved-reader
  corruption controls.
- `archive-verification.json` records a full byte and mode readback.

The required dependency is the already published
[`prepared-shared-vm-component-v1-20270101`](../prepared-shared-vm-component-v1-20270101/README.md)
capsule. Its native archive SHA-256 is
`6b91d0846fff3812ab099819b0b365c882c4049d96c4d6c448953c2762a6c8dd`.
Together, the two capsules retain the host campaign and the original native
component, compiler profiles and recursive build evidence. This host
archive intentionally does not duplicate the dependency archive.

All archive members are relative paths under `roots/`. No extraction to
the original absolute locations is performed. Integrity checking requires
only the repository reader, the archive and the manifest:

```sh
python3 -I -S -B tools/package_task_pair_image_apply_v1.py \
  --verify-archive validation/prepared-shared-vm-frame-host-v1-20270101/native-evidence.tar.xz \
  --manifest validation/prepared-shared-vm-frame-host-v1-20270101/manifest.json
```

Saved semantic verification also needs the recorded component inputs at
their original locations. It reconstructs the expected bytes and validates
the existing observations without loading a subject library. The original
R1 failure is kept as a failed attempt and is never counted as a pass.

Successful heap publication, physical zeroing, guest boot and adoption of
the complete runtime remain outside this record. The default runtime is
unchanged and full Linux acceptance remains **HOLD**.
