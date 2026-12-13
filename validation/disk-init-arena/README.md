# Bounded disk-init arena qualification

This checkpoint qualifies `disk-init-arena-v1` against parent
`128a9cc43aa57d6522d5bf11edc3766a266128a4`. It extends the linked-kernel
ceiling to `0x5df000`, keeps DMA and device context below 6 MiB, and preserves
the PMM allocation window and permanent excluded prefix. The writable segment
starts at `0x400000`; real stacks, page tables, and owned contexts above the
old boundary execute on PC and Q35. Kernel end is `0x4ce000`, leaving
1,118,208 bytes before the DMA guard.

The 322-input, 77-object image has SHA-256
`cd24cfff636c2a0523572eae3bed6237e1f1f3d49ca846cb03dd926bd52b16c0`.
Its build report has SHA-256
`8511b8f383efaae915a94b03aea14c68c5ffdd61f8b0d0ca53f96d5e3ce83afa`.

| Final production-image campaign | Boots | Syscalls / complete returns |
| --- | ---: | ---: |
| Writable-media default matrix | 12 | 308 / 308 |
| Read-only-media default matrix | 12 | 308 / 308 |
| PMM and low-memory refusals | 10 | 616 / 616 |
| Anonymous allocation and release | 4 | 132 / 132 |
| Anonymous protection changes | 4 | 140 / 140 |
| Owned usercopy | 4 | 116 / 116 |
| Owned positional iovec | 8 | 224 / 224 |
| **Total** | **54** | **1,844 / 1,844** |

Four separate entry-fixture boots execute 196 GS/setup calls across legacy
and arena profiles. They reuse the actual arena terminal objects while
separately compiling unchanged legacy sources. The combined total is 58
boots; the fixture claim is separate from default-image execution.

Native host campaigns cover boot-memory admission, descriptors, paging,
context, PMM coordination, page claims, and the standalone anonymous
coordinator. Complete-root comparisons and model limits remain in each
report. Host terminal substitutions do not claim privileged execution.
External QMP observation does not write live guest memory or registers.

Actual cache reuse preserves the selected revision, links, full report,
and both images. A same-process positive readback precedes four modified
mandatory-proof rejection controls. The boot-stack bound is 20,032 bytes,
required capacity 64,192 bytes, and reservation 65,536 bytes.

Complete-byte comparison preserves 61 parent objects and 1,831,696 bytes;
16 same-length objects change. The public export map and positional-iovec
caller are unchanged. Eighteen logical owner derivations bind 70 literal
replacements. The original shared owners and compiler qualification fixtures
remain unchanged. Independent source/profile, qualification-gate, literal,
compiled-closure, and root-level object reviews are retained. The literal
proof covers the actual 70 edits; the address-literal scan is finite.

## Verify the originals

```sh
python3 -B validation/disk-init-arena/verify_originals.py
```

This streams every ordered part and archive member, verifies the complete
file index, and cross-binds reports, source snapshots, predecessor files,
object identities, and final counts. It runs no native code or guest.
At the exact qualified source revision, also use:

```sh
python3 -B validation/disk-init-arena/verify_originals.py --check-current-sources
```

That optional check compares the current production inputs and feature
files. It may fail after later source changes; verification of the stored
historical originals does not require the current tree to match.

The zero-padded `originals.tar.xz.part-*` files form one XZ tar stream in
filename order. `original-file-index.json.gz` maps execution paths to portable
members. All complete final campaign directories and the canonical runtime
are included, with commands, source snapshots, objects, images, disks,
observations, and reports. Exact compiler and QEMU identities remain external
reproduction prerequisites. Checkpoint receipts preserve provenance; the
capsule merges their full member contents rather than nesting containers.

Historical r1/r2 diagnostics, the r3 runtime and failed guest, the superseded
observer run, and bounded failed-fixture records keep their original statuses
and contribute nothing to the final matrix. The canonical r4 build uses no
interrupted-build recovery. Its build report correctly says
`runtime_qualified: false`; separate guest reports provide execution evidence.
A queued remote CI job contributes no passing evidence.

Full Linux acceptance, arbitrary kernel placement, general memory management,
and SMP remain **HOLD**. See [the arena contract](../../docs/disk-init-arena.md)
for geometry, profile selection, mandatory build/cache checks, and limits.
