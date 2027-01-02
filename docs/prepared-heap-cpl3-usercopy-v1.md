# Actual CPL3 heap and scalar usercopy qualification

The retained runtime120 image now passes a new 34-guest campaign on PC and Q35.
All 172 syscall returns and complete independently predicted memory observations
pass. A separate saved replay reproduces every observation and rejects all
16 evidence-corruption or false-credit controls.

This qualifies actual user-mode heap access and heap-backed scalar read/write
for the fixed runtime120 image. The production default remains runtime105.
Fresh reconstruction of the historical runtime120 builder and production
default adoption remain separate integration requirements.

## Actual execution

| Property | Observed result |
| --- | --- |
| PC configuration | qemu64, 64 MiB RAM, 1 KiB ext2 blocks, fixture variant a |
| Q35 configuration | qemu64, 32 MiB RAM, 4 KiB ext2 blocks, fixture variant b |
| Actual boots | 34; seventeen independent scenarios on each board |
| Completed syscall returns | 172; 86 on each board |
| Heap load/store and release/reuse guests | Four |
| Heap-backed scalar read/write guests | Thirty |
| Complete allocated heap frame bytes compared | 196,608 |
| Frozen source files | 621: original 611-file baseline and ten campaign files |
| Saved replay | 34 observations and 172 returns; zero new guests, subject native calls or HIA compilers |
| Saved controls | All sixteen rejected; twelve reached complete byte-semantic comparisons |
| Backing disk | Complete original bytes compared and unchanged after each guest |

The new disk programs execute their own CPL3 loads and stores. After each
successful unaligned `brk` growth, a user-mode loop reads every word of the
rounded heap pages and records their bitwise OR. It then fills the pages with
a deterministic word pattern and records complete-page checksums, first/last
words and tagged observation records. The release/reuse scenario releases the
whole heap, regrows it, checks every newly exposed byte for zero, and writes a
different pattern.

These user observations are checked together with complete independently
allocated physical frame dumps, complete syscall-register records, ownership
metadata, usercopy request/plan bytes and VFS state. Expected physical addresses
and byte values come from the authored input plus the independent allocator
and I/O models; observed native returns or addresses do not generate the
expected result.

## Matrix

Each row below runs once on PC and once on Q35.

| Scenario group | Cases per board | Returns per case | Boundary exercised |
| --- | ---: | ---: | --- |
| Load/store | 1 | 4 | Zeroed two-page growth and real CPL3 stores/loads |
| Release/reuse | 1 | 7 | Shrink to heap base, regrow, zeroing and a distinct second pattern |
| Read | 7 | 5 | Interior, cross-page, mapped prefix, unmapped start, zero count, bad FD and oversized count |
| Write | 7 | 5 | The same seven address/count/descriptor boundaries |
| Full-page write | 1 | 5 | A 4,096-byte transfer from an unaligned heap address spanning two pages |

The prefix cases request 41 bytes starting thirteen bytes before the end of
the only mapped page. The independent model checks the copied prefix,
published return, persistent file data and cursor, remaining destination bytes,
and complete private request/plan records. Refusals preserve the appropriate
byte ranges and cursor state.

The assembly fixture is derived exactly from the existing disk-user program;
its complete assembly, linked code and final ELF bytes are independently
reconstructed during replay. No controller write supplies heap probe results.

## Independent saved evidence

The saved verifier rereads the complete frozen source, exact runtime images,
all 171 QEMU runtime files, actual loader/version receipts, disk programs,
machine transport and every physical dump. It then reruns the independent
memory observer in separate directories and compares the entire result.

The verifier copies the real original `debug.log` bytes after checking their
recorded size and SHA-256. The source is anchored to
`report.output / case.name / debug.log`, so redirecting a mutated dump does not
redirect its diagnostic log. Existing differing destination logs are refused.
JSON comparison preserves the full observation while explicitly normalizing
tuple/list representation and integer dictionary keys; colliding integer and
string keys, unsupported types, non-finite numbers and cycles are refused.

| Control group | Count | Verification |
| --- | ---: | --- |
| Heap, CPL3 observation, full return, usercopy, break and VFS byte mutations | 12 | Mutated file identities are refreshed; the original semantic observer rejects the changed bytes |
| Unqualified drive transport | 1 | An added drive is rejected by the machine transport contract |
| Unsupported authority claims | 3 | Historical builder replay, default adoption and inherited guest-credit claims are rejected |

The saved campaign confirms that its original report and all original dumps
remain byte-for-byte unchanged. It executes no new guest, subject native
library or HIA compiler.

The first full campaign had already passed its 34 guests, but its saved replay
failed because the independent observation directory lacked the actual debug
log. That original report and failure remain retained. The corrected campaign
was executed afresh from the separately frozen `source-r2`; old receipts were
not backfilled.

## Reproducible inputs

`tools/restore_disk_init_prepared_heap_inputs_v1.py` validates the complete
[611-file source capsule](../validation/prepared-heap-source-v1-20270102/README.md)
and all 496 members of the existing
[runtime evidence archive](../validation/prepared-runtime-stack-recovery-v2-20270101/README.md).
It writes a fresh isolated source tree, the three exact runtime inputs, retained
archives and a complete restore report. Its ten overlay files are fixed by
`compatibility/disk-init-prepared-heap-inputs-v1.json`.

| Runtime input | Bytes | SHA-256 |
| --- | ---: | --- |
| Original build report | 4,593,084 | `7df733d633f741881cdf187917811a65347cf5c47effcd9d0ee278e6cf248bea` |
| Linked ELF | 3,024,568 | `d1400b50aace2fd20ccf71dcc9e71b7b106b9c56c9122527daa18446340bc34f` |
| Boot ELF | 3,018,692 | `385463f5ae3425d44e5f3aac47e699f3c2c85192d5f841ad3d37f48349031951` |

Restoration checks every archive member before writing the selected inputs.
It uses a new destination and does not recreate historical absolute host paths.
The QEMU restorer separately verifies its complete retained capsule and writes
the exact 171-file, 86,022,181-byte runtime.

The checked-in [workflow](../.github/workflows/prepared-heap-cpl3-usercopy-v1.yml)
restores these inputs, runs the pure reference/replay-contract regressions,
executes all new guests, replays every observation and all sixteen controls,
then rereads the input restoration and QEMU. It retains a mode-preserving archive
and independently checks every archived member before upload.

From a checkout, with a fresh absolute evidence directory outside it:

```sh
mkdir -m 700 "$evidence"
python3 -I -S -B tools/restore_disk_init_prepared_heap_inputs_v1.py \
  --output "$evidence/prepared"
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py \
  --output "$evidence/qemu"
cd "$evidence/prepared/source"
python3 -I -S -B tools/run_disk_init_prepared_heap_guest_v1.py \
  --mode full \
  --build-report "$evidence/prepared/inputs/build-report.json" \
  --linked "$evidence/prepared/inputs/guest.elf" \
  --image "$evidence/prepared/inputs/guest32.elf" \
  --qemu-runtime "$evidence/qemu/runtime" \
  --output "$evidence/full"
python3 -I -S -B tools/check_disk_init_prepared_heap_saved_v1.py \
  --report "$evidence/full/report.json" --output "$evidence/saved"
```

## Retained local result

The actual verification used
`/home/qq/heptakernel-945ef59-prepared-heap-v1/source-r2`,
with independent output directories `full-r2` and `saved-r2`.

| Report | Bytes | SHA-256 |
| --- | ---: | --- |
| Full actual campaign | 20,381,635 | `3b96f864579865b4f392836b2c66588cab7e65485b5a9c05df0ddbc75279021d` |
| Independent saved campaign | 6,503 | `35716f5c977007fba903a1dd2452e6afdad8284bd1eebd5b29967e848fe9aac6` |

The fixed-source replay contract has twelve passing pure Python regressions;
the independent heap reference has eight. All original source and earlier
report identities were checked again after the separate source-r2 repair.

## Independent fresh-restoration reproductions

The published capsule was independently restored into a fresh ROG directory and
executed again by durable job `1a2d5a71a44-2493-e02`. All 34 guests and 172
returns pass, all sixteen saved controls are rejected, and the final input
restoration check passes unchanged. The full, saved and final-input stages
return exit code zero. This reproduces the same scenario coverage on a second
host; it does not add new distinct scenarios.

[Hosted run 53273776957](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53273776957)
at commit `c20ae234e87c439abf7dcfac4016986f2f3ffe33` also completes successfully.
Job `164980317559` passes archive restoration, the pure contracts, every one
of the 34 actual guests, all 172 returns, all sixteen saved controls, final
input/QEMU readback and complete evidence archive readback. Its archive reader
verifies 7,261 members.

The [original hosted artifact](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53273776957/artifacts/18457375548)
is `prepared-heap-53273776957-1`, artifact ID `18457375548`, 88,615,356 bytes,
with uploaded ZIP SHA-256
`924737e7ebb6864f583eaef0b13203543ac941e86751e1635c13f35847a79623`.
These results were read from the completed job steps, original job log and
artifact metadata. The 7,261-member readback was performed by the hosted job;
no additional local download of this artifact is claimed here.

## Next integration boundary

Carry these heap observations into a freshly rebuilt production image while
preserving the existing owner layout, full-width status handling, complete
image bindings and original stack bounds. Extend the real heap-backed route
to the remaining vector and descriptor consumers, and requalify the complete
default guest matrix before changing the selected runtime. The whole-Linux
acceptance inventory remains unchanged.
