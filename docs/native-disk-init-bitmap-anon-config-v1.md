# HIA bitmap-to-anonymous configuration owner

The new `native_disk_init_bitmap_anon_config` entry constructs the anonymous
coordinator's initial 256-byte header in HIA. It admits a completed cold-memory
handoff, checks the declared physical layout, verifies the handoff's empty
regions, and writes the canonical header only after every check succeeds.
This replaces the responsibility previously held by the guest fixture's
literal header and assembly copy. Guest integration has its own evidence;
this batch qualifies the ordinary native component.

## Interface and write boundary

The disjoint-v1 entry has three buffers and six scalar register words:

```text
native_disk_init_bitmap_anon_config(
    state: mutbuf[77920], phase: readbuf[8], request: readbuf[32]
) -> u64
```

The request contains four little-endian words: declared state address, PML4
address, kernel end, and version `1`. Its declared addresses are checked as
numbers; the calling guest must bind them to the actual ELF symbols and buffer
pointers. The ordinary native tests use synthetic numeric addresses.

| Admission step | Condition | Failure |
| --- | --- | --- |
| Buffer shapes | Exactly 77,920, 8 and 32 bytes | `-EINVAL` |
| Handoff phase | Complete 64-bit phase equals one | `-EBUSY` |
| Cold receipt | Four words at state offset 77,888 equal `[1, 0, 1, 0]` | `-EIO` |
| Version and geometry | Version one; aligned, bounded, disjoint state and page-table regions | `-EINVAL` |
| Empty context | Every byte in `[12288, 16384)` and `[20480, 53248)` is zero | `-EBUSY` |

State, page tables and kernel end are 4 KiB aligned. State and page tables begin
at or above 1 MiB; their complete 77,920-byte and 24,576-byte extents must fit
below the declared kernel end, which cannot exceed `0x5df000`. Bounds are
checked before computing their ends, so wrapped additions cannot admit an
invalid layout.

Success writes exactly `[12288, 12544)`. The live allocator at
`[16384, 20480)`, the remaining state, phase and request retain their original
bytes. Refusals preserve all three roots. A second call on the configured
state fails the empty-context check. The entry imports no providers.

## Measured component result — 2026-12-28

The [complete evidence](../validation/native-disk-init-bitmap-anon-config-v1-20261228/README.md)
records **990 production entry calls**, comprising ten accepted
initializations, eight repeated-initialization refusals, and 972 other shape,
phase, receipt, geometry, overlap, ordering and nonempty-context cases. Every
case uses exact boundary guards at both ends; phase and request are read-only.
Checks compare all state, phase and request bytes after each call.

Seven separately compiled incorrect implementations were detected: ignored
phase, truncated receipt, omitted first or last empty byte, admitted overlap,
wrong second page-table address, and wrong header write offset. All seven
returned normally, so detection establishes a semantic difference rather than
relying on a crash. Production and controls used sixteen deterministic subject
compiler invocations and eight independent prelink admissions.

The saved replay checks **153,647,776 before/after bytes** across the 997
recorded calls. A separate root review replay passed against the unchanged
sources and full artifact inventory. Replay adds no native calls or guest
boots. The archive retains 190 members, including original sources, objects,
prelink outputs, complete compressed call records and the original report.

## Reproduction

Run source checks without invoking the subject:

```sh
python3 -I -S -B tests/test_disk_init_bitmap_anon_config_v1.py \
  --source-only --output /absolute/fresh/config-source
```

With the repository's qualified core and disjoint compilers, run the native
campaign into a fresh directory:

```sh
python3 -I -S -B tests/test_disk_init_bitmap_anon_config_v1.py \
  --core-compiler /absolute/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-directory /absolute/qualified-tools/disjoint \
  --output /absolute/fresh/config-native
python3 -I -S -B tests/test_disk_init_bitmap_anon_config_v1.py \
  --replay /absolute/fresh/config-native/report.json \
  --output /absolute/fresh/config-replay.json
```

The original saved reader checks the report's recorded absolute paths and
source identities. Replaying a newly generated campaign uses its own paths;
relocating the archived campaign requires a separate mapping of original paths
to retained files, without editing the original report.

## Integration status

This ordinary component establishes the header construction and refusal
semantics. Binding its declared addresses to an actual loaded guest, replacing
the assembly initializer, and observing its call in the cold-to-anonymous
lifecycle are tracked as the next integration batch. The default runtime is
unchanged, and full Linux acceptance remains `HOLD`.
