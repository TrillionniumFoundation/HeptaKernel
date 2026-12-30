# Linux CRC16 native qualification — 2026-12-30

This capsule retains the first complete native qualification of the existing
CRC16 HIA source against the pinned original Linux C function and static
table. It includes actual execution observations, original-tool build records,
a separate audited saved replay, source snapshots, and independent file-only
readback. The existing HIA source remains 2,724 bytes with SHA-256
`54648b51fe42ad0a4368bf07003226a663f8e400634230bc64fda131ec9622d9`.

## Actual completed scope

| Evidence | Recorded result |
|---|---:|
| Complete qualification inputs / bytes | 108 / 1,197,439 |
| Correct plus incorrect HIA modules | 10 |
| Original HIA compiler attempts / completions | 30 / 30 |
| Original native gates / export stack proofs | 10 / 10 |
| Maximum required export stack | 8896 bytes |
| Actual HIA attempts and returns | 4,915 / 4,915 |
| Actual original-C attempts and returns | 4,534 / 4,534 |
| Retained FFI attempt/return events | 18,898 |
| Deliberately incorrect HIA calls | 9 |
| Retained calls / transitions / caller assignments | 20 / 19 / 4 |
| Protected-child HIA / C calls | 309 / 33 |
| Raw-null metadata HIA calls / C calls | 240 / 0 |
| Saved observation corruption controls | 77 |
| Audited saved-replay static decoder processes | 30 |

The ordinary part contains 4,606 HIA and 4,501 C calls. All original-C results
are genuine unsigned-short returns. The deliberately incorrect wide-return
source produces 4,295,015,229 while original C returns 47,933. The HIA result
retains all 64 bits.

HIA receives four physical words: data pointer, captured length, full-u64 byte
count and full-u64 initial CRC. Original C receives low16 initial CRC, data
pointer and LP64 `size_t` count, in that order. Each side has an independent
readonly owner. The records include its complete before/after bytes, prefix,
suffix, canaries, actual pointers, captured views and loaded executable text.

The retained sequence consumes each side's own previous successful CRC.
Rejected metadata preserves that carry. Zero counts, changing captured views
and four caller assignments are explicit. Correct carries coincide here;
this result does not invent a carry divergence or caller-table alias test.

Protected allocations use readonly data and inaccessible guard pages. The
receipt distinguishes enclosing-owner boundaries from actual consumed ranges
ending exactly at a guard. Raw-null cases execute only HIA no-access paths
and never form a C call.

## Exact original C and preparation history

The reference helper preserves the original function and 256-entry static
table. Its ELF check confirms all 512 table bytes, the local symbol and the
read-only `PT_LOAD` mapping. The lock binds 14 complete original files and
13 exact regions containing 4,334 bytes, including the 131-byte function.
The initially published source lock and source-only campaign remain separate
historical inputs.

The final native campaign builds a fresh, byte-identical C pair, separate from
the two preliminary C builds. Each pair records seven GCC driver processes.
The capsule also preserves 17 provenance tests, 14 independent model tests
and two real model hash-seed subprocesses. These are not target executions.

The first transport preflight used synthetic records for the complete
catalog, rejected all 77 synthetic corruptions, checked 20 real allocations
without target entry, and ran six shell syntax checks. Two external
preparation guards failed before any HIA compilation: an overbroad source
assembler substring check and a launch-binding check expecting a historical
review-status label. Their exact scripts, retained tool terminal output,
commands and corrections are preserved with their stated evidence scope.
Neither failure changed a qualification source or caused a target rerun.

## Saved replay and independent readback

Saved replay checks the recorded complete roots, typed arguments and returns,
events, identities, source bindings and retained transitions. Its execution
guard admits only the original static decoder over saved immutable text:
three invocations per module, 30 total. It records zero new HIA/C entries,
compiler calls, target library loads or guest executions.

The independent reader recomputes the CRC and checks complete observations
without a target, compiler, decoder or library load. Its final reader and
receipt are published beside the archive after full member/live readback.

## One logical archive and exact transport parts

The sole logical archive is **10,207,244 bytes**, SHA-256
`63f065c612d9e78fd6f17455d20a07c366e6292ba60128df1abf4bf9cea84f1d`: **1,884 regular members** and
**51,673,821 logical bytes**. Every member's bytes, mode and live original
were checked after creation.

Publication uses 2 ordered slices of at most 8,388,480 bytes. The
archive is not repacked. The actual restoration CLI was executed and its
output compared byte for byte with the sole archive.

| Part | Offset | Bytes | SHA-256 |
|---|---:|---:|---|
| `raw-evidence.tar.xz.part-000` | 0 | 8,388,480 | `38820d54d969015ada8d525589d577d202d74d003141529e514d874178030bf7` |
| `raw-evidence.tar.xz.part-001` | 8,388,480 | 1,818,764 | `f2553093fd80012e26c2085b4235258cad3d38b3063580bba62895771aebc991` |

```sh
python3 restore.py --parts-dir . --output /tmp/crc16-evidence.tar.xz \
  --receipt /tmp/crc16-restoration.json
```

`manifest.json` lists all members; `parts.json` binds the slices;
`assembly-readback.json` records actual restoration. `receipt.json` contains
the complete variant, stack, wrong-call, retained-history and execution-scope
details. Raw commands, streams and reports, snapshots, original-tool evidence,
preflights and independent-reader preparation remain in the capsule.

This is retained evidence, not a demonstrated portable restoration
environment. Some verifiers bind original absolute paths and external host
compiler/runtime identities. No fresh-location full restoration is claimed.
This component result does not establish full Linux equivalence or adopt it
into the default guest runtime. Full Linux acceptance remains `HOLD`.
