# Native LP64 legacy-getdents record qualification

## Status and scope

This document specifies a new ordinary native campaign for
`src/linux_dirent_batch_v1.hepta`. It is source preparation, not a claim that
the new compiler, stack, target, protection or saved-replay gates have passed.
The operator owns first execution after the inputs and reviews are frozen.

The subject emits bounded LP64 legacy-getdents records from an immutable
directory snapshot. It has no descriptor lookup, live directory iterator,
filesystem mutation, user-copy fault path or pending-signal model. It does
not install a syscall route or change the default image. Full Linux
acceptance remains `HOLD`.

Comparison uses independent hand-written complete-owner expectations and an
independent integer/byte model. There is no isolated original-C translation
unit or host syscall oracle for this capture contract. Every saved row has
`original_c: null`; no C library, compilation or call is claimed.

## Frozen component

The nineteen-file source package remains unchanged:

| Input | Git blob | Bytes |
|---|---|---:|
| HIA | `69c1b10148a538135c0caf4e2d0c80e302393250` | 15,466 |
| ABI | `8ef6970a23d6647375975b1a7b703beeb82c5cf5` | 6,336 |
| Linux source lock | `c338a7ad2ebddbb2149fa593e5c2bf2936386cab` | 13,834 |
| Hand catalog | `d74af3fb9de42d2ef74e6dd9acd1bf2c6ef8e8fd` | 19,046 |

The HIA SHA-256 is
`67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731`.
The ABI SHA-256 is
`18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b`.
Complete manifest: `995c672471bb50f196cf873656bd03c6139cc97b`.

The lock retains nine whole Linux files and eleven exact regions from
`gregkh/linux` commit `ea5adf2e9e933a41805de530979d773340ee0cc0`,
tag `v7.3.10`. Primary `fs/readdir.c` blob
`f2288841337ad10eea121f64db86109aff1ca104` binds
`verify_dirent_name`, `filldir` and `getdents`. These are provenance and
semantic references, not a reconstructed executable syscall.

The author preserves the complete former dirent64 provider through an exact
inverse. Name offset 18 and final-byte type distinguish this legacy LP64
layout. Prior dirent64 qualification is not new qualification.

## ABI and complete owners

```text
native_linux_dirent_batch_v1(
    snapshot: readbuf, request: mutbuf, output: mutbuf
) -> u64
```

Metadata is parameters `[6, 7, 7]`, effects 14. The existing ABI expands it to
six words: snapshot pointer/length, request pointer/length, output
pointer/length. The actual ctypes declaration is
`[c_void_p, c_uint64] * 3 -> c_uint64`, checked before every call. Arguments
and results retain all 64 bits; errno words and the wide wrong return are
never masked.

All three physical owners are disjoint. Each row records their complete
bodies, enclosing canaries or full protected accessible spans, actual
addresses, and view offsets/lengths. Protected disjointness includes both
guard pages. Complete after-owner comparison checks snapshot immutability
and every unchanged request/output byte, including padding and suffixes.

Ordinary allocations are physically read-write with byte invariance checks.
The read-only borrowed snapshot type alone does not prove an OS read-only
mapping. Protected snapshots are physically read-only; protected request
and output are normally read-write. Byte-unaligned views are supported by
this wire protocol; no C struct alignment transport is claimed.

The request is exactly 32 bytes: count, cursor, cookie, capacity. Count<=64,
cursor<=count, capacity<=INT_MAX and output length, and exact
snapshot.length=count*4128 are checked. Records contain inode 0, cookie 8,
u16 reclen 16, name 18, appended NUL and low4-bit type at reclen-1.
Reclen is `round_up(18 + name_length + 2, 8)`. Padding and suffix stay intact.

Name length 0, length>=4096 or slash gives the documented error; embedded NUL
is data. A complete prefix wins over later malformed/non-fitting entries.
Only complete emissions commit request cursor/cookie. Errors before any
emission and EOF preserve both mutable owners. These are exclusive resident
buffer semantics, not hardware-atomic publication or full filesystem f_pos.

## New source closure

New consumers are the adapter, controls, synthetic contract, driver and this
document, under the `linux_dirent_batch_v1` / `linux-dirent-batch-v1` names.
They add to 19 unchanged component and 50 unchanged generic inputs.
Static baseline `ea279b137f9e4d5e39cfcc4d266166f96a57dd72` contains 69 files,
995,211 bytes; all50 generic rows match the existing 157-source timeconv
inventory. Expected final count is 74, subject to first actual exact closure
verification with final consumer bytes and modes.

The driver uses existing `hia_primitives_native`, sealed-library transport,
ReplayAudit and process-group cleanup. It includes recursive local imports,
lock-declared inputs, disjoint input files, prelink source and stack policy.
It neither imports the old dirent64 native harness nor invokes old source
tests or tool bootstrap.

## Independent operator modes

Select a GNU Linux x86-64 LP64 host and existing qualified core/disjoint
compiler files. Record this campaign's actual Python/linker/inspection tool
identities. Restoring exact qualified bytes is not requalification.

Each mode uses a fresh output and does not invoke the previous mode:

```sh
python3 -I -S -B tests/test_linux_dirent_batch_v1_native.py --plan

python3 -I -S -B tests/test_linux_dirent_batch_v1_native.py \
  --build --core-compiler "$QUALIFIED_CORE" \
  --disjoint-compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --output /tmp/legacy-dirent-build-r1

python3 -I -S -B tests/test_linux_dirent_batch_v1_native.py \
  --run /tmp/legacy-dirent-build-r1/report.json \
  --output /tmp/legacy-dirent-run-r1

python3 -I -S -B tests/test_linux_dirent_batch_v1_native.py \
  --replay /tmp/legacy-dirent-run-r1/report.json \
  --output /tmp/legacy-dirent-replay-r1
```

These are example paths, not execution evidence. Internal
`--protected BUILD_REPORT --output PATH` is one bounded acquisition child.
No implicit downloader, author campaign, old test, guest or background job
is introduced.

## Build and stack gate

Four modules are planned: correct plus three returning controls. Each uses
two original disjoint subject compiler invocations and one original core
prelink compiler invocation: twelve compiler processes and four prelink
gate calls. The prelink gate executes its own existing function, separately
counted from the new subject.

Every subject ELF must pass existing ordinary ELF restrictions, export
metadata, source/byte binding, relocation/prelink gates and static stack
reconstruction. The primitive limit stays **65,536 bytes**, with original
minimum factor 3 and reserve 4096. No compiler, allocator, ownership planner,
export filter or stack policy is relaxed.

Actual compiler attempts are journaled for the fixed qualified paths.
Both top-level compiler completions and prelink calls count successfully
completed modules only. A failed module may already have called its prelink
gate before a later stack rejection; its original module report retains that
actual observation. Never infer total gate calls before failure from the
completed-module counter. Attempted processes stay separate. All failed
prefix reports, raw streams, snapshots and journals are retained as failure.

Static source accounting predicts twelve decoder invocations in build, then
thirty-two in acquisition (eight four-module verify_build calls), separately
from twelve in the explicit saved replay. These are per-phase plans until
actual event records establish completion. Build also uses the original
linker/nm commands; acquisition has one protected child and sixty subject
calls. No decoder count is a target-call count.

## Planned acquisition

| Class | HIA calls | Purpose |
|---|---:|---|
| Ordinary | 48 | Records, validation, bounded prefix and unchanged bytes |
| Retained | 5 | Same three owners, four transitions, one capacity update |
| Wrong implementations | 3 | Two owner-only mismatches and one wide return |
| Protected | 4 | Exact-end writes and explicit no-access refusal/EOF |
| Total | 60 | No original-C calls |

Ordinary part has 56 rows, protected part 4; a complete run has 120 actual
attempt/return FFI events. Four subject libraries load in the ordinary worker
and correct loads once in the protected worker. These counts mean successful
path-backed subject libraries. They do not claim importing ctypes or creating
guard mappings opens no process-image handle.

Every call records actual before owners, exact ABI, six words, attempt,
complete return, actual after owners and sealed file/loaded text bindings.
Source snapshots are compared before and after acquisition.

## Actual retained state

All five steps keep the original three allocations. Each next before-state
comes from the previous actual after-state; neither a fixture nor model output
is copied into it. Only one caller assignment is allowed: 8 bytes at request
view offset 24, setting capacity 32 before step 4. The adapter requires role 1,
that field/width and at most one update, then memmoves only that slice and
checks its actual readback against the preceding real owners plus assignment.

Hand returns are 24, 24,unsigned64(-22), 32, 0. Saved verification checks each row
and its physical continuity and actual history. A locally consistent row
whose owners were relocated must fail the cross-step check.

## Protected mappings

One fresh child has a 900-second bound, fixed environment, actual PID, raw
stdout/stderr and bounded process-group cleanup/reaping. Wrong implementations
never run on protected mappings.

The four captures have zero view offsets and tails:

- One-byte name with 24-byte output at the inaccessible page boundary.
- A 4095-byte name with 4120-byte output at that boundary.
- Request length 31 with all three payloads PROT_NONE during shape refusal.
- EOF with snapshot/output PROT_NONE and request accessible.

Normal permissions are snapshot read-only, request/output read-write.
After explicit no-access probes, permissions restore before any after-owner
read. Actual mprotect addresses, full spans, permissions, order and returns
are recorded.

`expected_no_payload_read_views` is a logical model annotation. It includes
output even on successful writes. It never controls PROT_NONE. Only the
separate integer list
`protection_contract.views_with_inaccessible_payload` does. Writable output
does not prove physical read denial. No general access-order equivalence or
full-length NULL-pointer safety is claimed.

## Returning semantic controls

Each unique source edit retains all five other functions, has a complete
inverse, and runs only the valid ordinary single-a witness:

- `name-offset19` moves name/NUL one byte right inside the 24-byte record.
  Return 24 is unchanged; the complete output differs.
- `dtype-fixed18` stores type at 18 before the unchanged name copy overwrites
  it. The final byte retains its fill; return 24 is unchanged.
- `publish-return-plus-u32-range` keeps correct owners but returns
  4,294,967,320 instead of 24. The high 32 portion must remain observable.

Every actual access stays inside valid views. Detection requires the stated
semantic mismatch and a normal target return. A trap, timeout or failed load
is a campaign failure, never a successful wrong-program observation.

## Saved validation and failure accounting

Saved validation checks every complete row, exact types, full return,
index/plan, three owners and canaries, guarded spans, disjointness, unchanged
bytes, permissions, sealed text and all FFI events. Corruption controls alter
only copies of saved observations.

Controls cover bool/float substitutions, pointers/lengths, ABI mutability and
width, fabricated C results, cursor/cookie/capacity, inode/cookie/reclen,
name/NUL/final type, padding, guard geometry, permissions, loaded text, owner-only
wrong outcomes, wide returns and retained relocation. Each must be an actual
change and be rejected, with its name, witness index and error retained.
These are saved-verifier controls, not additional native calls.

On failure, `hia_attempts` and `hia_returns` retain observed FFI boundaries.
Part-level `hia_calls` counts complete verified rows, separately from these
boundaries. Until both parts have terminal reports, campaign totals stay null
and available actual part receipts/counts are retained separately. A later
validation failure cannot turn observed calls into claimed zero calls.
Final saved part verification failure persists FAIL in the part itself.

## Audited replay and preservation

The new saved replay installs ReplayAudit before saved verification. It
prohibits allocation, subject loads/calls and compilation while allowing only
the exact trusted whole-text decoder commands required by stack verification.

The planned decoder count is 12: one four-module verify_build at top level
and one four-module verify_build in each of two part verifiers. This is the
saved-replay phase only; build and acquisition also perform static checks.
Replay requires zero new subject/C calls, zero compilers and zero new
subject-library loads.

The old `tests/test_linux_dirent64_batch.py` saved verifier actually reloads
and calls subjects/prelink gates. It is not used here, and its old results
are not relabelled as new file-only evidence.

Preserve every first failure/success, source snapshots/modes, compiler and
prelink outputs, complete ELFs, decoder/stack reports, attempt journals,
all ordinary/protected records and events, permission records, child receipt
and streams, saved controls, replay audit journal, preparation history and
independent reviews. Byte preservation and publication follow actual terminal
results and cannot rebuild subjects or rewrite failures.
