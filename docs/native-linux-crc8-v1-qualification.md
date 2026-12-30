# CRC8 v1: original-tool native qualification

This document specifies native qualification of the three existing CRC8 HIA exports. The original source-only checkpoint remains in `docs/native-linux-crc8-v1.md`; its source, ABI, permission notice and source-test inputs are preserved. Native acceptance requires the build, execution and audited saved-replay reports below to finish successfully. Model tests, source interpretation and C reference compilation alone do not establish native HIA execution.

This component covers CRC8 table population in both bit orders and checksumming over a captured byte pool. It does not adopt a default kernel runtime, integrate a kernel caller, execute an ILP32 configuration or close full Linux acceptance. These fields remain false or `HOLD`.

## HIA and actual original C interfaces

The correct source is `src/linux_crc8_v1.hepta`, 10,549 bytes, SHA-256 `fb1bd4d8f33e53264598cb1b645ff119331410e1a640517112527fbc58a284b9`. It contains three call-free functions. The author checks its exact source and ABI; the driver checks every public export against the original compiler's six-register-word limit.

| Operation | HIA physical arguments | HIA result | Actual C signature |
| --- | --- | --- | --- |
| Populate MSB | mutable pointer, captured length, raw polynomial: three words | `u64` status | `u8 *`, `u8` → actual `void` / Python `None` |
| Populate LSB | mutable pointer, captured length, raw polynomial: three words | `u64` status | `u8 *`, `u8` → actual `void` / Python `None` |
| Checksum | readonly pool pointer, captured length, table offset, data offset, byte count, raw CRC: six words | complete `u64` | `const u8 *table`, `const u8 *data`, LP64 `size_t`, `u8` → actual unsigned byte |

The C bridge uses `ctypes.c_void_p`, `ctypes.c_ubyte` and `ctypes.c_size_t`; HIA scalars and returns use `ctypes.c_uint64`. Installed `argtypes` and `restype` are checked immediately before invocation. A C checksum result must be a Python `int` in 0 through 255; a boolean is rejected even where Python compares it equal to 0 or 1. Populate returns remain `None`. HIA results are never narrowed, including the deliberately incorrect checksum returning a correct byte plus `2**32`.

Every case retains five full raw scalars: polynomial, table offset, data offset, count and initial CRC. Only arguments used by the selected operation enter its FFI call. The two byte carriers are normalized at the C boundary; HIA receives the supplied full words. Counts and offsets remain full-width.

## Admission and complete captured memory

Populate requires at least 256 captured bytes before any access. Success initializes exactly the first 256 bytes of the view and returns zero. View suffixes, enclosing owner bytes and canaries remain unchanged. Refusal returns the unsigned encoding of `-22`, `18446744073709551594`, without accessing memory.

Checksum tests zero count first: it returns the low eight bits of the initial CRC without checking unused offsets or table extent. For nonzero count it requires pool length at least 256, table offset no greater than length minus 256, data offset no greater than length, and count no greater than length minus data offset, all before the first load. Checksum preserves the complete owner.

No policy cap is added. Huge declared extents in raw-null tests are metadata operands, not resident allocations. The largest resident message here is 65,537 bytes; its entire owner is retained in the observation journal.

Each allocated side has one physical owner and one captured view. C table and data pointers are derived from that same real owner. Equal intervals, common starts, other partial overlaps, adjacency and disjoint intervals retain their actual pointer differences. Both C inputs are byte-aligned, so there is no word-alignment projection or extra C padding. The complete HIA and C owner spans, including guard pages, must be disjoint.

For zero count, C runs only when both offsets fit the capture, allowing both real C pointers to be formed. If HIA ignores an out-of-capture offset, C is skipped: its recorded arguments and value are `None`, it has no FFI events and its independent owner is unchanged. Every raw-null case skips C. No fabricated pointer or result substitutes for a skipped call.

## Exact original Linux C

`tests/linux_crc8_v1_reference.py` builds the exact original `crc8_populate_msb`, `crc8_populate_lsb` and `crc8` regions with the original table-size constant and checked original byte/LP64 `size_t` definitions. The CRC implementation is pinned to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The lock identifies each file's repository, commit, path, full identity and selected regions, including independently pinned type dependencies. The original 3,903-byte source-only lock remains embedded byte-for-byte and retained in preparation history.

The reference contains 14 complete original files and 12 unchanged regions totaling 3,309 bytes, including 754 function bytes. The Broadcom notice remains in the originals and `src/linux_crc8_v1.LICENSE`. The frozen helper binds the exact wrappers; the source lock binds the original dependencies and profile. Neither original algorithm is replaced by the Python model.

A fresh campaign compiles two C libraries and retains commands, environment, stdout/stderr, actual dependencies, tool identities and ELF files. The libraries must match byte-for-byte, expose exactly the three declared oracles and have no undefined symbols or `DT_NEEDED`. Preliminary builds remain separate. `reference.verify` reads saved files and ELF records without compiling or loading target code.

## Catalog and independent CRC histories

The plan contains 5,134 ordinary allocated cases, 61 protected allocated cases, 20 retained calls, 190 raw-null cases and nine isolated wrong-source witnesses: 5,414 HIA calls and 5,152 eligible C calls. Actual terminal reports and complete journals determine successful execution totals. The catalog covers all 256 polynomial values in both directions, all 256 initial bytes for several tables/messages, upper-bit carriers, arbitrary tables, alias geometries, full-width metadata refusals and long resident messages.

The retained sequence keeps one HIA owner and one C owner across 20 calls. It checks each side's complete previous-after → explicit caller byte updates → next-before continuity. Capture offset/length may change, including an empty one-past view, while the physical owner identity stays fixed. Caller updates can change a table byte, message byte or otherwise unused owner byte; all are observed.

`crc_from_previous` applies only to retained checksums. Each side consumes its own most recent successful actual checksum return. Population, refusal and skipped C calls do not overwrite the carry. Each side's model receives its own actual carry and owner bytes.

The sequence deliberately diverges: after a successful checksum, a non-carry zero-count call uses out-of-capture offsets and a different initial CRC. HIA succeeds and changes its carry; C is skipped and retains its prior carry. A subsequent population call changes the table but preserves both carries. Later carry-consuming calls have different actual arguments and can return different correct bytes. Both before/after states are recorded, and copying either side's state into the other is rejected.

## Original-tool build and actual execution

The correct source and nine returning wrong sources are separate builds. Each is compiled twice by the pinned disjoint compiler, admitted by the unchanged original native prelink gate, linked and decoded by the ordinary-native machinery. Every public export receives the complete original stack-policy proof. The expected successful inventory is ten modules, 30 actual compiler attempts, ten gates and 30 public export proofs. Completed modules and attempted compiler processes are separate counts, so failures cannot disappear behind a zero completed-module count.

Wrong modules change MSB feedback, LSB feedback, populate status, checksum return width, XOR indexing, processed count, and full-width count/table/data metadata. The last three have safe resident witnesses: correct HIA refuses and correct C is skipped, while the wrong HIA result is fully observed. C expectations always use the correct contract.

The ordinary part loads ten HIA libraries and one C library. A separate protected worker loads correct HIA and C. Libraries come from sealed memfds; complete original files, loaded `.text`, seals and identities are checked before/after every call. Attempt and return events retain entry, actual signature, full argument words and typed result. Missing, duplicate or extra events fail verification.

Observations retain full backing allocations and canaries. Protected owners have leading/trailing inaccessible pages; checksum mappings are readonly and population mappings writable. Reports count the active table/data ends that actually reach the guard. Earlier-ending views are not described as guarded at their logical end. Raw-null fixtures run only in this worker and only where pure admission proves no access. The worker has a 900-second timeout; exact command, PID, exit, process-group cleanup and streams are retained. Both parts bind the same build/reference and campaign-local paths. No instruction-by-instruction native access-order equivalence is claimed.

## Saved verification and audit

The saved verifier reconstructs the deterministic plan, full expected state, allocation generation, pointer relations, typed returns, event pairs and independent carry continuity. Changed saved records test return width, byte/void typing, signature/arity, full-width arguments, owner bytes/canaries, overlap, loaded text, C skips, retained addresses, caller updates and carries. Event controls separately corrupt real saved argument/signature/return events. Every control must actually change a selected record and be rejected; these controls are distinct from compiled wrong modules.

Saved replay runs inside unchanged `ReplayAudit`. Only the original static decoder over complete immutable subject `.text` is permitted. Ten modules and three complete build verifications require exactly 30 decoder attempts and zero rejections. The first loader/entry guards prevent target loading and invocation during replay. Replay adds zero HIA/C calls, target loads, compiler invocations and guests.

## Reproduction and CI

Use fresh paths and the original restored compilers:

```sh
/usr/bin/python3 -I -S -B tests/test_linux_crc8_v1_native.py --build \
  --core-compiler /path/to/tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/tools/qualified-tools/disjoint \
  --output /path/to/fresh-crc8-build
/usr/bin/python3 -I -S -B tests/test_linux_crc8_v1_native.py \
  --run /path/to/fresh-crc8-build/report.json --output /path/to/fresh-crc8-native
/usr/bin/python3 -I -S -B tests/test_linux_crc8_v1_native.py \
  --replay /path/to/fresh-crc8-native/report.json --output /path/to/fresh-crc8-replay
```

The dedicated workflow restores the pinned compiler capsule, checks source/model/reference inputs, builds all variants, executes both parts and performs audited replay. It retains complete success or failure artifacts. Push and pull-request filters list the complete driver closure as exact sorted paths plus one compiler-capsule glob; the driver verifies equality. Unrelated README, ledger or kernel changes do not enter through broad directory filters.

Retention includes complete builds, raw observations, replay audit, original C/source snapshots, preflights and real failed preparations. Ordered parts, when needed, assemble to one logical archive with a separately checked identity. A retained archive does not establish a portable fresh-location rerun: saved verification also binds interpreter/tool/runtime paths. A native `PASS` covers this captured LP64 byte-interface component; full Linux acceptance remains `HOLD`.
