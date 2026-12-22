# Native Linux dirent64 batch emitter

The HIA export `native_linux_dirent64_batch` implements complete resident
record emission for a bounded immutable directory snapshot. It preserves
alignment padding and unfilled output bytes, and commits only complete
records. It is **not a complete getdents64 syscall** and is not selected by
the default kernel. FD lookup, filesystem iteration, user-memory copyout,
signals, locking, and dispatch remain separate integration work. Full Linux
acceptance remains HOLD.

## Linux basis

The new [source lock](../compatibility/native-linux-dirent64-batch-linux-source-lock.json)
pins Linux stable **v7.3.10**, commit
`ea5adf2e9e933a41805de530979d773340ee0cc0`, observed on kernel.org on
2026-12-22. GitHub reported the tag signature valid; this work did not perform
local GPG verification or execute a v7.3.10 kernel.

Primary definitions are
[fs/readdir.c](https://github.com/gregkh/linux/blob/ea5adf2e9e933a41805de530979d773340ee0cc0/fs/readdir.c),
[include/linux/dirent.h](https://github.com/gregkh/linux/blob/ea5adf2e9e933a41805de530979d773340ee0cc0/include/linux/dirent.h),
and [include/linux/fs_dirent.h](https://github.com/gregkh/linux/blob/ea5adf2e9e933a41805de530979d773340ee0cc0/include/linux/fs_dirent.h).
Seven full upstream files are retained with their licenses and bound by size,
SHA-256 and Git blob identity. The repository's older Linux lock is unchanged.
Six files match the project's v7.3.4 reference byte for byte; full fs.h differs,
as recorded in the new lock.

Linux's pinned filldir64 writes fields, name bytes and a terminator, leaving
alignment padding alone. Its name check rejects zero length, length at least
PATH_MAX and slash; it does not separately reject embedded NUL. The type uses
S_DT_MASK. This component follows those emission rules.

## ABI and ownership

The [machine-readable ABI](../compatibility/native-linux-dirent64-batch-abi.json)
is authoritative. The ordinary Link-views object has one export, zero imports
and zero external calls, effects read/write/trap (mask 14), and contract 1.

| Argument | View | Meaning |
| --- | --- | --- |
| snapshot | readbuf | Exact immutable array of slots |
| request | mutbuf | Exact 32-byte request/progress record |
| output | mutbuf | Resident output and any unused suffix |

These pass as six x86-64 SysV scalar words: pointer and length for each view.
The u64 return holds a nonnegative byte count or two's-complement negative
Linux errno. All views must be valid, disjoint and resident throughout the
call. The caller keeps input stable and serializes request/output access.
The code does not recover from memory faults or concurrent mutation/unmap.

### Request: four little-endian u64 words

| Offset | Field | Accepted values |
| --- | --- | --- |
| 0 | entry_count | 0 through 64 |
| 8 | next_entry | 0 through entry_count |
| 16 | position_cookie | Any 64-bit bit pattern |
| 24 | capacity | 0 through INT_MAX, also at most output.length |

Only request[8:24] changes after positive output. Count and capacity stay
unchanged. Every nonpositive result leaves request and output unchanged.

### Snapshot: exactly entry_count times 4128 bytes

| Slot offset | Bytes | Field |
| --- | --- | --- |
| 0 | 8 | inode |
| 8 | 8 | next_cookie |
| 16 | 4 | name_length |
| 20 | 4 | type_flags |
| 24 | 8 | Reserved, ignored |
| 32 | 4096 | Name storage |

A valid name has 1 through 4095 bytes. Zero length, length at least 4096,
or slash anywhere in the specified bytes produces EIO before the first
emission. The slash scan continues beyond embedded NUL. Otherwise arbitrary
bytes, including embedded NUL and non-UTF-8, are copied exactly, followed by
one additional terminator.

next_cookie is an opaque iterator-supplied next-position cookie. All 64 bits
are preserved without arithmetic, sign or monotonicity assumptions. No dot
entry order is assumed. The caller must supply actual iterator cookies;
this component does not invent filesystem positions.

### Output record

| Offset | Field |
| --- | --- |
| 0 | u64 inode |
| 8 | 64-bit next cookie |
| 16 | u16 record length |
| 18 | type_flags & 15 |
| 19 | Exact name bytes, then NUL |

Length is `round_up(19 + name_length + 1, 8)`. Only header, name and NUL
are written. Padding and all unused suffix bytes remain unchanged. Shape
checks precede slot reads; name validation precedes the fit decision.
The bounds imply a maximum snapshot of 264,192 bytes, record lengths of
24 through 4,120 bytes, and at most **263,680 emitted bytes**.

## Return and progress

| Condition | Return | Mutation |
| --- | --- | --- |
| Invalid request/snapshot shape | -EINVAL | None |
| First remaining name invalid | -EIO | None |
| First valid record does not fit | -EINVAL | None |
| End of snapshot without emission | 0 | None |
| One or more complete records | Positive sum of record lengths | Complete prefix fields/name terminators and request[8:24] |

A later invalid or oversized record ends a successful complete prefix.
The next index identifies the first unemitted slot. No partial record is
written. This is a logical commit under exclusive fault-free residency,
not hardware-atomic publication to concurrent observers.

Snapshot progress does not promise filesystem f_pos rollback on error.
The actual Linux 6.18.64 reference shows that a filesystem can advance an
internal position before returning EINVAL without emitting any record.
The harness retains that behavior; it compares positive emission cookies,
without asserting zero/error positions equal local slot progress.

## Commands

Use qualified Core and Views tools and fresh output directories. Core's
original bootstrap-report.json must stay beside its binary. Views requires
its original report, four locked binaries and two candidate sources. Reusing
these original tools is not a new bootstrap qualification.

```sh
python3 -I -S -B tests/test_linux_dirent64_batch_records.py \
  --views-compiler-dir /absolute/qualified/views \
  --output /absolute/fresh/records

python3 -I -S -B tests/test_linux_dirent64_batch.py \
  --core-compiler /absolute/qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /absolute/qualified/views \
  --output /absolute/fresh/native

python3 -I -S -B tests/test_linux_dirent64_batch.py \
  --verify-only /absolute/fresh/native/report.json \
  --output /absolute/fresh/saved
```

[tools/linux_dirent64_batch.mk](../tools/linux_dirent64_batch.mk) provides
equivalent targets. Saved replay rejects substitute compiler arguments
and does not rewrite original receipt paths.

## Actual validation

Fresh persistent r3 completed **1,553 subject native calls**: 1,351 cases
from an independent struct-based whole-buffer oracle and 202 Linux-output
comparisons. The oracle checks all input, request and output bytes, including
padding. Input mappings are read-only; every logical view ends at a PROT_NONE
page and complete accessible mappings are checked with canaries.

Cases include alignment/capacity boundaries, invalid shape, zero views,
name-before-capacity error precedence, successful prefixes before refusal,
slash beyond embedded NUL, full-width inode/cookies, nonmonotonic cookies,
high type flags, 1,000 deterministic seeded cases, and **64 names of 4095
bytes**, actually emitting the maximum 263,680 bytes.

The private Linux 6.18.64 directory produced 19 observed records. Its 203
real getdents64 calls comprise one snapshot and 202 comparisons, including
capacity probes and continuation retries. Names, order, cookies and full
raw buffers are retained. Eight zero/error calls changed position; this is
recorded rather than forced to match snapshot state. These are host Linux
calls, not guest execution or execution of the pinned v7.3.10 source.

Two empty-PATH native Views compilations produced the same 13,080-byte
subject ELF. The locked Core compiler compiled the unchanged view prelinker
once. The gate admitted the same sealed memfd bytes used by ld. The complete
object text is bound to the linked library and actual loaded memory.

Three wrong HIA variants—four-byte record alignment, an eight-bit type mask,
and 32-bit inode truncation—were each compiled twice, admitted, linked and
actually called. Each caused a detected whole-buffer discrepancy. Those are
three additional control calls, not successful subject calls.

Saved replay made a further 1,553 subject calls, three control calls and
four gate calls from retained original bytes, with zero new compilations
or Linux calls. The new campaign also made four gate calls. Six record
controls used two real compiler processes (one success, one rejection) and
one real Python timeout child. Simulated interruption and missing-status
fixtures are identified and not counted as actual children.

All campaigns have **zero guest boots**, zero default-kernel getdents64
execution and no full Linux acceptance. The parent-owned 60-call Linux
reference is a separate package and is not included in the 203 calls above.
Earlier transient native cohorts lost their raw evidence in an environment
reset; those observations are not reconstructed or counted here. The r3
package retains the new commands, statuses, raw streams, original tool
inputs, exact source, objects, both case journals and archive readback.
