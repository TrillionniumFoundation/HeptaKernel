# Saved-data review of the per-CPU comparison snapshots

## State and exact sources

This is an inactive source-only saved-data reviewer. Its file is
`tools/review_linux_percpu_counter_compare_saved.py.in`; its declared future
active path is the same name without `.in`. The candidate is Git blob
`bee9162b86b0611dc43b1beeb4e866c581784968`, 83,749 bytes, SHA256
`8b5daae44703af4608add59f267552ea9da9840965849bd91390f4c6c637f856`.

`ACTUAL_PINS = None` is the first substantive gate. It precedes original-file
reads, archive decompression, fixture construction and output creation. A
separate reviewed revision must bind the actual completed run and every
original evidence identity. This source preparation did not run Python AST
parsing, this reviewer, its input recipe, the original model, any HIA entry,
a compiler, linker, library, guest or CI workflow. No repository ref changed.

The unchanged subject is
`src/linux_percpu_counter_compare.hepta`, Git
`98ed4ffda574db32ef7db56fb673da158de340f7`, with ABI
`b7ca0f5169ef55c31980195b1c1b729415f45bce`. The original model driver is
`041c1b1e5fc370d2d3848a24a3bf88fed916edcb`. Its peer
`4efb924e41ccc715eb9caff63db4d911de98c102` and original root review
`58f6662a86119ac6bbb9fd1e845fd35c2213c8f9` are fixed original CI sources.
The model core remains original `17640f77dd5ccaeb1a67042ca2006145cf1b286d`;
the reviewer reads that file as data and never loads it.

The source derives from the already reviewed read-snapshot saved-data reader
`ba4488807ef189417b5698b6d647bd163760b265`; its independent source review
is `719f5bfa5e52616c31eef43c6c663c59827e516b`. The literal relation contains
all fifteen before/after blocks and restores every one of the baseline's
72,715 bytes in reverse. Twenty-four of its thirty-seven complete function
definitions are unchanged. Imports, strict JSON handling, input custody,
ordered access hashing, whole guarded-buffer comparison, write cleanup,
base64 transport and BOM-aware log recovery remain in that preserved text.
The fixed USTAR reader differs only in its exact member count and associated
label, from51 to64. No general archive cap is expanded.

## What the independent arithmetic checks

The pinned original relationship is
[Linux lib/percpu_counter.c, lines292–312](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/percpu_counter.c).
The complete pinned Linux file, headers, x86-width basis and original HIA
helpers are retained by the subject's source relation. This reviewer checks
the defined two-export HIA snapshot relation. It does not implement the live
Linux counter capture or its precise-sum fallback.

| Export | Input | Output | Admitted access |
|---|---:|---:|---|
| `native_linux_percpu_counter_compare_plan_snapshot` |32 bytes|16 bytes|Read words0,8,16,24, then write words0,8|
| `native_linux_percpu_counter_compare_exact_snapshot` |16 bytes|8 bytes|Read words0,8, then write word0|

A wrong input or output length returns private status1, reads no content,
writes no content and leaves the complete output allocation unchanged.
Admitted shapes return status0 and write every output byte. Ordinary input
and output allocations must remain disjoint under the existing ABI. Each
export's three pre-entry alias cases are separate contract refusals with
zero HIA steps and zero byte accesses; they are not status1 HIA returns.

For plan input words `C,R,B,N`, interpret all64 bits of C and R as signed.
The independent oracle first computes these integers:

- `P = ((B & 0xffffffff) * (N & 0xffffffff)) & 0xffffffff`.
- `D_bits = (C_bits - R_bits) mod 2^64`; interpret D_bits as signed64.
- If D is negative, form `M_bits = -D_bits mod 2^64`; otherwise use D_bits.
  Interpret M_bits as signed64.
- The fast branch is exactly `M > P`, using direct Python signed integer
  comparison. It does not reuse the HIA XOR-ordering implementation.
- On the fast branch, output route0 and +1 or -1 from the direct signed
  comparison of C and R. Otherwise output route1 and zero.

The low32 product is unsigned32 even when the batch's low32 signed
interpretation is negative. The upper32 batch and CPU bits are ignored
numerically. All64 count and rhs bits remain significant.

Route1's zero is an invalid comparison placeholder. It requests an authentic
raw precise sum followed by another exact comparison; it does not establish
equality. A positive-clamped sum is not a replacement for that raw sum. The
retained model calls the two closed snapshots separately, and this reviewer
does not add a caller, acquire a capture or perform the fallback.

The exact export uses direct signed64 three-way comparison and encodes
-1 as `2^64-1`, equality as0 and greater as1. It preserves the full output
word, including its upper bits.

The HIA wrapping extension has a defined result at S64_MIN: negating its bit
pattern modulo64 leaves S64_MIN, whose signed magnitude is negative. Since
P is nonnegative, this path cannot take the fast branch. That arithmetic
statement is not a proof of C signed-overflow or C `abs(S64_MIN)` target
behavior. Both qualification fields remain false. The strict original C
representable-and-non-MIN difference domain is `-2^63 < C-R < 2^63`;
this scope does not add a runtime numeric refusal outside that domain.

## Saved access and receipt review

The independent byte schedule hashes the exact input bytes in word order,
eight little-endian bytes per word, followed by all expected output bytes.
The expected strings include the allocation label, byte offset and byte
value. The complete before/after allocation records, both guards, immutable
input, original status and output poison replacement must all agree. A
saved event digest is evidence about the saved model observation; it is
not a physical or atomic memory observation.

Receipt checks use fixed source arithmetic. They do not parse HIA or
dispatch instructions:

| Fixed part or path | Body operations / blocks | Step relation |
|---|---|---:|
| Original read_word helper |100 /19|139|
| Original write_word helper |92 /19|131|
| Shape refusal |8 /2, one entry|13|
| Plan success |4 read helpers,2 write helpers; public33+2D+4F operations and6+F blocks|864+2D+6F|
| Exact success, greater |2 read helpers,1 write helper; public19 operations and4 blocks|437|
| Exact success, equal or lesser |same helpers; public20 operations and5 blocks|440|

D is1 only for a negative signed modular difference; F is1 only for the
strict fast branch. Every function, visited block, operation, branch,
byte read, byte write, written position and maximum depth must match.
The original core's full bookkeeping equation is also checked:
`steps = function entries + 2*block entries + body operations`.
An ordinary successful call has maximum depth2; a shape refusal has depth1;
a pre-entry refusal has depth0. Original limits remain2,000,000 steps and
call depth32.

The finite input recipe is the original driver's complete
`enumerate_cases` function under five transparent textual substitutions:
its function name, `require` to `need`, word packer name, `U64` to
`MASK`, and `SIGN64` to `SIGN`. This source preparation did not enumerate
it. It preserves all signed pairs, strict-threshold neighbors, unsigned32
products, ignored high32 carriers, walking bits, full-width exact comparisons,
poisoned outputs, deterministic mixed inputs and shape cases. The original
MAX_CASES3000, MAX_LINE65536 and MAX_TRACE64MiB are unchanged.

## Source, archive and report interfaces

The runtime source table contains25 original model inputs and four further
original CI inputs: the model's independent review, model root review,
original CI collector and original workflow. Thus29 complete original source
files are required. The new reviewer itself is separately byte-bound. The
source-preparation catalog also records two immutable derivation inputs and
three existing report/custody references; these are not falsely inserted
into the original29-source archive.

The exact original archive membership is:

- 30 model files:25 original source snapshots plus original case inventory,
  compressed full trace, attempt ledger, trace index and model report.
- 29 original CI input snapshots.
- Two original process streams, two original invocation receipts and the
  original CI report.

This totals64 ordinary files, each with its exact identity and mode0600.
The saved raw API responses, job log, archive manifest and canonical
base64 archive transport are six separate original evidence roles.
The USTAR reader checks every declared regular member, checksum, mode,
zero padding, complete gzip CRC/ISIZE and trailer. The four complete
original FILE/PART log exports must agree with the unmodified archive
and its original reports. UTF-8 BOM support remains preserved.

The future saved-data reviewer checks original run/job/commit/workflow
success, source snapshots, both report interfaces, original driver CLI,
invocation observations, complete streams and every original trace line.
It compares the entire reconstructed finite case inventory, entire raw
row index and complete start/return/refusal ledger. It re-derives the
full saved-statistics container rather than comparing a container to one
nested counter map. Original raw JSON and large integers are never replaced
by parse/reserialized reports.

On success there are exactly two new files:

| File | Meaning |
|---|---|
| `report.json` | `heptakernel.linux-percpu-counter-compare-saved-data-review.v1`, status `SAVED_DATA_NUMERIC_REVIEW_PASS` |
| `checked-records.jsonl` | One complete independent saved-data check receipt per ordinary or pre-entry record |

The success report keeps `original_model_receipt`,
`original_CI_receipt`, all original source/evidence identities, full
readback flags, zero execution fields and the explicit open qualifications.
A failed run removes its own unverified PASS output and preserves a
protected failure report and partial derived-output inventory. No candidate
was run in this source preparation, so no such actual output exists yet.

## Existing evidence is a reference, not a new result

Original CI run50062842565/job154337855690 at source
`d4128f288f4be9fa0cad981fafe18a7062bed661` already produced model report
`82350c2e82440dd573066391075e0c0031d6b589` and CI report
`cf2c1c3114d3a18776b450a36f68e064fce57036`. Their recorded counts are
2,207 ordinary returns plus6 pre-entry refusals,2,213 trace records and
4,426 ledger events. Root's existing byte-custody report is
`e0a8ce5a3ab83f53b8d2f6af457f53123ef214e9`. Those exact raw report interfaces
were read while writing this source. None of those existing counts is
presented as a new saved-data review, and ACTUAL_PINS remains None.

Future activation and one reviewed literal binding remain separate work.
No live CPU count, batch producer, chosen configuration, READ_ONCE,
sum-capture authority, lock/IRQ/migration protection, native machine code,
caller wiring, counter publication or whole Linux runtime behavior is
qualified here. `full_linux_acceptance` stays `HOLD`.
