# VM expansion decision: source and saved-model evidence

The frozen `native_linux_may_expand_vm` source and its saved 2,444-case
bytearray-model result passed independent static and transcript review. The
independent reviewer did not import the driver or interpreter, run an HIA
function, or invoke a compiler, linker, native library or guest.

This is the unsigned 64-bit return projection of `may_expand_vm` in
`gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
`mm/mmap.c`, lines 1348–1372. The complete original C file is retained in the
archive. The implementation and caller contract are described in
[`linux-may-expand-vm.md`](linux-may-expand-vm.md).

## What was checked

The source has one readonly 64-byte observation root, one exported `u32`
result, two functions, 14 blocks, 56 value statements and 14 terminators.
The original model therefore reports 70 statements. Eight local calls use
the complete original byte-reader body, with only its function identifier
renamed. The inverse rename exactly recovers that original body. There are
no imports, stores or loans. The declared original views metadata expects
one 352-byte `HIALVW01` record, readbuf type 6, result type 3 and effects 10;
these are source/profile expectations, not a compiled-object observation.

The independent review checked the full frozen source and driver. It then
reconstructed every fixture and complete allocation from the saved case
inventory, evaluated a separate closed Boolean formula, and compared each
saved return, refusal reason and diagnostic-branch projection. The formula
retains modulo-64 additions, floor shifts by 12, the address-space limit
before the data limit, and the zero-soft-limit hard-limit exception. It adds
no saturation, infinity special case or soft/hard ordering restriction.
Invalid record shapes and Boolean encodings are separately identified as
interface refusals outside Linux's valid Boolean input domain.

Every saved per-case receipt also matched independently derived function,
block, operation, branch, read-count, read-address/value hash and step totals.
The reconstruction uses ordinary integer arithmetic and static block counts;
it does not execute the HIA source again. All before-allocation bytes are
retained, with observed after identities and the original complete-equality
check. This establishes consistency of the saved observations rather than a
new observation of a running native process.

| Fixture family | Saved source-model returns |
| --- | ---: |
| Address-space boundaries | 632 |
| Data-limit and hard-limit boundaries | 1,260 |
| Every bit in all eight words | 512 |
| Explicit invalid Boolean encodings | 28 |
| Invalid record lengths | 12 |
| Total | 2,444 |

The original run recorded 1,355 admissions, 1,089 refusals, 2,227,888 model
steps and a maximum call depth of two. The independent readback reconstructed
all 270,455 allocation bytes across the inventory. Exactly 830 cases project
to the C function's warning branch; zero diagnostic messages were emitted.
The component does not implement `pr_warn_once`, its global once-only state
or output. The fixture set is bounded and does not enumerate the entire
64-bit input space.

## Exact byte identities and custody

The HIA source is 4,974 bytes, Git identity
`b21c2cdbc7211d5837d206454f5d8c11a96a2adf`, SHA256
`6bb9773a7ef0a61cae13a8cc6650eb5b03334e81a8fd3f8b9fa7512fb59a987f`.
The original source-model core remains
`17640f77dd5ccaeb1a67042ca2006145cf1b286d`. The original driver remains
`4bcca7951676cd4efdc9609abe19db3fde2e3b5b`.

The unchanged original report is available as
[`report.json`](../validation/linux-may-expand-vm-source-8180/report.json).
It is 6,675 bytes with SHA256
`d1c6be2dddefbdde22fd1b2e049982a40ef87ed5dea55e4e6b959d8ecd3b87ea`.
The complete original compressed case stream is 340,751 bytes, SHA256
`55f4ed811f91c3f0fb39e1875d40f08b80bf514f63781d859404e2f6182e3d11`;
its 2,444 lines decompress to 5,064,080 bytes. All original source, input,
report and case bytes are preserved by
[`archive-manifest.json`](../validation/linux-may-expand-vm-source-8180/archive-manifest.json).
The archive preserves JSON and every u64 value without reserialization.

The independent result is
[`independent-review.json`](../validation/linux-may-expand-vm-source-8180/independent-review.json).
Its first readonly reviewer version counted only value statements. The
reviewer was corrected to include the 14 terminators in the unchanged
model's 70-statement total. That failed reviewer version and its failure
record are retained; the component, original driver, model and original
successful evidence were not edited or rerun.

## Remaining runtime obligations

The observation record is caller-supplied metadata. This result does not
authenticate a current task or MM, produce coherent live `total_vm` and
`data_vm` values, retrieve process limits, classify a real VMA, or read the
actual override under a synchronization guard. The existing MM-policy
payload has none of the missing address-space-accounting fields and remains
unchanged. No live producer or runtime hook is claimed.

The evidence closes a source and bounded saved-model milestone. Original
compiler qualification, actual call-site wiring, caller stack obligations,
MM lifetime, diagnostic behavior and complete Linux admission remain
separate. Full Linux acceptance is HOLD.
