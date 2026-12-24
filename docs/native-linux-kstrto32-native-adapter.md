# Ordinary kstrto32 adapter: source candidate

This packet contains an unexecuted two-export case adapter, 22 pure data controls
and a separate private runner proposal. It preserves the frozen kstrto32 core
without modifying the shared runner, compiler, static admission, Make or CI.

## Qualification and exact ancestry

The core is source packet `2c96fbb23430d5f6de6ae3bfa7c0b5df9833ffd6`.
Its original SOURCE22 controls are data inputs only and are not rerun by these
adapter controls. This candidate has no executed data test, build, load, call,
saved replay or guest result. SOURCE22 remains independently subject to its
reviewed R2 preparation and exact source request.

The adapter parents have separate actual pure-data qualifications:

| Parent | Actual report | Tests | Physical / functional inputs | Imported project modules |
| --- | --- | ---: | ---: | ---: |
| kstrtoull | 7997cabd625c0ab14747b0305c7d97487e01b819 | 16 | 38 / 36 | 4 |
| kstrtoll | a60a684a4293e9d6e26c76300d5b51b599aa5b85 | 19 | 42 / 40 | 4 |

Both reports record zero compiler, decoder, gate, subject load/call and guest
execution. Earlier immutable derivation proofs retain their creation-time
UNEXECUTED labels. Later parent data results are bound separately. Historical
unsigned and signed private runners confer no native qualification here.

The new adapter is six exact whole-text replacements from signed adapter
`b6e1c9b2b3522f98d56101989209f5bddd031f1d`. The complete unsigned-to-signed
eight-edit ancestor proof is retained. The clone_args and _checked_pin helpers
are byte-identical to both parents.

## ABI and entry routing

| Export | Logical parameters | Flat words | Result / effects | Successful output |
| --- | --- | ---: | --- | --- |
| native_linux_kstrtouint_v1 | captured:readbuf, raw_base:u64, output:mutbuf | 5 | u64 / 14 | 4 little endian bytes, 0..4294967295 |
| native_linux_kstrtoint_v1 | captured:readbuf, raw_base:u64, output:mutbuf | 5 | u64 / 14 | 4 little endian two's complement bytes, -2147483648..2147483647 |

Both records are [6,1,7], result1 and contract1. There are two exports, no imports,
and 32 + 2 * 320 = 672 metadata bytes. The existing static helper
`8ee2dcae191015a71a8301a4559e853da09a16a6` already accepts this ordinary u64
signature within its six-word limit. Its full text and all admission checks remain
unchanged.

The exact public entry is passed to the independent integer oracle. No label
inference or entry merging is used. Entry and raw status have strict Python
types; a bool does not stand in for an integer. The captured input retains every
byte, the radix retains its full raw-u64 word, and output is an independent owned
bytearray copy. Zero-length refusal views remain genuinely zero length.

## Frozen Linux behavior

The fixed Linux source is commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The adapter does not introduce a
parser. It calls the independent frozen reference using its exact public entry.

The core admits a 1..4096-byte capture containing NUL, normalized radix 0..16, and
exactly four output bytes. Base1 retains the pinned all-zero behavior; unsupported
Linux bases are not generalized. Bytes after the first NUL remain in all complete
input roots. Shape admission precedes loads. Within admitted input, checked
unsigned64 overflow precedes trailing syntax, which precedes the signed64 and
32-bit range checks. Every rejection leaves the entire output unchanged.

| Entry / captured token before NUL | Status and complete output |
| --- | --- |
| unsigned / 4294967295 | 0; ffffffff |
| signed / 2147483647 | 0; ffffff7f |
| signed / -2147483648 | 0; 00000080 |
| signed / -0 | 0; 00000000 |
| unsigned / -0 | EINVAL; original output |
| either / 4294967296! | EINVAL; original output |
| either / 18446744073709551616! | ERANGE; original output |
| signed / -18446744073709551616! | ERANGE; original output |
| unsigned / -18446744073709551616! | EINVAL; original output |

-22 and -34 remain full-u64 status encodings. A successful signed value is a
four-byte result bit pattern, not a signed status and not an eight-byte result.

## Complete source and data binding

All 23 ordered author pins are retained: 19 complete Linux files, the unchanged
Disjoint profile lock and three full parent fixtures. The source lock already
contains the correct top-level commit alias. No core lock, author or ABI change
is needed. Pin checks compare full byte counts, SHA256, Git blob identity, mode
and canonical non-symlink paths. Other components return an empty set before any
root conversion or file read.

The planned isolated data-control inventory is 45 physical files: all original
32 core inputs, three new adapter/control/document files and ten complete
ancestor/proof fixtures. The original core document is deliberately checked as
part of the unchanged 32-file expectation; this adapter document is the sole
planned nonfunctional input. Thus the intended functional set is 44. Seven
actual .py files may be parsed in preparation; four project modules are intended
to be imported during data controls: adapter, original cases, independent
reference and new data controls. Author, original SOURCE22 controls and HIA VM
are only source data. These are planned counts, not an actual read closure.

## Meaningful controls

The complete 27-edit control derivation returns exactly to signed parent
`4e7f845846f6120a7f975a2d3f43f39d2996842b`. Eleven full top-level helpers and
the existing clone/carrier method are unchanged. All 19 parent concerns remain
explicit for the new two-entry/four-byte contract; the old alias-creation check
becomes an exact unchanged-core/existing-alias check. Three direct controls are
added for exact oracle dispatch, four-byte publication and original-case fields.

The 22 requirements cover:

1. Full frozen source identities and both exact ABI records.
2. All original case fields, entry counts and order.
3. Independent predictions and unchanged caller/source state.
4. The full original corpus across all eight synthetic offsets.
5. All 110 literal facts at every offset.
6. Raw high32 radix aliases without observer normalization.
7. First-NUL behavior with complete ignored suffixes retained.
8. Invalid shape/radix inputs and unchanged complete roots.
9. Independent output ownership and strict contiguous byte carriers.
10. Refusal of malformed oracle status, shape or failure publication.
11. The full unmodified core and already-present commit alias.
12. All 23 author data pins and all 19 Linux lock rows.
13. Path, bytes, hash, mode, missing-file and symlink refusals.
14. Whole private registration inverse and unchanged machine functions.
15. Full-root and strict-type observer mutations for both exports.
16. Full adapter ancestry and pure import boundaries.
17. Literal signed32 zero/minimum/maximum and negative bit patterns.
18. Unsigned overflow, trailing syntax, signed64 and narrowing order.
19. Both-entry grammar, radix aliases and NUL suffixes.
20. Exact independent oracle arguments and strict entry carriers.
21. Four published bytes only, complete guards and shape refusals.
22. All original immutable fields and entry/carrier admission.

No original row is dropped or relabeled. The adapter preserves name, entry,
captured, raw_base and output for all 18,670 rows: 9,330 unsigned and 9,340 signed.

| Original list from new controls | Planned rows | Scope |
| --- | ---: | --- |
| OBSERVATIONS | 149360 | 18670 cases times eight synthetic offsets |
| GOLDEN_OBSERVATIONS | 880 | 110 literal facts times eight offsets |
| REFUSAL_OBSERVATIONS | 58 | 29 corruptions per entry |
| DOMAIN_OBSERVATIONS | 568 | signed bits, priority, grammar and byte publication |

All rows preserve complete integer carriers and full root hex with relative
offsets. They explicitly record machine_calls=0. The observer corruption set
also switches to the other valid entry when the output bits happen to agree;
entry identity must still be checked. False-as-zero, reordered/missing roots,
changed guards, masked radix words and truncated input tails are rejected.

## Private ordinary proposal

The proposal starts from published runner
`b59b75cf7ed4d3f7cb8dbcb33aa1b91f17467f9c`, read at
`a44a18c3a06dcdf686b2f74be3d96fcb4cd625b1`. A complete later read at
`62a48a2689f6548f0e249764a2dfb03a91b37305` confirmed the same runner and
static-helper bytes.

Its only four changes add kstrto32 to COMPONENTS, route both corpus/reference
roles to linux_kstrto32_native_cases, declare this component's exact author data
paths, and select offsets 0..7 for this component only. All 21 published mappings
survive. Of 39 top-level function/class bodies, 37 are byte-identical; only
source_paths and campaign_alignments contain explicit insertions.

The private file is a review artifact for a future separate checkout. It is not
installed in the shared source tree and does not change Make, CI or main.
The existing sealed loader, full text/ABI binding, observer, stack checks and
saved verifier are unchanged.

The future plan is 149,360 calls, split 74,640 unsigned / 74,720 signed, with 298,720
begin/return journal rows. Per before-or-after census the two owned roots would
span 26,826,904 bytes; both before and after total 53,653,808 bytes. Each original
case contributes 8 *(128+captured_length+output_length)+56 across offsets 0..7.
These are static source arithmetic targets, not executed observations.

## Remaining steps

After independent core SOURCE22 and source review, prepare a fresh explicitly
bounded data-control stage with its own exact request and dir_fd-aware audit
boundary. The original SOURCE22 suite must remain data-only in that stage. Keep
the four original lists and all complete raw streams if tests run.

A machine phase requires separate review of actual private source/tool closure,
exact build request, complete object/library ABI and text, fixed stack bound and
original execution records. No old native closure count is inherited. Only then
could an ordinary host campaign and saved readback be considered.

This candidate changes no full-Linux, syscall, default runtime, guest or compiler
qualification status.
