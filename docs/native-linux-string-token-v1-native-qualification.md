# Linux bounded string-token native qualification

This document records the completed ordinary user-space qualification of the
HIA `strnchrnul` and `strsep` adapters. The original source-only document,
all 13 source-only files, all 13 C fixture files, and the complete 85-file native
input closure remain unchanged. This is a separate native qualification document.

**Result:** the one original native campaign passed, and the one independent
public saved-record replay passed. Default runtime adoption remains **false**;
full Linux acceptance remains **HOLD**. Neither this library campaign nor its
data archive demonstrates a kernel syscall, guest boot, physical-memory action,
or full Linux replacement.

## Exact completed artifacts

The ordinary working snapshot is
`/home/qq/heptakernel-b6dee9659703/string-token-v1-native-r1/repo`.
It is an independent fixed-input snapshot without a Git checkout.
The actual commands used `/usr/bin/python3.14`.

| Original artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `build-r1/report.json` | 8,286 | `60fc2eb9db105b908b0299da11fa3d00bf1828d4b107ba75f681a18a44f0c0d9` |
| `native-r1/report.json` | 264,820 | `f305ac1a3f4107f3898ed5542de654e254f5022246a7b5a455aff139eef82e97` |
| `root-saved-replay-r1/report.json` | 216,648 | `161f7257076c2a8cd6e9e65c2b942976379775a8349195cda6ac940e6596d6e9` |

These paths are relative to the ordinary working root, the parent of `repo`.
The original build process was `1a2c43e5480-49c7-1b41f`, the native campaign
was `1a2c44135ad-49c7-1b470`, and the independent saved replay was
`1a2c4453ec8-49c7-1b4e5`. Each has an authoritative exit status of zero,
complete stdout, and empty stderr in the retained original acquisition.
There is **no additional producer replay**. An earlier handoff proposed one;
that historical proposal remains preserved without being counted as execution.

The original source-only revision is
`724cabd0fac82ddce130a59295d044612ff9389b`; the separately reviewed C fixture
revision is `51b04f24d8da90edb90ed55ae539ca96f93d503c`; the native harness
revision is `d79f80981b952ae78d32ad193e9abad26780ee59`.
These are recorded historical identities, not an assertion about a later
remote main branch.

## Public ABI and memory contract

The independent ABI is
`compatibility/native-linux-string-token-v1-abi.json`.
Every scalar argument is passed as a full 64-bit word. View length and
pointer are separate physical words.

| Export | Logical parameters | Physical words | Effects | Result |
| --- | --- | ---: | ---: | --- |
| `native_linux_strnchrnul_v1` | `readbuf root, u64 value, u64 count` | 4 | 10 | Relative stopping offset, or `HIA_BAD_SHAPE` |
| `native_linux_strsep_v1` | `mutbuf source, readbuf delimiters, mutbuf cursor` | 6 | 14 | Token's relative starting offset, NULL sentinel, or `HIA_BAD_SHAPE` |

`HIA_BAD_SHAPE = 18446744073709551360`, the unsigned encoding of `-256`.
The NULL cursor/result sentinel is `18446744073709551615`.
These two values are distinct. The ABI does not return a raw machine address.

The caller supplies stable, resident views. Mutable views are exclusively
owned, and all actual roots are disjoint. The qualification covers those
premises and does not establish overlapping-view, concurrent mutation,
volatile or device-memory, fault-recovery, or atomic-publication semantics.
The declared lengths of accepted views describe real allocated storage.

### Bounded character search

The root length must not exceed `INT64_MAX`; that shape check precedes
the count-zero case. The selector uses its low eight bits, while `count`
remains a full unsigned 64-bit value.

A zero count returns offset zero without reading data. A positive count reads
only while a byte is required to distinguish a match, a first NUL, or the
count limit. It returns the offset of the matching byte or first NUL, or
`count` when the count limit is reached first. A matching byte at offset zero
therefore stops immediately, even if later storage is absent or has no NUL.

When the next required byte is outside the owned root, the adapter returns
`HIA_BAD_SHAPE`. It does not require a terminator in an unused suffix.
The complete input root stays unchanged for both success and refusal.
This bounded admission rule is an adapter contract; it does not claim that
the unbounded original C pointer API can safely inspect arbitrary missing
storage.

### Destructive token cursor

The source and delimiter lengths must each be at most `INT64_MAX`; the
cursor view must have exactly eight bytes. All view-shape checks occur
before the cursor is read or any source/delimiter byte is accessed. The
cursor holds one relative unsigned offset in little-endian form, or NULL.

If the initial cursor is NULL, the result is NULL. No source or delimiter
byte is read, and no mutable byte is written. If the byte at a non-NULL
cursor is already NUL, the call returns that valid empty-token offset and
sets the cursor to NULL without reading the delimiter. An empty token is
therefore distinct from the absence of another token.

For each required nonzero source byte, the delimiter search stops at its
matching byte or first NUL. A delimiter match writes one zero byte into the
actual source and stores the next source offset into all eight cursor bytes;
the returned token offset is the cursor value at entry. At a source NUL
without a separator match, source bytes stay unchanged, the cursor becomes
NULL, and the final token is still returned.

An empty delimiter applied to a nonempty NUL-terminated source returns the
whole remaining token. Consecutive and leading separators produce empty
tokens. A matching delimiter need not itself be followed by a resident NUL
when that suffix is unused. A separator in the final resident source byte
can publish a one-past cursor; a subsequent call needing a byte there is
refused. Such a refusal is separate from the earlier successful call.

A missing required source or delimiter byte, or a view-shape
failure, returns `HIA_BAD_SHAPE` and preserves the complete source and
cursor. Validation finishes before mutable publication. These final-state
properties are checked against full observed roots; they are not a claim
to have recorded every native intermediate load or store.

## Original Linux reference

The reference is pinned to `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The source lock preserves complete `lib/string.c` and
`include/linux/string.h`, plus the two real consumer parents retained for
source mapping. Consumer functions were not executed by this campaign.

The actual C translation unit includes four unmodified, identity-bound
function regions from the complete original `lib/string.c`:

| Function | Original byte offset | Original byte length |
| --- | ---: | ---: |
| `strchr` | 6,794 | 120 |
| `strnchrnul` | 7,747 | 123 |
| `strpbrk` | 10,060 | 166 |
| `strsep` | 10,663 | 195 |

Four exact declaration slices from the complete original header are compiled
through the explicit string shim. The whole original string translation unit
and whole original public header are **not** described as compiled. Complete
parents and exact offset/length/hash bindings remain retained.

The C checker is
`tools/check_linux_string_token_v1_host_reference.py`; its frozen host lock
is `compatibility/native-linux-string-token-v1-host-reference-lock.json`.
The actual compiler dependency file resolves to precisely eight retained
inputs: the wrapper, three explicit headers, and four original regions.
The actual library has three public dynamic exports and no undefined imports:

- `reference_linux_strnchrnul_v1(root, length, raw_value, raw_count)`;
- `reference_linux_strsep_v1(source, length, delimiters, length, cursor, length)`;
- `reference_linux_string_token_observations_v1()`.

The wrapper applies the bounded admission rules before invoking an original
top-level function. Refused admission records zero original entries. The
getter's low word records whether the wrapper actually entered its original
top-level function; it does not count internal calls to `strchr` or
`strpbrk`. Its high word is fixed zero, with no warning-request counter.
Each wrapper call is immediately followed by its getter in a serial sequence;
the volatile counter is not a concurrency guarantee.

The original `strsep` receives the actual source root. The wrapper converts
its actual returned pointer and actual local cursor into relative offsets.
For an initial NULL cursor, the original function is still actually entered;
if its observed local pointer remains NULL, the wrapper performs no redundant
cursor write. For other admitted calls it publishes the observed local cursor
as eight little-endian bytes. This preserves observation of actual original
source mutations and cursor results.

## Completed native schedule

Each row is a distinct part of the executed schedule. The three incorrect
implementations are not counted as correct subject observations.

| Schedule | Actual HIA calls | Observation purpose |
| --- | ---: | --- |
| Ordinary fixed catalog | 56 | Numeric, token, shape-admission and first-required-read boundaries |
| Explicit raw ABI shape probes | 12 | Declared length/shape refusal; separate from allocated accepted views |
| Geometry cases | 48 | Actual aligned and offset roots with complete guards |
| Same-allocation cursor calls | 12 | Three continuous sequences, including one actual caller repair |
| Protected child cases | 32 | Page boundaries, inaccessible unused storage and no-write/no-read paths |
| Deliberately incorrect variants | 3 | One actual distinguishing call per separately compiled wrong template |
| **Total** | **163** | **160 correct calls and 3 incorrect-variant observations** |

There are independently **163 C wrapper calls** and **163 getter calls**,
for **489 direct native entries**. The getter reports **110 actual original
top-level C entries**. Refusals and unused-memory branches are represented
by their own observed admission results; entry counts are not inferred from
a return sentinel.

The campaign retained **978 attempt/return events**, **one between-call
caller repair**, and **656 actual allocations**, including 148 protected
mappings. The caller repair is neither a target call nor a synthesized
after-state. Every recorded attempt binds the exact argument words and
complete before roots; each return records the actual result and after roots.

The same-allocation sequences keep the same HIA objects and, separately,
the same C objects across calls. They include:

- leading, consecutive and trailing delimiters in `,a,,b,\0suffix`;
- a successful token, a missing-required-byte refusal, an actual caller
  replacement of the terminal `X` with NUL in `a,bX`, recovery, and NULL;
- a final-resident-byte delimiter in `a,` that publishes a one-past cursor,
  followed by a refusal without changing the old source or cursor.

Observed cursor outputs, addresses, enclosing allocations, complete roots,
and guards bind every continuation. A model-predicted cursor is not substituted
for the actual preceding result.

The 32 protected cases each ran in an actual child process and have their
own original child exit/wait/PID, mapping/protection observations, and complete
accessible page snapshots. Inaccessible `PROT_NONE` bytes are not claimed
as observed payload. Sixteen of these cases entered the original top-level C
function. Protected children are separate from durable H-runtime process jobs.

### Actual incorrect implementations

Each wrong source is generated by a precise deterministic template change,
compiled twice, admitted by the original prelink/ELF/ABI/stack checks, loaded,
and called once. Its complete source, compiler streams, object, library,
loaded text and actual discrepancy are retained.

| Variant | Distinguishing input | Correct observation | Actual wrong observation |
| --- | --- | --- | --- |
| `search-count-inclusive` | `ab\0`, selector `z`, count 1 | Offset 1 | Offset 2 |
| `separator-no-advance` | `a,b\0`, comma delimiter, cursor 0 | Next cursor 2 | Next cursor 1 |
| `separator-drop-final-token` | Empty token at cursor 0 | Valid token offset 0 | NULL result |

The C side in each row still calls the correct original reference. A wrong
implementation's expected disagreement is not turned into a correct native
success claim.

## Compilation, loaded text and the unchanged stack gate

The correct build was explicitly reused by the native campaign. The correct
source and each of the three incorrect sources had two actual subject
compiler invocations and one actual gate compiler invocation. Thus the four
retained builds contain eight subject compilations and four gate compilations.
The original capacity-24 prelink, complete ELF/ABI checks, linked text checks,
and 65,536-byte stack policy were retained.

All four builds have the same recorded bounds for these two exports:

| Export | Body stack bytes | Entry-inclusive bytes | Required policy budget | Limit |
| --- | ---: | ---: | ---: | ---: |
| `native_linux_strnchrnul_v1` | 1,336 | 1,344 | 8,128 | 65,536 |
| `native_linux_strsep_v1` | 3,240 | 3,248 | 13,840 | 65,536 |

The policy budget includes the original entry return address, three-times
multiplier and 4,096-byte reserve. It is a static bound for this ordinary
linked graph, not a measurement of live kernel stack use or an allowance for
an unknown later caller.

The native campaign compares complete actual loaded HIA and C text with the
corresponding ELF sections before/after the observed calls. It preserves the
before/after loaded-text files and all raw compile streams. No decoder or
metadata projection substitutes for an actual target result.

## Sole independent saved replay

The public reader is `tests/replay_linux_string_token_v1.py`.
The completed independent replay read **582 identity-bound inputs**,
recomputed the four original static builds and **eight export paths**,
revalidated the observed roots/events/cursor chains/reference closure, and
rejected **418 malformed records**.

Its execution guard allowed precisely the original four static-decoder
subprocesses and their four paired spawn observations. Four prohibited-execution
probes were blocked. The replay reports zero new target, C wrapper, getter,
compiler, target-library load and target-child calls. Static decoder children
are not included in that zero target-child count.

The malformed records cover current returns and both sides together, full
raw arguments, case identity/order/multiplicity, shape/admission accounting,
loaded text/build identities, complete roots/guards, persistent cursor state,
caller repair, protected memory observations, original C dependencies, and
the deliberately wrong implementation observations. The exact original
control records and rejection results remain saved.

The 56+12+48+12+32+3 pure synthetic records used before native execution and
their 418 malformed controls remain explicitly synthetic. Their old UUID
ELF fixture is precisely two inert files:
`uuid-guid-v1/build-r1/report.json` and `uuid-guid-v1/build-r1/subject.so`.
No UUID target was loaded or called by that synthetic check, no old build was
requalified, and the retention scope does not expand to the whole UUID tree.

## Earlier source and preparation results remain separate

The source-only interpreter made 83 calls and recorded 690 virtual accesses:
56 ordinary, 12 logical shape cases, 12 reuse calls and 3 incorrect witnesses.
Its results do not count as native calls. The C admission model made 13,651
pure checks without invoking original C.

Two real earlier preparation failures remain preserved:

- `1a2c4015bc1-49c7-1ade4` exited 1 at the original-region trailing-newline
  metadata assertion;
- `1a2c41374e5-49c7-1afbe` exited 1 because an initial exact directory
  inventory included four H-tool control lock files.

Their original reports, candidates, launch responses and full streams remain
historical evidence. Later successful preparation is recorded separately.
No old failed process is rewritten as success, and neither failure is
described as an executed HIA target failure.

## Public entry points

The public Make file is `tools/linux_string_token_v1.mk`.
Its build target is `build-native-linux-string-token-v1`; ordinary qualification
uses `native-linux-string-token-v1` with an explicit
`STRING_TOKEN_BUILD_REPORT`; the saved reader target is
`verify-native-linux-string-token-v1`. The recorded qualification was run
once. Archiving does not rerun any of these targets.

For an existing complete retained workspace, the saved-reader command is:

```sh
make -f tools/linux_string_token_v1.mk verify-native-linux-string-token-v1 \
  PYTHON=/usr/bin/python3.14 \
  STRING_TOKEN_SAVED_REPORT=/path/to/native-r1/report.json \
  STRING_TOKEN_REPLAY_OUTPUT=/path/to/a/new/replay-output
```

This public reader needs the exact original qualified dependencies and
enforces their identities. The data archive reader has a separate purpose:
it validates every archived byte without invoking the saved semantic verifier.

## Data retention and scope

`tools/retain_linux_string_token_v1_evidence.py` imports no project module.
Its preflight binds the three exact owned workspaces, the original reports,
all original identities, the four compiled graphs, the 85 runtime inputs,
the saved loaded texts/events/roots, and the actual process acquisitions.
External core/disjoint dependencies are selected only through exact report
references. System executables under `/usr` are identified separately.

Packaging consumes the exact reviewed plan. Complete payloads are stored by
SHA-256 while each original absolute filename remains a logical label;
duplicate full payloads can share one member. It does not replace roots
with expected values or drop raw logs. Original JSON text and integer lexemes
remain unchanged. Process documents are additionally delivered through
lossless gzip, with compressed and uncompressed identities.

The archive format uses deterministic USTAR inside XZ and consecutive parts
of at most 5 MiB. Its standalone reader verifies the ordered parts, canonical
member metadata, manifest, every complete payload and every logical identity.
It extracts and executes nothing. The validation README, manifest, summary,
part descriptor and reader result report the actual final package identities
and counts after packaging.

The new native prose and retainer are outside the original 85-input closure.
The original source-stage document and all qualified source/report bytes stay
frozen. Whole-kernel behavior, default runtime adoption and full Linux acceptance
remain outside this ordinary library qualification.
