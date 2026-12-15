# Independent model for domain VM request admission

## Current provenance-only synchronization

The current production snapshot is `efcb491b49ed7f0d951a193c16d989cfd9253797`. This revision updates source identities only. Every semantic function and class in the six state/request/transition model files is byte-identical to the reviewed predecessor. State and request cases remain entirely unchanged; the transition case source changes only its oracle-hash assignment and top-level HIA-source assertion.

| Current input | Bytes | SHA256 |
|---|---:|---|
| request HIA | 22785 | `26fd1b1e19864d0262eddaaea506e634882ee8edc1236e4f98af7952f97cb3d9` |
| request ABI | 65599 | `d985e3e309de22f02c6702199296deaac8ecad8278be5523bfd59a3b1795431a` |
| request oracle | 11908 | `6c2fcb642f7172140757d8daaa745ac3b8880dd611876474401c093d01a9ae4f` |
| request cases | 43707 | `e03440a718b04023ad09508179d32eb1b3937794bb0a6f1267874a42ca8635c5` |

This source synchronization performed no Python/AST/model/compiler/native/guest execution and grants no new qualification. Original model and native evidence keeps its exact old source identity. In particular, the parent-provided transition MODEL_ONLY_PASS at `9fc2ff44` remains evidence for `bc618a94e5ef98d178ba30a1626170222ae20324` and production `f37cafd2a0efbf45219bdc00e879b46dbe684adc`; it is not transferred to this snapshot. Any later result must identify its actual current inputs independently.

## Retained original authorship and evidence description

The remainder below is retained verbatim as the original authored description, including its then-current source pins, provenance and execution status. The current source-binding table above supersedes those historical identity labels; all ordinary-byte semantics, designed cases, scope exclusions and original evidence remain intact.

## Status and scope

This checkpoint contains authored Python source and a deterministic case design.
The new model, case stream, compiler, HIA objects and guest have not been
executed for this checkpoint. The status is **DESIGNED_NOT_EXECUTED**. The
4,600 entries below are planned observations, not measured native calls.

The public request component describes a captured mmap, mprotect or munmap
request. It admits existing record data and publishes a private preparation
report. A successful component return does not commit an address space, perform
a Linux syscall, allocate or zero a physical page, install a PTE, invalidate a
TLB, or authenticate the origin of a captured request.

The independent oracle does not read or interpret HIA. Its phase-zero mapping
relation uses an occupied-index set and free intervals. The old native
anonymous-map test file was read as source reference only; it is not imported.
No native loader, ctypes, build support, subprocess, compiler or guest module
is imported by either new Python file.

## Fixed production and reference identities

| Input | Bytes | Git blob or source commit | SHA256 |
| --- | ---: | --- | --- |
| Request HIA | 22,688 | 397ef75af14d994b75ef641499bcd2492f03a166 | a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614 |
| Request ABI | 46,211 | 2888869564efa3fa560a466c34dfd858a710a0eb | f383bacab745e3d9f9182ffbde82613427bb59be959b24fd3c00775f032d510a |
| Request contract document | 26,630 | 41d87e5ce3ae1f9bf814af53b6e49907125339cd | a4ef06d4706699a910030e1adfa0de1dcf9ae4b65499305fa8eaffd3a9944b2e |
| Original phase-zero map HIA | 70,222 | 0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce | 8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a |
| Old native test, read only | 27,033 | 8fb9d238776a1fb41c13445e990dffea1c3335b6 | 483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a |

The request source checkpoint is
bed2a3866fc2cdb3492c8a151a2f79ae2524f94a. The inherited state oracle must be
the 10,722-byte two-pin version with SHA256
194884de766bcd93fbe80bae60c6eb8a4315b9a5a6a6b5ab4e6d2de0924797f3.
It binds the state HIA SHA256
13b1d5eb9032bfa6da5333da353cb043e0e17d66fd6d3e4ac8783401576e031e
and ABI SHA256
dc7a97ef1b3fc5d6b2e603a129d9cea00f1bc83cb8f1e67326ae5aaf00febf7b.

The earlier VM-state MODEL_ONLY_PASS remains attributed to its original eight
source files. The later state compilation result, including its measured stack,
does not qualify this new request component or this new model.

## Source identity synchronization

This source-only revision follows the exact request stack-reduction source
bed2a3866fc2cdb3492c8a151a2f79ae2524f94a. It changes only the request
oracle's SOURCE_SHA256 and ABI_SHA256 constants. The complete case stream
and all eight inherited state, paging, owner and pool model files remain
byte-for-byte unchanged. No model relation or case is removed or weakened.

The earlier request model checkpoint is
d8df67514a667d5391bd8ca759b03700b69fdbb2. Its observed MODEL_ONLY_PASS
remains attributed to its original ten input files and original production
identity. This identity synchronization performs no Python/model, compiler,
native or guest execution and grants no new qualification. Earlier stack
failures remain independent evidence; a later measured object identity must
come from a complete successful static graph build.

## Public model API

`default_task_domain_vm_request_oracle.predict(entry, bodies, lengths=None)`
returns a full unsigned 64-bit component result, every complete after-root,
and JSON-native model information. Input roots are copied to immutable Python
bytes. No integer recorded inside a root is dereferenced.

| Entry | Root 0 | Root 1 | Root 2 |
| --- | --- | --- | --- |
| prepare | read envelope, 128 | read current, 122,880 | mutable plan, 127,872 |
| validate | read envelope, 128 | read current, 122,880 | mutable bundle, 255,744 |

`SIZES` preserves the order prepare, validate; `EXPORTS` binds the two
corresponding native symbols. Backing storage must cover both the canonical
shape and the supplied length. Malformed declared shapes return -22 before
payload admission, while preserving all bytes. The test design uses genuinely
allocated buffers even for rejected shapes. It does not combine a huge length
with a small backing buffer.

The first 64 envelope bytes hold the complete configuration. Eight following
words hold phase, raw number, address, length, protection, flags, fd and offset.
Only the raw syscall number is normalized to its low 32 bits. All other fields
are compared or copied as full unsigned 64-bit values. Negative component
results and planned Linux errno values are separately encoded in two's
complement; the strict inherited word serializer receives only unsigned
values.

The model information includes `request_prepared`, `request_validated`,
`current_admitted`, `private_plan_written`,
`private_work_recomputed`, `recompute_attempted` and
`model_report_ready`. These describe the model's final byte relation.
They are not intermediate machine observations. `model_import_path` and
`model_transitive_import_path` describe predicted provider paths;
`observed_import_calls` remains false. All actual execution, PMM, physical
access, zeroing, transition, activation and syscall counters remain zero.

## Independent preparation relation

Admission first applies the existing independent state-check model to the
configuration and entire current context. Its full-width refusal is forwarded,
with the private plan unchanged. Next, nonzero phase is refused with -22.
The supported request policy then permits mmap only with protection 3 and flags
34, mprotect with protection at most 3, and munmap. Other request numbers
produce -38; excluded policy values produce -95. This ordering precedes
phase-zero mapping errors.

Once admitted, the oracle constructs the full private plan from record
meanings. It clears the header and reply, copies both complete snapshots,
copies the canonical request with only its number normalized, and copies the
entire original 4,640-byte owner record. The last 544 bytes of that owner
record are the map book. Its 64 slot addresses are ordinary values.

The independent phase-zero model has these rules:

- mmap checks zero length and offset alignment before its remaining supported
  policy. It rounds the length to pages and finds the first free interval large
  enough inside the 64-slot window. A full or fragmented book can return
  planned -ENOMEM without changing the book.
- mprotect checks address alignment before its zero-length result. An aligned
  zero-length request returns count zero even for an out-of-window address.
  Otherwise it admits the range and computes the consecutive owned prefix.
  A hole or the window end can produce planned -ENOMEM with a nonempty prefix.
  That partial prefix is preserved in the report.
- munmap checks alignment, nonzero length and unsigned rounding capacity,
  then the window extent. A range containing at least one owner returns the
  entire rounded range count, including holes. A range with only holes returns
  first equal to UINT64_MAX and count zero.
- Neither operation updates the book during this phase. No allocation,
  ownership transfer or page-table transition is inferred.

The request component requires a zero provider return, zero full reply status,
and equality of the entire staged owner with its snapshot. The oracle retains
those checks and their private effects. Under the admitted original graph,
provider-status and owner-mutation failures are unreachable with these inputs;
this case design does not pretend to observe them through altered providers.

A negative planned result becomes RETURN_ONLY except for the precise
mprotect/-ENOMEM/nonzero-prefix combination. Count zero also becomes
RETURN_ONLY. Both decisions precede the generation-exhaustion check. A
nonempty continuation at generation UINT64_MAX returns -75 after private
staging, with the header still unready. Otherwise the request is classified
NEXT_PMM_PREPARATION. That label records a next step and performs none of it.

## Complete plan layout and publication

All offsets are bytes. The 127,872-byte plan is contiguous and fully accounted
for; the oracle preserves any allocation tail after it.

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Report header | 0 | 128 |
| Original envelope snapshot | 128 | 128 |
| Complete current snapshot | 256 | 122,880 |
| Canonical phase-zero request | 123,136 | 64 |
| Original map reply | 123,200 | 32 |
| Complete staged owner | 123,232 | 4,640 |
| Book within staged owner | 127,328 | 544 |

The header has sixteen complete words:

| Offset | Meaning |
| ---: | --- |
| 0 | HKDVRQ01 magic |
| 8 | version 1 |
| 16 | disposition 1 or 2 |
| 24 | planned Linux result, full u64 |
| 32 | first slot |
| 40 | slot count |
| 48 | original current generation |
| 56 | canonical syscall number |
| 64 | next preparation required, 0 or 1 |
| 72 | completed zeroing, always 0 |
| 80 | zero-extended provider u32 return |
| 88 | complete staged owner unchanged, 1 |
| 96 | admission report only, 1 |
| 104 | current metadata-used value |
| 112 | current domain slot |
| 120 | reserved zero |

The production source writes magic last. This final-byte oracle specifies the
complete published header but does not claim to observe store order or atomic
publication. Concurrent mutation and authenticated capture are outside this
ordinary record relation.

## Validation and private work effects

A validation bundle consists of the immutable supplied plan followed by a
127,872-byte private recomputation region. Validation checks magic and version
first, then the exact 128-byte envelope snapshot and exact 122,880-byte current
snapshot. A bad header yields -5; a stale snapshot yields -11. Neither path
writes the bundle or invokes the modeled state provider.

After freshness succeeds, the same preparation relation runs into the second
half. Its first refusal and any private writes are retained exactly. If that
preparation succeeds, validation compares every byte of the input plan with
every byte of the recomputed plan. A mismatch yields -5 while the private work
may hold a complete READY report. The input half never changes.

This comparison proves consistency with the supplied current record. It does
not authorize a commit, prove the requested physical delta, establish the
current hardware root, authenticate a physical owner, or make snapshot copying
atomic.

## Repeatable case-stream protocol

`campaign(seed)` returns a `CaseStream` and a JSON-native design dictionary.
It does not generate fixtures or enumerate the campaign at construction time.
`len(stream)` is 4,600. Each fresh `iter(stream)` independently constructs the
same bounded fixtures and rows for the same exact 32-byte seed.

This is a new streaming protocol, not a runtime substitution for the old
list-backed Suite. There is no random-access or append API. A consumer must
iterate; it must not convert all roots into a retained list. The expected
inventory can be streamed directly to a journal or content-addressed storage.

Every row contains the established fields `name`, `entry`, `category`,
`before`, `lengths`, `root_ids` and `reused`, plus:

- `row_protocol`: heptakernel.ordinary-retained-lifetime-stream.v1.
- `lifetime`: an identifier grouping the complete actual allocation lifetime.
- `release_after`: all roots to retire after this row's complete result and
  before/after byte checks have been journaled and verified.

The full prior root, including its sixteen-byte allocation tail, must exactly
equal a reused row's full before-root. Prefix matching is not accepted.
A root ID is globally unique and never reused after retirement. Lifetimes do
not overlap. The stream retains only one lifetime's complete root states;
global name and identity sets contain strings, not payload copies.

The final release list can include a root not passed to the final call. For
example, a freshness lifetime retains both old and new request/current roots
until its last validation. A native consumer must retain the actual allocation
and address for every one of those roots until the release boundary. A replay
consumer must enforce the same boundary and permanent ID retirement.

Releasing a host test allocation is resource management for the test. It is
not HIA physical resource reclamation and gives no evidence of kernel cleanup.
The independent fixture/model already supplies every root's controlled data;
it cannot replace a failed native return or reset a reused native root.

A future consumer must preserve complete actual before bytes before entry,
then complete actual after bytes and the raw return before assertions. Only
after validating the whole byte relation, guards, tail conservation and
continuity may it retire `release_after`. For replay, retain full prior
payloads and addresses only for active IDs, stream complete history to storage,
and keep retired-ID membership separately. Hashes alone do not replace byte
comparison.

The maximum active inventory is **five roots / 501,840 payload bytes**,
including allocation tails. With the suggested 64-byte guard on each side of
each root, the live guard total is 640 bytes. This is a logical active-root
bound, not a measured Python RSS bound. The sixteen fixture records and
temporary copied buffers also consume memory. Their sizes remain bounded,
and no complete campaign-sized buffer collection is kept by CaseStream.

## Designed inventory

| Category | Prepare | Validate | Total |
| --- | ---: | ---: | ---: |
| Retained plan lifecycle | 64 | 64 | 128 |
| Retained byte freshness | 32 | 64 | 96 |
| Fully allocated shapes | 30 | 30 | 60 |
| Current provider first refusal | 80 | 0 | 80 |
| Phase full u64 | 10 | 0 | 10 |
| Number low-32 normalization only | 56 | 0 | 56 |
| Policy before map errors | 42 | 0 | 42 |
| mmap length and generation | 44 | 0 | 44 |
| mmap full-width address and offset | 60 | 0 | 60 |
| mmap first fit | 80 | 0 | 80 |
| mprotect boundaries | 560 | 0 | 560 |
| mprotect prefix and holes | 240 | 0 | 240 |
| munmap holes and count | 384 | 0 | 384 |
| munmap full u64 | 96 | 0 | 96 |
| Ignored request fields | 80 | 0 | 80 |
| Generation MAX decision order | 24 | 0 | 24 |
| Full-width generation | 28 | 0 | 28 |
| Every report header byte | 0 | 256 | 256 |
| Every envelope-snapshot byte | 0 | 256 | 256 |
| Current snapshot page/field sample | 0 | 222 | 222 |
| Private report bytes and all owner words | 0 | 1,354 | 1,354 |
| Freshly matching inputs that refuse | 0 | 24 | 24 |
| First-refusal combinations | 10 | 10 | 20 |
| Opaque snapshot bytes | 64 | 64 | 128 |
| Seeded request lifetimes | 128 | 128 | 256 |
| Output patterns and tails | 8 | 8 | 16 |
| **Total** | **2,120** | **2,480** | **4,600** |

All entries have three actual buffer arguments: **13,800 root arguments**.
There are **1,296 designed reuses** and **12,504 distinct allocations**.

The reuse arithmetic is explicit:

| Lifetime family | Lifetimes | Calls per lifetime | Allocations per lifetime | Reuses per lifetime | Total reuses |
| --- | ---: | ---: | ---: | ---: | ---: |
| Prepare/refuse/restore/validate | 16 | 8 | 4 | 20 | 320 |
| Freshness with new request and current | 16 | 6 | 5 | 13 | 208 |
| Opaque-byte prepare/validate | 64 | 2 | 3 | 3 | 192 |
| Seeded repeated prepare/validate | 64 | 4 | 3 | 9 | 576 |
| **Total** | **160** | | | | **1,296** |

Other rows have independent one-call lifetimes. All final iteration assertions
retain the literal category, entry, call, reuse, allocation, root-argument and
peak-live limits. These assertions have been authored, not executed here.

The snapshot mutation inventory is deliberately precise. It covers every
header byte, every envelope-snapshot byte, three byte positions on each of the
thirty current pages plus twenty-one structural boundary bytes, all sixty-four
canonical-request bytes, all thirty-two reply bytes, all 580 owner word starts,
and the final owner byte. It does not claim to mutate every byte of the large
current snapshot. Every case nevertheless compares all root bytes.

The case collection includes fragmented first-fit books, full and empty books,
partial mprotect/-ENOMEM prefixes, unmap holes with requested-range counts,
zero-length and full-u64 arithmetic edges, gen-MAX return-only precedence,
same-allocation repeated prepare/validate, stale opaque data, and unchanged old
READY bytes following an early preparation refusal. An old READY marker never
overrides the current component return.

All malformed shape declarations have real backing covering the declared
view. The matrix uses 0, 1, size-1, size+1 and size+8 for each root and entry.
It contains no inaccessible pointer, protected page, deliberate exception,
modified machine code or source-control compilation.

## Eight-model dependency closure

The new cases use only bounded fixture helpers from the existing state and
owner cases. They do not call any old full campaign. The request oracle calls
the existing state check model, which in turn uses the independent paging and
owner relations. The complete transitive model source set must be bound by a
future auditor or native host recorder:

| Model source | Bytes | SHA256 |
| --- | ---: | --- |
| tests/default_task_pool_pair_oracle.py | 26,379 | 0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4 |
| tests/default_task_pool_pair_cases.py | 37,636 | e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85 |
| tests/default_task_domain_owner_oracle.py | 14,929 | 6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3 |
| tests/default_task_domain_owner_cases.py | 30,251 | 61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1 |
| tests/default_task_domain_paging_oracle.py | 8,036 | 26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e |
| tests/default_task_domain_paging_cases.py | 28,345 | 507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4 |
| tests/default_task_domain_vm_state_oracle.py | 10,722 | 194884de766bcd93fbe80bae60c6eb8a4315b9a5a6a6b5ab4e6d2de0924797f3 |
| tests/default_task_domain_vm_state_cases.py | 38,877 | af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a |

No original model file is changed by this checkpoint. A base source/compile
tree may not contain the two state-model paths yet; adoption must supply the
exact existing blobs above before any future import or run. The source hash
constants bind the model's expected contract and do not themselves replace
full saved/current/Git input readback.

The new files are ordinary author source. Their scope remains unqualified
until separate review and a separately authorized actual campaign. Even a
future pure-Python consistency PASS will remain MODEL_ONLY and confer zero
native, guest, hardware, syscall or full-Linux acceptance credit.
