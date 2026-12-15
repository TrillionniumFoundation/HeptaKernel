# Independent normal model for domain ownership

Status: **AUTHORED, NOT EXECUTED**. This checkpoint adds an independent Python byte/set oracle and a deterministic case inventory. It does not run Python, a compiler, an object, a privileged instruction, a physical allocator, or a guest. The 2,381 entries below are designed calls until an independently recorded native campaign completes.

## Exact interface and sources

The subject is the unchanged source at 71a480faabc40c264c9827be5b1fec5b4566fadf:

| Input | SHA-256 | Git blob |
| --- | --- | --- |
| src/default_task_domain_owner.hepta | 7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415 | 2be541a08f529a919a0db95b7743e1fe5562e35b |
| compatibility/default-task-domain-owner-abi.json | cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971 | 038cd035899e3e296e612896e000aaf56e98b92c |

The oracle implements the public contract as ordinary Python arithmetic and complete byte arrays. It does not import, parse, or interpret HIA. It has no native loader, provider call, subprocess, physical-memory access, or host-address dereference.

| Case entry | Subject export | Exact logical view sizes |
| --- | --- | --- |
| domain_init | native_default_task_domain_owner_init | read16,384, mut4,640 |
| domain_check | native_default_task_domain_owner_check | read16,384, read4,640 |
| pair_check | native_default_task_pair_owner_check | read49,408, read4,640, read4,640 |

The model API is predict(entry, bodies, lengths=None) -> (full_u64_return, complete_after_roots, info). Bodies contain the complete allocated payload, including owned tails beyond the logical view. Every declared length must fit its allocation. Unknown host arguments raise a model exception; they are not converted into native test results.

The info dictionary contains JSON-native values and these fixed fields:

- model_import_path is always an empty list: the new consumer has zero imports.
- owner_initialized is true only after successful domain_init.
- owner_check_passed is true only after successful domain_check.
- pair_check_passed is true only after successful pair_check.
- modeled_domains contains independently decoded sets and counts; these are model attribution, not instrumented subject observations.

A nonzero return leaves every complete root unchanged. Successful initialization copies exactly the domain's retained claimed metadata4096 and writes the book's version1, generation1, capacity64 and magic. No input domain, allocation tail, or anonymous slot changes. Both checks are entirely read-only. Final byte comparison does not observe store order, synchronization, or publication authority.

## Independent ownership algorithm

The oracle decodes metadata offsets, arena extents and bitmap bytes independently. It uses Python integer bit sets and mathematical page-address sets. It checks padding bits and popcount against each free count, verifies nonoverlapping arena extents, and compares complete geometry while excluding only mutable free counts and bitmap bytes.

For an admitted immutable domain, its claimed occupied set must equal exactly the six retained initial owners. For a current owner, the occupied set must equal exactly the union of those six pages and the nonzero anonymous-book entries. Both sets must be unique and disjoint. This excludes missing bits, additional unowned bits and substituted owners, including cases where the serialized free count has been adjusted to agree with the changed bitmap.

Full-u64 fields retain all bits. Nonzero generation UINT64_MAX is admitted by the read-only check. Generation zero, duplicate nonzero anonymous entries, malformed book headers and globally invalid frame integers return -22. Metadata, reply and ownership mismatches return -5. All frame integers remain data.

The model preserves the public first-refusal hierarchy:

1. All exact root sizes precede data reads.
2. A domain's identity/dimensions/request checks precede its reply and metadata checks.
3. Domain validation precedes checking whether an initialization output is nonempty.
4. An owner's book validation precedes its metadata/bitmap checks.
5. The pair prefix precedes the complete left domain/owner, which precedes the complete right domain/owner.

## Fixture dependencies and provenance boundary

Only case construction imports the existing independent paired-pool model and its fixture helpers:

| Existing fixture input | SHA-256 | Git blob |
| --- | --- | --- |
| tests/default_task_pool_pair_oracle.py | 0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4 | c96dc5e12b33124648e1a16e2d76aa9b3bc0481e |
| tests/default_task_pool_pair_cases.py | e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85 | 0d3031ef96f8ddeb2aa21f984509cc8d4493cb5e |

These files must be explicit host source/Git inputs. The case inventory creates eight model-only starting pairs: full windows, exactly six pages, last-fit six-page windows,80-page windows,8 arenas,32 arenas,2 equal-sized arenas, and retained module reservations. Their complete boot/pair hashes are part of the design output. Model setup calls do not count as new consumer entries or observed provider imports.

The consumer does not revalidate opaque memory-map/module payloads, the complete prior boot snapshot, or the original first-fit order. Twenty-nine accepted data probes explicitly preserve this boundary:12 map-byte changes,8 non-prefix reservation-byte changes,7 boot-byte changes outside the two count words, and2 consistently reordered two-arena domain records. These probes test the consumer's limited structural predicate. They do not authenticate modified boot/firmware data, establish admitted upstream provenance, or qualify the altered records for live use. Production still requires the independently bound original paired-pool init/validate result and protected immutable domain identity.

## Designed inventory

The complete inventory has2,381 entries:93 domain_init,2,137 domain_check and151 pair_check. It passes4,913 root arguments.232 argument occurrences reuse earlier actual allocations, leaving4,681 distinct allocated roots. All counts are statically designed and asserted by campaign; they have not been executed at this checkpoint.

| Case category | Designed entries |
| --- | ---: |
| Retained init/check/busy/pair histories | 64 |
| Anonymous cardinalities0..64 and dense/reverse/scattered slots | 390 |
| Retained full-u64 generation checks and exact repeats | 128 |
| Both-domain anonymous unions | 27 |
| Nonempty initialization output bytes/patterns | 36 |
| Domain headers and complete zero-tail boundaries | 166 |
| Request fields, permanent reservation and unused capacity | 92 |
| Complete replies and high-bit raw statuses | 108 |
| All six complete allocation packets and header records | 240 |
| Metadata, bitmap, padding, missing/extra/substituted pages and tails | 300 |
| Book header and zero generation | 20 |
| Every anonymous slot's domain/width and outer boundaries | 400 |
| Duplicate anonymous owners across every later slot | 126 |
| Initial/anonymous collisions | 24 |
| Missing anonymous bits, extra bits and missing book records | 48 |
| Valid but different current arena geometry | 6 |
| Explicit opaque-provenance scope probes | 29 |
| Pair header, count, ordinal and tail bindings | 70 |
| Ordered left/right pair refusals | 12 |
| Invalid domain before busy; invalid book before invalid bitmap | 18 |
| Fully allocated rejected view shapes | 45 |
| Seeded complete ordinary owner sets | 32 |
| **Total** | **2,381** |

The eight retained histories each call init/check/busy for both domains, then pair_check twice with the original owner allocations. This contributes104 reused root arguments. Sixty-four generation/count combinations are each checked twice without resetting the original allocations, contributing128 further reuses. A harness must keep all these allocations alive, preserve their exact original addresses and payloads, and reorder only argument references. Model-predicted bytes must never replace a retained subject output.

All45 shape cases use real allocated storage at least as large as the declared view. Short views and views up to eight bytes larger than the exact public size are rejected before accessing record contents. No oversized fictitious mapping, inaccessible pointer, guard-page access or deliberate memory fault is proposed. Full-u64 boundary coverage is supplied in ordinary record fields instead.

## Required native harness and evidence

A future harness must first reproduce and verify the strict new one-object/three-record/zero-import graph, the complete loaded text and every public export, and the unchanged standalone stack policy. A prior paired-pool graph or its stack result supplies no native qualification for this new consumer.

For each case the harness must retain the seed, full input roots, logical lengths, original allocation identities, guards, return value, complete actual post-call roots and model result. It must journal the actual return and every guarded root before asserting semantic equality. Replay must reread every saved artifact and every retained-root transition. Both read-only entries and every refusal require complete byte equality, including allocation tails.

Successful full-buffer checks only establish the ordinary record semantics tested in that run. They do not grant task identity, physical allocation authority, VM/usercopy/paging compatibility, concurrent publication, page-table changes, privileged execution, a guest result, or Linux completion. All such qualifications remain false. No new compiled mutation, fault probe or modified machine code is part of this inventory.
