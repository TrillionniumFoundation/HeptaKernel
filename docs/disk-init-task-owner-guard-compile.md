# Initial task owner guard: original-source compile-only evidence

This batch preserves the already completed local compilation of the unchanged
8,253-byte `src/disk_init_task_owner_guard.hepta`. The guard has one read-only
borrowed-buffer argument and three scalar arguments. It checks a metadata
record and scalar relationships; it does not authenticate the provenance of
those values or establish an actual runtime callsite.

The original receipt is Git blob
`d0db77c527923cfb31b8f00295ec622178a70084` (97,974 bytes, SHA-256
`2991adc7a041de1c40c3d92e5407d0eefb548ac98372fed7cc8eb7f65ef1cd37`).
Its complete bytes remain unchanged. This is local compile-only evidence, not
remote CI, native execution, or an authority qualification.

## Actual compiler and linker work

The frozen guard adapter
`ba5368b1f9e2ee2ffd790d60f68f28b49024b2fb` passed the complete original HIA
source to the released views compiler twice, each time with an empty `PATH`.
The compiler binary SHA-256 is
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
Both invocations returned zero and emitted identical complete objects. The one
subsequent static link used that object, no undefined symbols, a nonexecutable
stack, and ELF entry address zero.

The original command ledger contains exactly two compiler process starts and
one linker process start. Subject calls, native library loads, prelink calls,
provider calls, source-model calls, privileged operations and guest executions
are all zero. Independent verification and preservation performed no new
compiler, linker, checker or subject execution.

| Original artifact | Bytes | Git blob |
| --- | ---: | --- |
| Unchanged HIA source | 8,253 | `f2f90698ce13311347c4d02f1e67b9ffc486f8bf` |
| Original object | 7,672 | `2cee50a887dcf37e83dac3a68aa93701742ee292` |
| Static analysis ELF | 17,648 | `67079b3a0ab89a9f7745b0edc7bc20cac961624f` |
| Complete `.text` | 6,561 | `d9b83a1029efe635d39f356365e7275ccd9f2182` |
| Complete `.hia.abi` | 352 | `baa27d784aed148b2c84958f6a8f12e58496cc45` |

The original object and analysis ELF have nonexecutable file modes. Binary
identities in the table identify the original bytes preserved in the archive;
they do not mean that a binary was loaded or called.

## Exact public contract

The sole export is `native_disk_init_task_owner_guard`. Its original metadata
is `HIALVW01` version 1, one 320-byte record after a 32-byte header, parameter
type codes `[6, 1, 1, 1]`, result type 3 (`u32`), effect mask 10 (read/trap), and
contract 1. A `readbuf` occupies two machine words; each `u64` occupies one, for
five argument words in total. The measured original wrapper starts at text
offset 6,470, occupies 91 bytes and ends the complete 6,561-byte text section.

All 19 HIA call sites are local. The metadata has zero imported call sites and
there are no external relocations. The independent reader reconstructed every
byte of the canonical original ELF and checked the complete metadata, symbol
and string tables, reserved bytes and padding. It bound the sole export in
both linked symbol tables at address 10,566, checked whole text and metadata
equality, and found no undefined symbol, interpreter, linked relocation,
dynamic dependency or initialization hook. Emitted instructions were not
executed or disassembled by this review.

The intended scalar relationships remain the previously frozen source contract:
the incoming current capture frame is `syscall_top - 160`, the observed callback
RSP before the guard CALL is `syscall_top - 224`, and the callback scalar names
the linked callback entry. The initial frame at `context + 32` has a different
role, as does the high-alias capture return RIP. This compile-only receipt does
not establish that the real assembly supplies any of those inputs.

## Complete inputs and lossless archive

The original receipt binds 17 source inputs, the complete 43-file compiler
directory, three tools, 71 output artifacts, and all six original command
stdout/stderr files. The output artifacts include complete source, compiler and
tool snapshots. Independent readback
`16e9aeea8fdb9ffac2d83a57390c9ab014e76d3e` checked 134 unique file identities,
compared whole live/snapshot files, and re-read the complete compiler and output
directory sets.

The ZIP contains 88 members, including all 72 original output files (71 artifacts
plus the raw receipt), original preflight and source-adapter context, the
independent reader, and its original logs. It is 6,699,342 bytes with SHA-256
`718494a49090f15ba3e7fc931b8a57ff6e1cade0041e78e4e942eb83e9c1cf49`.
Transfer manifest `7f5e2be2cb3bb6633b6e93047bace48e299f5c44` describes four JSON
parts carrying ordered base64 chunks. Full reconstruction and two complete
member readbacks passed. Per-chunk and per-member identities include bytes,
SHA-256 and Git blob hashes.

Members are stored as regular `0600` files; their original modes and paths are
retained in the transfer manifest and raw reports. Original JSON integer
representations and complete raw bytes remain unchanged, with no JavaScript
numeric round-trip.

The historical adapter self-review has a stale `path` label in its guard row
that names the owner source. This label is retained unmodified and is not used
for attribution: the actual frozen guard checker's `SOURCE`, compiler stdin
identity, ABI, raw original receipt and parsed object bind the correct guard
source. The new independent review records that distinction explicitly. Its
own initial literal-inventory AST-reading error and corrected data-only review
are also retained without adding any compiler or subject execution.

## Qualification boundary

This batch establishes source/tool/artifact binding and static closed-link
structure only. It does not establish instruction value semantics, a complete
runtime stack bound, trusted owner storage, real callback argument provenance,
an active PID 1 route, current-task or MM authority, physical effects, syscall
return or IRET qualification. The integration remains inactive in this evidence
batch and full Linux acceptance remains **HOLD**.
