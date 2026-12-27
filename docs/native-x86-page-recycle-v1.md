# Native HIA generation-safe physical page recycling

`src/x86_native_page_recycle_v1.hepta` adds a recycle operation to the existing
64-page native page-owner layout. It performs real atomic ownership changes,
scrubs every byte of the admitted physical page, checks the complete page again,
and publishes the next generation only after those checks pass. The original
claim, retirement, CPU identification and FS/GS binding blocks remain unchanged.

The implementation advances allocator reuse mechanics. Its caller must already
have exclusive access to the retired page and must have removed all executable,
CPU and DMA reachability. The v5 terminal fixture's old task stacks and return
records remain permanently allocated; this new module is not wired into their
release path. Production lifecycle integration and an SMP grace period remain
separate requirements.

## Existing layout and public contract

The public export retains the three-word signature `f0(page, generation,
operation) -> u64`, with the guest link alias `page_recycle`. The physical arena
starts at `FS_BASE + 45056` and holds 64 aligned 4,096-byte pages. Its corresponding
64 eight-byte ledger entries start at `FS_BASE + 3584`. The existing native
admission checks the xAPIC mode and CPU ID, the FS root geometry, and the GS
binding for CPU 0 or 1 before reaching an admitted ledger entry. Slab, ledger,
out-of-arena and unaligned page aliases are refused.

The 54-bit generation is nonzero. Its word encoding is `generation << 10`, with
owner 1 or 2 in the low bits, retirement bit `0x200`, and new scrubbing bit
`0x100`. Other low-bit combinations never match an accepted transition.

| Operation | Required ledger word | Successful next ledger word |
| --- | --- | --- |
| `0`: claim | `generation << 10` | `(generation << 10) | owner` |
| `1`: retire | `(generation << 10) | owner` | `(generation << 10) | owner | 0x200` |
| `2`: recycle | `(generation << 10) | owner | 0x200` | `(generation + 1) << 10`, after scrubbing |

Recycling requires IF=0 and `generation < 2^54 - 1`. The last generation may be
claimed and retired, but it can never be recycled into generation zero.

| Result | Meaning |
| --- | --- |
| `0` | Requested transition completed |
| `6` | Malformed geometry, CPU binding, operation, generation or recycle IF state |
| `9` | Stale, foreign, live, free or already-scrubbing ownership state |
| `10` | A scrub, post-scrub check or final publication failed; the caller must quarantine the allocation |

A successful first CAS changes retired ownership to retired-and-scrubbing.
Participating claim, retire and recycle calls cannot acquire that intermediate
word. The native loop reads and CAS-clears all 512 full-width words, then performs
a fenced second pass that requires all 512 words to be zero. Only then can a
final CAS replace the exact scrubbing word with next-generation availability.

If a scrub CAS or a postcheck fails, the routine returns 10 without publishing
availability. If the final ledger CAS loses, it also returns 10 without changing
the observed ledger word. It does not try to undo partially scrubbed data or
overwrite another observed state. An external actor that writes outside the
ownership protocol is not made safe by a return code.

## Actual native campaign

The pinned kernel-profile compiler is
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.
The runner checks its existing qualification and all seven locked artifacts,
normalizes only SSA identifiers with an exact inverse and identical typed
control flow, and compiles each candidate twice with an empty PATH. Symbol
renaming leaves the whole native text unchanged, and the runner binds that
complete text to both the ELF64 and booted ELF32 image.

The native module contains 6,636 bytes of text, SHA-256
`ddbe56f128f464b5646db1610afe202a4be1573e67d988a20bf144551e8b2e13`.
The positive boot image is 13,600 bytes, SHA-256
`d3e10e0ce0a2c61999b23287bc89743bd4bb877bdb5a7c59323fc50a5ef90786`.

The independent assembly observer uses a separate permanent control stack and
one BSP with IF clear. It checks the whole page before and after recycling,
claims the next generation, writes a new pattern to that same physical page,
and retires and recycles it again. It also checks stale operations, double
reclaim, live/free/foreign/scrubbing states, malformed page aliases, the last
generation, every untouched ledger entry and every untouched arena byte. The
assembly startup and observer are not credited as HIA implementation.

| Candidate | PC | Q35 | Observed outcome |
| --- | --- | --- | --- |
| Native implementation | PASS | PASS | Exit 33 and `P` after all physical assertions |
| Scrub replaced with an identity CAS | Detected | Detected | Exit 35 and `F` |
| Old generation re-published | Detected | Detected | Exit 35 and `F` |
| Live-owned page admitted to recycling | Detected | Detected | Exit 35 and `F` |

This campaign executed eight actual guest boots: two positive boots and six
negative-control boots, from eight actual compiler invocations. Each positive
boot completes two physical page recycle transitions; the negative controls do
not earn successful-recycling credit. A separate-process saved replay passes
and adds zero guest executions.

QEMU is the captured package-owned 10.0.13 runtime with binary SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The runner verifies the exact existing capture builder and wrapper, every
manifest member, and the pinned binary. This qualification is an exact captured
runtime check; it is not described as a newly verified signed-package report.
The guest profile is PC/Q35, `qemu64`, one CPU, 64 MiB, TCG and
`-icount shift=3,align=off,sleep=off`.

## Fault controls and reproduction

Ten source/runner test methods pass separately. They cover all 512 possible
scrub-word CAS conflicts, post-scrub and publication conflicts, the unchanged
parent blocks, both owner encodings, both arena endpoints, generation exhaustion,
stale and invalid requests, failure-report persistence, and use of retained
absolute verification-tool paths. These synthetic controls add no native or
guest executions.

```sh
python3 tests/test_x86_native_page_recycle_v1.py -v
python3 tests/test_x86_native_page_recycle_qemu_v1.py \
  --compiler-dir /absolute/qualified-kernel-compiler \
  --qemu-runtime /absolute/captured-qemu/runtime \
  --output /absolute/fresh-page-recycle-campaign
python3 tests/test_x86_native_page_recycle_qemu_v1.py \
  --verify-report /absolute/fresh-page-recycle-campaign/report.json
```

The actual report SHA-256 is
`ca3b00f0bcb9511facbf6ec65352f2e10b064f0b2f88481124efe953e022ac5c`.
The [retained evidence package](../validation/native-page-recycle-v1-20261226/README.md)
contains the source, normalized inputs, both object compilations per candidate,
linked guests, raw stdout/stderr, source controls and saved replay. Failed
launches or compiler attempts remain explicit FAIL records; final verification
failure cannot leave a PASS aggregate.
