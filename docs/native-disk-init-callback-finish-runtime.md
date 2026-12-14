# Native HIA normal callback completion: runtime98

This candidate adds one ordinary, closed HIA object after the complete
97-object fault-publication predecessor. It replaces only the normal callback
completion observations. Original syscall capture, frame bridge, NONBLOCK
begin/end, terminal exit, fault publication and privileged stop providers
remain as complete original native objects.

The independent component passed
[run 49280465069](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49280465069)
at source `6e5de5476182f28f3dc0e12403233e09acdf5975`: 1,216 original and
32 normally returning compiled-control calls. Its native bound was 2,232
bytes, or 2,240 with one CALL return address; its standalone policy result
was 10,816/65,536. Those observations do not qualify runtime98.

The full runtime98 image and its new campaigns remain candidates. Authored
control counts below are requirements, not observed execution counts.

## Objects and exact completion tail

| Item | Requirement |
| --- | --- |
| Preserved objects | All 97 predecessor paths, hashes and complete loaded texts |
| Added export | native_disk_init_callback_finish |
| Signature | (readbuf160, mutbuf512, u64) -> u64; five register words |
| Added graph | One object, one ordinary ABI record, zero external relocations |
| Ordinary gate capacity | Original 24 |
| New privileged imports or operations | Zero |
| Preserved bootcall objects | All three, with explicit complete image inventory |
| Static top-level native call sites | 27 |
| New resident roots | Zero |
| Compiler arguments | Original 13, with frozen release locks unchanged |

The wrapper stores the exact 97-object predecessor JSON by path, byte length
and hash. Verification parses that same checked byte buffer. It appends only
the new object and ordinary graph; inherited fields remain equal except the
explicit enclosing output, source and inventory fields.

Both ELF64 and ELF32 images bind every public and private native text byte
against the complete original object. Its ordinary ABI metadata is checked
in that original object before linking. The existing exact bootcall metadata
composition check remains unchanged. The ordinary gate retains its closed,
single-component graph scope.

Only zero status after the original bridge and NONBLOCK end enters completion.
Status 16 still takes process exit; other nonzero statuses take fail-stop.

| Complete HIA tail part | Bytes |
| --- | ---: |
| captured slot→RDI, ESI160, runtime→RDX, ECX512, full RDI→R8 | 27 |
| Direct CALL | 5 |
| Full-RAX status test and refusal branch | 9 |
| captured_frame contents reloaded into full RAX | 7 |
| Original alignment release, six pops and RET | 15 |
| Total | 63 |

The component returns zero status. The architectural callback returns the
captured-frame address: assembly reloads it after the status guard and before
the original pops/RET. The R8 scalar is copied from the actual RDI view pointer
and remains opaque inside HIA.

The complete raw frame is preserved. HIA publishes phase13, full syscall
result, wrapped completion count, full returned-frame scalar and phase11.
Runtime's other 480 bytes remain unchanged. Final-state host comparisons do
not observe intermediate stores or prove atomic publication.

## Physical ownership and invocation scope

Let T be the admitted syscall-stack top.

| View or live area | Address and extent |
| --- | --- |
| Raw frame | [T-160,T), readonly borrowed capability over the existing writable capture |
| Callback return address | [T-168,T-160), original native capture CALL |
| Saved registers and alignment | [T-224,T-168), original callback prologue |
| Finish CALL and native allocations | Below T-224 |
| Runtime | Existing exec_fetch_context, 512 mutable bytes |
| Captured slot | Existing captured_frame, separate 8-byte resident root |

Frame, runtime and slot are pairwise disjoint. Runtime and slot exclude all
four active stacks. The raw frame intentionally belongs to its syscall-stack
parent and excludes boot/fault/IRQ stacks, callback saves and all native frames.
Each view retains one original RW/NX PT_LOAD owner. A readonly borrowed
capability does not change hardware page permissions.

The scope is the current single-BSP, synchronous, non-reentrant invocation.
Complete original source/object custody and bounded views support stability
of the captured slot from observation through providers and completion.
NMI, IRQ, nested callback, SMP, FRED and shadow-stack scope are not added.

## Syscall stack proof v4

The original instruction parser derives the 160-byte capture, 8-byte callback
CALL return address, six saved registers and alignment word. The resulting
224-byte checkpoint is retained.

C is measured again over the complete final-image finish object and every
reachable private call:

```text
normal_completion = 224 + 8 + C
maximum = max(capture, callback prefix, observation, NONBLOCK begin,
              original bridge, NONBLOCK end, normal completion,
              terminal publication, same-stack fail-stop)
required = 3 * maximum + 4096 <= 262144
```

Sequential peaks are combined by maximum, not summed. The 65,536-byte boot
and 16,384-byte fault stacks, their policies and mandatory proofs remain.
Standalone component measurements cannot substitute for the final-image C.

The exact epilogue releases 56 bytes, leaving debt168 before RET and debt160
after RET. Its return target is the original capture's actual callback-return
address; RAX is the captured-frame pointer. Subsequent privileged frame
validation and architectural IRET retain separate qualification.
`ordinary_user_return_qualified` remains false in this additional proof.

Legacy and HIA completion are explicit, mutually exclusive modes. Both images
must agree with the selected kind; all four mode choices enter the input
digest. Omitting a claim cannot qualify HIA completion as a legacy image.

## Qualification and retained campaigns

All existing 95 runtime97 targets remain, with two additions:

- `test-native-disk-init-callback-finish`: unchanged legal-buffer host campaign.
- `test-disk-init-callback-finish-binding`: 53 designed receipt, symbol and physical-claim refusals.

The syscall stack target explicitly requests `hia-callback-finish-v1`.
Its v4 default preserves all 58 prior controls and adds 30 completion controls,
for 88 authored static refusals. They cover arguments, scalar width, direct
call, full status guard, pointer reload, unwind, RET, labels, inventory and
policy. Two reachable finish allocation witnesses synchronize a copied raw
object and both copied images, then require the unchanged margin/extent
failures from the Analyzer. These copies are never executed or granted
original compiler admission. A stale-original-text case separately tests
custody.

The cache retains its 19 prior checks and adds four completion receipt checks,
for 23 designed refusals. Fault publication retains all 49 claim and 59 static
fault-stack controls. Every source/tool/object/image and test artifact is
reread. No new deliberate fault, invalid-memory probe, protected-page probe
or execution of changed machine code is introduced. Full Linux acceptance
remains HOLD.
