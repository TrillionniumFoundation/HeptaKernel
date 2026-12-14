# Native HIA terminal exit publication

This component moves three existing publications out of the disk-init
assembly's terminal process-exit branch. It does not implement a new exit
syscall, descriptor cleanup, scheduling, or a halt instruction.

## Exact source contract

The ordinary disjoint-view export is:

```text
native_disk_init_exit_publish(process: readbuf, runtime: mutbuf) -> u64
```

The public roots are exactly 32 and 512 bytes. Both full-width lengths are
checked before either payload is accessed. Shape refusal returns -22 as a
64-bit value and preserves every byte. Accepted shapes perform these operations
in order:

1. Read the complete little-endian word at process+8 and publish it at runtime+216.
2. Read the complete little-endian word at process+16 and publish it at runtime+224.
3. Publish phase 16 at runtime+16, then return zero.

All 32 process bytes and the remaining 488 runtime bytes are unchanged. In
particular, this component does not truncate the status to an exit-code byte or
to a 32-bit integer. The existing native process owner has already applied its
own exit semantics. The publisher forwards the complete two observation words.

The original native frame bridge performs close_range, ends its three
temporary loans, and publishes its terminal status/number/cleanup/state record
before returning u32 status 16. Runtime integration must prove that this is the
only admitted entry to the assembly process-exit branch. This component does
not independently revalidate the record's state or cleanup word.

The source contains no imports, privileged operations, address extraction,
assembly, or external provider calls. The unchanged ordinary native gate
admits one object, one ABI record, and zero external relocations under its
existing capacity of 24. The component builder retains two identical
empty-PATH native compilations, the exact source snapshot closure, sealed
link inputs, complete original/loaded text, ordinary gate artifacts, and a
standalone transitive stack measurement.

## Authored host campaign

The test uses the real native HIA component directly, without a C import
replacement. The following counts are required by the authored campaign;
they are not an execution receipt.

| Class | Native entries | Expected completion |
| --- | ---: | --- |
| Eight-by-eight full-width status/number matrix | 64 | Return zero; exact roots |
| Every bit of each copied word | 128 | Return zero; exact roots |
| Idempotent replay from actual earlier outputs | 8 | Return zero; unchanged result |
| Guarded shape refusals | 19 | Return -22; no writes |
| Inaccessible-payload shape refusals | 19 | Return -22; no payload access |
| Unmodified publication-order probes | 2 | Deliberate child SIGSEGV after a checked prefix |
| Compiled ordinary semantic controls | 22 | Normal return with detected wrong result/roots |
| Compiled publication-order controls | 3 | Deliberate child SIGSEGV with detected wrong prefix |

Thus the unmodified HIA source is entered 240 times: 238 normal returns and two
deliberate fault observation probes. The 25 separately compiled variants bring
the total to 265 native entries. Variant entries never increase the unmodified
count. No privileged provider is executed on the host, and guest executions
remain zero.

Every guarded normal-return call compares all 544 root bytes plus 128 guard
bytes. The before/after images, exact random seed, complete deterministic case
inventory, pointer allocation extents, and actual return values are retained
in a compressed trace. A second reader reconstructs every expected byte and
case from the saved seed without repeating a native call. It requires actual
earlier output roots as replay inputs.

The matrix includes zero, 1, 127, 255, 0xffffffff, 2^32, 2^63, and UINT64_MAX in
both copied fields. One-bit cases check all 64 positions independently. State
and cleanup words are preserved even when they contain arbitrary diagnostics:
the publisher is deliberately not another process-state validator.

Shape cases include exact-size high-32/high-63 aliases, neighboring sizes,
zero, and UINT64_MAX. Both root pointers are inaccessible in the separate
refusal process, so a normal -22 return proves that those refused calls did
not read or write a payload. This does not qualify aliasing or inaccessible
memory for a valid call.

### Intermediate publication order

Two bounded forked observations test order that a final-state oracle cannot
see. Each child receives private virtual protections over parent-readable
shared mappings:

- The second process word begins on a PROT_NONE page. Reading it must fault
  only after the first status copy has completed. The phase and second output
  word must retain their initial values.
- The second runtime output word begins on a PROT_NONE page. Its first store
  must fault after the first status copy but before phase 16 publication.

The parent compares every available root and guard byte after the child's
expected SIGSEGV. The child core-dump limit is zero. These deliberately
inaccessible payloads are observation probes outside the admitted runtime
memory contract; they provide no guest fault-recovery claim.

Three native-compiling controls move the phase before the first copy, move it
before the second copy, or move the second copy before the first. Their
ordinary successful final states would be indistinguishable. Their saved
fault-prefix states must differ from the independent expected prefix.

The other 22 controls change shape checks, source or destination offsets,
publication presence, phase, word width/byte order, byte-loop bounds, status
codes, or an otherwise preserved tail byte. Every altered source must compile
twice, retain the exact original public ABI, link from sealed bytes, and be
caught by an actual normal native return with wrong state or status.

All source/tool/input receipts, compilation outputs, shared libraries, loaded
native text, protected-call journals, original and altered objects, and saved
root traces are reread before the host report can pass.

## Runtime and stack boundary

The component alone does not qualify the full process-exit path. Integration
must retain all predecessor native objects, bind the exact existing roots in
both ELF containers, and prove the u32 status-16 branch into the new ordinary
call. The architecture CLI/HLT terminal remains after successful publication.
The old process guest campaign remains required, including complete process
and VFS state, no user return from exit, exact captured frame and diagnostic
bytes, kernel privilege, flags, and final stack pointer.

This new call is after boot_flow_end. The boot-stack proof therefore does not
by itself establish its stack safety. A separate proof must bind the original
native SYSCALL entry's actual SWAPGS/GS-relative stack exchange, synthesized
frame and register pushes, temporary guard debt, callback CALL, and the
callback's actual callee-save/alignment instructions. Only then can it derive
the existing 224-byte debt at process_exit and add the actual new HIA call and
transitive function bound.

That proof must bind the real 262144-byte syscall-stack symbols and complete
loaded text, retain the original three-times-bound plus 4096-byte reserve
policy, and state its narrow single-BSP CPL3 SYSCALL terminal-exit scope. It
does not qualify nested entries, interrupts, NMI, scheduling, or another
stack-switching ABI.

No runtime PASS, guest execution, or full Linux acceptance is claimed by this
component or this authored test plan.

## Observed host component qualification: 2026-12-14

The workflow at source commit `61f788482f3f7e8d6c77dd99bf93a8756770ff5b` passed [run 49218256514](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218256514), [job 151413639647](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218256514/job/151413639647), completing at `2026-12-14T05:58:31Z`. The exact CI receipt, original job log and artifact identity are retained in [validation/exit-publish-20261214](../validation/exit-publish-20261214/README.md).

The observed inventory has **240 unmodified component entries: 238 normal returns and two existing publication-order observations**. The 238 normal returns comprise 219 guarded calls and 19 protected shape refusals; 200 guarded calls succeed and 19 refuse their shapes. Separately, 22 compiled controls returned normally and three compiled publication-order observations were recorded, giving **25 variant entries and 265 total native entries**. The total entry count must not be described as 265 normal returns.

The ordinary graph contains one object, one ABI record and zero external relocations at unchanged capacity 24. The complete object text is 2,807 bytes. The observed standalone required stack is 10,432 bytes against the unchanged 65,536-byte capacity. Every guarded normal-return call covers 544 root bytes and 128 guard bytes, and the receipt retains eight actual-output boundary replays.

Artifact `16721332739` contains 15,460,863 bytes and has ZIP SHA-256 `79ae83900eaa7c7f16c1b32264cdc83cd6ba9bf52714a6eeb4a27556b99d3832`. The host and native report identities are recorded in the retained CI receipt; the raw log and evidence manifest provide independent retrieval bindings.

This is the observed **host component** qualification. `runtime_qualified=false`, `callback_stack_qualified=false`, `complete_cpl3_exit_qualified=false`, `guest_executions=0` and `full_linux_acceptance=HOLD` remain in force. The runtime and syscall-stack integration requirements above remain open. This evidence update changes no production code, test or workflow, and does not execute or extend the existing campaign.
