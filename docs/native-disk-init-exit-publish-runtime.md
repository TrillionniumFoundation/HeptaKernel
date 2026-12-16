# Native terminal exit publication in the disk-init runtime

This layer appends the original one-object HIA exit publisher to the 88-object
native-fault runtime. The resulting graph contains 89 native objects. The
complete predecessor report is retained by path, size and SHA-256; its objects,
compiler locks and admission receipts remain required.

The original HIA source and component ABI are unchanged. The integration moves
the terminal record copies and phase publication out of assembly. The original
callback, frame bridge, process owner and architecture halt remain in place.
General Linux process exit, signals, wait/reaping, scheduling and ordinary user
return require separate work.

## Runtime contract

The original frame bridge returns a u32 status. Its exact EAX comparison against
16 selects process_exit after the original process owner's descriptor cleanup
and terminal-record publication. The publisher repeats neither operation and
does not revalidate the process record.

| Root | Existing owner | Access | Bytes |
| --- | --- | --- | ---: |
| process_state | system_context + 79280; frame_bridge_context + 13680 | readbuf | 32 |
| exec_fetch_context | runtime_state | mutbuf | 512 |

Both roots retain writable, non-executable PT_LOAD backing. The publisher
receives a read-only process capability and a mutable runtime capability.
The views are disjoint from one another and all four active stacks. No resident
root is added.

The HIA publisher copies process bytes 8..15 to runtime bytes 216..223, copies
process bytes 16..23 to runtime bytes 224..231, then writes phase 16 at runtime
bytes 16..23. Each copy preserves a full u64. All 32 process bytes and the other
488 runtime bytes remain unchanged. Mismatched shapes return u64 -22 before
payload access.

| Production part | Exact behavior | Bytes |
| --- | --- | ---: |
| Arguments | RDI = process_state, ESI = 32, RDX = exec_fetch_context, ECX = 512 | 24 |
| Call | Direct CALL to native_disk_init_exit_publish | 5 |
| Guard | TEST RAX,RAX; JNE fatal_status | 9 |
| Terminal | CLI; HLT; short jump back to HLT | 4 |

The bridge selector remains u32; the publisher guard examines all 64 return
bits. Zero is publisher success status, not an architectural frame pointer.
A refusal reaches the original same-stack fail-stop path.

## Composition and stack proof

The wrapper preserves all 88 object identities and adds one original object,
one ABI record and no external rel32 calls. The ordinary gate retains capacity
24. Both complete native text and metadata are bound in both final ELFs.
Metadata uses the deterministic offset derived from ordered original objects;
the preceding fault publisher is no longer at the end of that section.

Build and verification require the boot proof, the explicit
hia-fault-publish-v1 first-entry fault proof, and hia-exit-publish-v1 syscall-exit
proof. The latter derives the 224-byte callback checkpoint from actual entry
instructions, analyzes the actual bridge, publisher and same-stack stop graph,
and requires three times the largest depth plus 4096 to fit the unchanged
262144-byte reservation. A standalone component bound is insufficient.

The proof covers the current single-BSP legacy CPL3 terminal exit and refusal
branches. ordinary_user_return_qualified remains false. Normal callback RET,
post-callback IRET, nested entry, IRQ/NMI, SMP, FRED and CET remain outside scope.

## Ordinary transport campaign

The test extracts the production argument/CALL/guard fragment from
disk_init_boot.S, links it to the admitted original native object using sealed
inputs, and checks the complete emitted bytes. It executes no CLI, HLT,
hardware entry, control-register access or changed native image.

There are 216 production calls: 81 boundary pairs, 128 individual field-bit
cases, three whole-process patterns and four replays using actual prior
outputs. An independent byte-slice oracle checks every payload byte and both
64-byte canaries around each root. Six callee-saved registers, aligned call RSP
and stack restoration are checked. Preserving arbitrary state/cleanup bytes
does not qualify arbitrary records as admitted process exits.

Eleven additional direct original-entry calls use small, fully allocated
mismatched shapes. Each must return u64 -22 and preserve every allocation byte.
No false large lengths, inaccessible buffers or deliberately faulting probes
are used. A passing campaign records 227 normal returns, 117504 production
payload bytes and 55296 production guard bytes compared, plus complete refusal
allocations. A compressed seed/input/output/register trace is retained and
reread without additional native executions.

The production fragment always supplies exact shapes, so its guard success
edge is observed. Full-width refusal bytes are bound statically; the direct
shape cases separately test original-entry refusals. Final-buffer comparisons
do not observe intermediate publication order. Host evidence grants no
privileged-runtime or guest-execution credit.

## Static integration campaign

The runtime binding test first verifies the complete runtime. It checks the
preserved fault88 report, exact views/transport, whole native text/metadata and
both required stack proofs.

The 53 authored rejection controls comprise three predecessor-custody changes,
16 transport/terminal byte changes in each ELF, four native-text/metadata
changes in each ELF, and ten claimed-symbol changes. Copied images remain
unexecuted. The separate syscall-exit stack campaign retains its 47 controls.
These counts are specifications; each PASS requires an actual report from the
exact checked image.

## Commands

Use a fresh output directory for each test:

~~~sh
python3 -B tests/test_disk_init_exit_publish_transport.py \
  --native-report NATIVE_EXIT_COMPONENT_REPORT --output FRESH_TRANSPORT_DIRECTORY
python3 -B tests/test_disk_init_exit_publish_runtime_binding.py \
  --runtime-report RUNTIME_REPORT --output FRESH_BINDING_DIRECTORY
python3 -B tests/test_disk_init_syscall_exit_stack.py \
  --runtime-report RUNTIME_REPORT --output FRESH_STACK_DIRECTORY \
  --exit-kind hia-exit-publish-v1
~~~

The component report is identified by native.exit_publish_report. Ordinary
process-exit guests and existing runtime regressions remain independently
required. These focused checks retain full Linux acceptance as HOLD.
