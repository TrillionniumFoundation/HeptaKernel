# Native HIA descriptor activation in the disk runtime

The fixed disk boot now calls the original
`native_disk_init_activation_start` HIA coordinator after descriptor
construction succeeds. The coordinator owns the IDT/TSS observation updates
and call ordering. It appends one caller to the preserved 94-object runtime;
the complete original IDT and TSS provider objects are reused once each.

## Transition and actual caller

The HIA entry receives one mutable 32-byte observation view, the original
IDTR descriptor address as a u64 scalar, and the original 0x20 TSS selector
as a u16 scalar. It checks the exact view length before any payload access or
privileged import. Four machine words carry those arguments.

| Stage | Ordered observations and call |
|---|---|
| IDT | Increment the word at byte 0 modulo 2^64, call the original IDT provider with the original IDTR address, store its full u64 result at byte 8 |
| IDT refusal | Return that complete result; preserve the TSS counter and status |
| TSS after IDT success | Increment the word at byte 16 modulo 2^64, call the original TSS provider with selector 0x20, store and return its full u64 result at byte 24 |
| Wrong observation length | Return -22 before any write or import |

Neither phase state nor existing counters or status words are reset.

The existing 17-byte descriptor-construction guard retains its original u32
result convention. After that guard, a 24-byte assembly sequence reloads the
observation address, length 32, IDTR address and selector. One direct CALL
replaces the two prior direct provider calls. The following nine-byte guard
checks the entire RAX result and enters the unchanged fatal path on refusal.
Its successful boundary is exactly the original memory-RSP capture site.

The assembly contains no activation counter increments or status stores.
Both ELF formats bind the complete argument sequence, actual call target,
full-width guard and original ten-byte IDTR descriptor. The IDTR continues
to name the original 4,096-byte interrupt table, whose adjacent 104-byte TSS,
GDT and observation storage are unchanged. The observation is in its original
writable load segment; the IDTR descriptor retains its original read-only
load ownership. Both are disjoint and outside all four active stacks.

## Two explicit bootcall callers

The released bootcall compiler already used for stop coordination also builds
activation coordination. The runtime keeps the same twelve compiler
identities and the same ordinary native graph inventory.

The final `.hia.babi` section has a complete, ordered inventory:

| Caller | Byte offset | Metadata bytes |
|---|---:|---:|
| Original stop coordinator | 0 | 672 |
| Original activation coordinator | 672 | 992 |
| Complete section | 0 | 1,664 |

Each block is checked against its complete original object, authored
signature, imports, export, effects and contract-six header. The complete
concatenation is required, with no unknown suffix, duplicate block or
reordering. Metadata symbol indices are interpreted in each original
object's own symbol table. The final linked symbols are separately bound to
the exact export addresses and permitted import relocations.

The explicit inventory also binds the complete caller text and all three
original privileged providers: stop reporting, IDT activation and TSS
activation. Each retained provider appears exactly once in the final object
ledger. The previous single-caller observer retains its strict whole-section
behavior; the new composition uses a separately identified two-caller
inventory check. It does not claim a general mixed-profile prelink gate.

## Verification

A fresh compile of the original activation component produced a 3,102-byte
caller text and reproduced the complete original provider objects. Actual
native CFG analysis found eight reachable functions and a 2,272-byte
transitive entry bound. Including its incoming CALL requires 2,280 bytes;
the original reserve rule gives `3 * 2280 + 4096 = 10936`, within the
65,536-byte boot stack. The full current-image boot proof must still recompute
its maximum over every startup path; the fault and syscall proofs remain
mandatory at their original capacities.

The retained host suite executes controlled nonprivileged imports and checks
the complete observation and guards, counter wrapping, call order, full-width
status propagation, and inaccessible wrong-shape views. It does not execute
LIDT or LTR on the host. The runtime suite separately checks the actual
transport, roots, two-caller inventory, provider reuse and final stack graph.
The existing guest observers retain their IDTR, GDTR, task-register, hidden
descriptor-state and TSS busy-bit checks.

```sh
make test-native-disk-init-activation-start \
     test-disk-init-activation-start-binding \
     test-disk-init-activation-observer \
     test-disk-init-boot-stack test-disk-init-stop-paths \
     test-disk-init-runtime test-disk-init-process
```

The full workflow preserves all 90 predecessor targets and adds the two
activation targets. Component, current-image binding and actual guest
results remain separate receipts. The fixed single-BSP execution model and
full Linux acceptance gates retain their existing scope.
