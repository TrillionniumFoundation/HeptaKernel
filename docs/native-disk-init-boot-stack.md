# Synchronous disk-init boot stack proof

The default runtime builder now requires a stack-pointer and allocation-depth
proof for its exact ELF64 and ELF32 images under the existing fixed one-BSP
boot contract. The synchronous boot stack is 65,536 bytes. The builder and
every cache reuse recompute the complete proof before admitting that image;
the report cannot substitute a candidate-only proof or omit its policy input.
This proof does not qualify guest execution, arbitrary memory safety, native
compiler correctness, early exception recovery, or complete Linux semantics.

| Observed property of the 77-object image | Result |
|---|---:|
| Maximum synchronous boot depth, including return addresses | 20,032 bytes |
| Largest native export, `ext2_vfs_import`, below entry RSP | 20,024 bytes |
| Reachable entries, including assembly helpers | 347 |
| Reachable decoded instructions | 99,351 |
| Capacity required by `3 × bound + 4096` policy | 64,192 bytes |
| Default boot reservation | 65,536 bytes |
| Unused synchronous stack bytes | 45,504 bytes |
| Separate fault/syscall/IRQ extents | 16,384 / 262,144 / 262,144 bytes |

Both ELF entry addresses, symbols, complete loaded text and native regions are
bound. The exact 32-bit prefix performs no stack accesses and starts with CLI;
the 64-bit prefix establishes RSP at `boot_top`. GNU objdump is a recorded
toolchain dependency with complete byte coverage checked. Direct control
destinations are independently recomputed from their instruction bytes.

Entries are discovered from reachable CALL targets. State records exact RSP
debt, saved RBP and the assembly R12 stack alias. Joins must agree. Every CALL
adds its eight-byte return address and the callee's bound. Fixed allocations,
probes, spills, parser alignment and fail-stop save/alignment/restore are
included. Recursion, indirect transfers, unknown instructions, growing loops,
inconsistent merges and unbalanced returns fail closed. Exact push/pop encodings
prevent operand-width ambiguity. RSP cannot cross above a live saved-RBP slot,
and explicit protected-slot writes are rejected.

Only the complete pinned 334-byte user-entry object may end boot-stack use at
its exact stack-switch/POP/IRET tail. Its sole external caller must be the bound
boot call. The preceding LEA selects the exact disjoint 160-byte initial frame;
no branch may bypass that argument.

Before successful IDT/TR activation, the admitted-input contract requires no
UD2, other exception, NMI or observer of incomplete descriptor publication.
IF=0 alone does not prove that condition. Early traps violate this precondition;
they are not claimed to use IST1. After activation, synchronous traps leave
through the unchanged separate IST1 stack. Fault-reporter capacity, nested
entry, IRQ/syscall capacity, SMP and scheduling remain separate obligations.

Four assembled positive controls check return-address arithmetic, stable loops,
the 128-byte parser example and the 288-byte reporter example. Forty-six
rejection controls cover stack mutations, protected slots, control flow,
instruction widths and changed full images, including handoff provenance,
required margin and ELF32 loader entry. Changed-image identities are refreshed
where needed so structural checks must reject them. Controls do not execute
their native fixture code.

```sh
python3 -B tools/check_disk_init_boot_stack.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/boot-stack-proof.json
python3 -B tests/test_disk_init_boot_stack.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-boot-stack-host
```

`make test-disk-init-boot-stack` runs the independent proof controls against
the default image. `make test-disk-init-runtime-cache` verifies stable cache
reuse and rejects four changed report cases: a missing proof, an altered bound,
a candidate-only proof, and a missing policy source input. Every required
runtime/proof source and every saved input byte is checked before the loaded
image proof is recomputed. Observer modules imported by a later guest test do
not change the original build-input set. The linker independently fixes all
four stack extents.

Reducing 262,144 to 65,536 boot-stack bytes frees 196,608 bytes below the
unchanged `0x3ff000` DMA boundary. This is kernel image memory, not a reduction
in ELF file size: the reserved stacks reside in BSS. Actual guest qualification
is recorded separately from build and proof qualification. The earlier
inferred-boundary survey is retained separately as exploratory evidence, with
its original limitations. Full-rewrite acceptance remains HOLD.
