# Linux x86-64 IDT register records in an owner work page

The [initial-context guest](x86-owner-boot-context-v1.md) can now run a
two-page variant. Both pages stay inside the explicitly bounded workspace
found by HIA from the Multiboot map. The default image and the original
one-page discovery guest remain unchanged.

## Reference and data layout

The comparison uses Linux v7.3.4 at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

* [ptrace.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/ptrace.h)
  defines the ordinary x86-64 `pt_regs` word order.
* [entry_64.S](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/entry_64.S)
  passes the vector through the error-code path, then sets `orig_ax` to
  minus one to disable syscall restart.
* [idtentry.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/idtentry.h)
  extracts the low byte and passes the vector separately to the handler.

Each 176-byte diagnostic contains a 168-byte register image followed by
one separate vector word. The first 15 words in order are `r15 r14 r13
r12 bp bx r11 r10 r9 r8 ax cx dx si di`. The next six are `orig_ax ip
cs flags sp ss`. The vector field is `0x51`. The native HIA provider
converts the 160-byte captured owner frame and an independent Python
reader compares every word against the preserved original. This covers
the conventional IDT register layout after vector extraction. Live Linux
handler entry, FRED, user transitions, syscall restart and exception
error codes remain outside this guest.

## Lifetime

Each of the two post-retirement jobs executes sequentially with IF clear.
The original HIA allocator obtains one page for the raw frame and a second
for the register record. A third request must report exhaustion with
status 5 and no allocation. HIA checks the held lease, both stages, PMM
metadata, allocation replies and page geometry before copying. It compares
the converted page against the raw frame as it scrubs and retains a log
record. The guest returns that second page, rechecks metadata while the
first remains held, then consumes and returns the original page. A late
mismatch can leave a partially scrubbed record. The guest quarantines
such a failure before any affected page can be released.

## Verification

Use the [locked compilers](x86-owner-pmm-job-v1.md) and QEMU 10.0.13.
The optional instruction-count clock is the same profile used for
initial-context verification.

~~~sh
python3 tests/test_x86_owner_pt_regs.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/regs-host
python3 tests/test_x86_owner_pt_regs_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/regs-irq --icount
python3 tests/test_x86_owner_pt_regs_qemu.py \
  --verify --qemu "$QEMU" --output build/regs-irq --icount
python3 tests/test_x86_owner_pt_regs_controls.py --output build/regs-irq
python3 tests/test_x86_owner_composed_stack.py build/regs-irq
~~~

The guarded host exercise makes actual allocator calls and uses synthetic
high-bit register values. It checks 14 successes and 718 refusals including
86 changed prefixes. The post-release gate runs with the returned page
inaccessible. The PC and Q35 launches and saved replays use the ELF32
image with SHA-256
`40de8db56e5c97b3b6348253ec700ad764bb7140b60bc5541234ff5d1ae65c49`.
Each executes nine interrupt publications, four successful allocations,
two expected exhaustion refusals and four page returns. The evidence
controls rejected 173 changed traces and physical snapshots per board.
A host disconnection interrupted an earlier Q35 mutation run. A fresh
build, both launches and the complete controls subsequently passed.
The second build used Ubuntu GNU as 2.42, whose caller object has a
separate complete-object pin. All original profile pins remain enforced
alongside the Ubuntu ones. Both builds produced the same ELF32 image.
The [stack checker](x86-owner-composed-stack.md) binds all five allocator
calls and keeps the worst task usage at 10,704 of 16,384 bytes.

No original task stack is released. The guest assumes a single BSP,
stable writable normal RAM, no competing writer or DMA, and the fixed
linked geometry and interrupt route of this experiment.
