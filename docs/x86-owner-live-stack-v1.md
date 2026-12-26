# Temporary owner stack activation and return

This opt-in guest runs a native HIA check of the [converted IDT frame](x86-owner-pt-regs-v1.md)
on one of the two allocated PMM pages. Each job activates the same page
under a new lease. A gate on the original retained stack scrubs the temporary
stack before the existing record consumer and allocator can release it.

## Stack lifetime

1. The arm gate checks the held lease and epoch, null IRQ callback, failure
   state, held page bitmap, retained RSP, PMM stages, IF clear and an empty
   upper page. It installs canaries at byte offsets 176 and 248. The first
   176 bytes still hold the IDT register image and vector.
2. The caller saves the retained RSP in RBP and sets RSP to the temporary
   page end. A native HIA call checks the actual stack top and previous
   stack identity. The saved interrupt frame must describe the original
   kernel stack with CS 24, SS 16, an allowed flags mask with IF set, vector
   0x51 and no syscall restart. The current execution must have IF clear.
   The result is the captured IP or zero. No instruction branches to that IP.
3. The caller restores RSP unconditionally before testing the result. HIA
   rechecks the held lease, prior RSP, flags and the return address left by
   the completed call on the temporary stack. The IP must agree with both
   the original and converted frames. Both guards and the intervening
   zero bytes must be intact. Only then can HIA clear the entire upper
   region and publish the checked IP.
4. The existing HIA consumer compares and clears the register image, verifies
   all 4,096 bytes are clear and commits its stage. The original multi-arena
   allocator can now release the page. HIA checks its reply without reading
   the returned page. A failure quarantines the lease. A late failure can
   leave partial stores and never authorizes a release.

The [linked stack analysis](x86-owner-composed-stack.md) checks the two
switches, exact flags samples and temporary call placement. The active
check uses 2,320 bytes within the 3,840-byte region. Arm and scrub use
4,192 and 5,216 bytes on the retained task stack. Neither original task
stack is returned to the allocator. Reuse depends on the linked caller,
one BSP, detached IRQ dispatch, a stopped local timer, stable normal RAM
and no competing writers. NMI, SMI, faults, DMA, SMP, arbitrary stack
migration and general task destruction are outside this profile.

## Reproduction

Use the [locked compiler profiles](x86-owner-pmm-job-v1.md), Ubuntu GNU
binutils 2.42 and QEMU 10.0.13. Select a fresh directory for each build.

~~~sh
python3 tests/test_x86_owner_live_stack.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --output build/live-host
python3 tests/test_x86_owner_live_stack_qemu.py \
  --compiler "$HIA_COMPILER" --core "$CORE_COMPILER" --qemu "$QEMU" --output build/live-irq --icount
python3 tests/test_x86_owner_live_stack_qemu.py \
  --verify --qemu "$QEMU" --output build/live-irq --icount
python3 tests/test_x86_owner_live_stack_controls.py --output build/live-irq
python3 tests/test_x86_owner_composed_stack.py build/live-irq
~~~

The host runs the native gates against guarded memory with synthetic stack
contents. Six calls succeeded. The 432 refusals include alternate current and
saved IF, changed stack tops, callsite, both canaries and every word in the
gap. Two deliberately occupied log slots caused late refusals after scrub.

The PC and Q35 launches and saved replays passed on ELF32 image SHA-256
`374ce24a7c1fc177ab269004cee05a26868f32376c0b3179797ccec8391383bd`.
Per board the traces show nine IRQ publications, two actual temporary
stack entries, two restorations and two temporary page returns. The
evidence controls rejected 82 changed records per board including IF
changes in the captured CPU state and the sampled flags argument.
