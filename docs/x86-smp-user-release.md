# Inactive user page release under HIA

This [HIA program](../src/x86_smp_user_release_v1.hepta) extends the
[paired termination test](x86-smp-user-exit.md). It clears private
paging structures, writable data and user stacks after both APs have
retired their jobs and returned to their own controller stacks. The
kernel bootstrap page tables, TSS, descriptor tables, shared text,
trap frames, scheduler records and interrupt stacks remain allocated.

## Release sequence

1. Both APs return to CR3 0x442000 with IF clear and the GS dispatch
   bases cleared. Their original controller stack pointers, new stack
   pointers and terminal generation 34 are recorded. Each AP checks
   that a release attempt before the BSP grant is refused.
2. The BSP reads the two acknowledgements and emits the entire earlier
   capture. Only after that does HIA accept a single grant. It verifies
   hardware CPU identity, stack witness, kernel root and both APs'
   terminal tickets and return observations.
3. Each AP independently rechecks the hardware state, local stack and
   region, two ownerless terminal generations, return proof and grant.
   It claims its own receipt once. The two PML4 pages are wiped first,
   then the six lower-level paging pages and four private user data and
   stack pages. Each word is cleared by compare-and-exchange and read
   back before completion. The owner publishes its completed generation
   and duplicate release must fail.

Each area is exclusive to its own AP and the fixture uses no PCID or
foreign root sharing. A failed compare after the claim leaves the
receipt incomplete and prevents reuse. No rollback is attempted. This
is a bounded scrub of fixed regions. Pages are not entered into a
general allocator.

## Validation

The [guest](../tests/test_x86_smp_user_release.py) captures the original
397,472 bytes before the grant. It then emits 192 bytes of admission
and completion evidence, all 98,304 bytes of scrubbed pages and a
second copy of each scheduler, IRQ guards, terminal frame and selected
descriptor fields. The [runner](../tests/x86_smp_user_release_campaign.py)
checks the existing kernel, user, paging and return evidence, preserves
the original logs and bounds the packed stream.

Three fresh runs each on PC and Q35 and raw and packed replay verified
144 cleared pages (589,824 bytes), 12 AP completions, 72 refused AP
requests and 18 refused BSP grants. The controls changed each new
word on the first capture from each board and rejected 26,772 corrupt
observations. The AP and BSP operations use at most 3,640 bytes on
their 64 KiB controller stacks, leaving 61,896 bytes. Earlier IRQ and
trap bounds are unchanged.

## Reproduction

~~~sh
function verify_smp_release() {
    python3 -IB tests/test_x86_smp_user_release.py --compiler "$K" --qemu "$QEMU" \
        --switch-object "$TASK/switch-task.o" --clock-gate "$CLOCK/clock-entry.o" \
        --gate "$DUAL/irq-switch.o" --entry "$DUAL/user-frame.o" "$@"
}
verify_smp_release --output build/user-release
verify_smp_release --output build/user-release --replay --pack build/user-release-pack
verify_smp_release --output validation/x86-smp-user-release-20261226 --replay
~~~
