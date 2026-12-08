/* SPDX-License-Identifier: GPL-2.0-only
 * Test-only malformed-state injection. No definition is enabled in positives. */
#if defined(HEPTAKERNEL_LINKED_IO_BAD_PIN) || defined(HEPTAKERNEL_LINKED_IO_SEQ_BAD_PIN)
    cmpq $LINKED_IO_FAULT_PHASE, gopen_phase(%rip)
    jne 991f
    xorq $1, gopen_state+9016(%rip)
991:
#endif
#if defined(HEPTAKERNEL_LINKED_IO_ACTIVE_WRITER) || defined(HEPTAKERNEL_LINKED_IO_SEQ_ACTIVE_WRITER)
    cmpq $LINKED_IO_FAULT_PHASE, gopen_phase(%rip)
    jne 992f
    movq $3, gopen_state+208(%rip)
    movq $3, gopen_state+LINKED_IO_ACTIVE_OFD_MODE_AT(%rip)
992:
#endif
