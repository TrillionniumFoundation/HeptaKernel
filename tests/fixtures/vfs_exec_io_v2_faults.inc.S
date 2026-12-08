/* SPDX-License-Identifier: GPL-2.0-only
 * TEST-ONLY injection of unreachable internal states. This is not part of
 * the HIA implementation or positive guest. The inspector checks the complete
 * exact pre-call state against these explicitly declared word changes. This
 * include runs before the original dispatch transaction snapshots its state.
 */
#if defined(HEPTAKERNEL_EXEC_IO_V2_BAD_PIN) || defined(HEPTAKERNEL_EXEC_IO_V2_BAD_PIN_LOW)
    cmpq $47, gopen_phase(%rip)
    jne 991f
    xorq $1, gopen_state+9016(%rip)
991:
#endif
#if defined(HEPTAKERNEL_EXEC_IO_V2_ACTIVE_WRITER) || defined(HEPTAKERNEL_EXEC_IO_V2_ACTIVE_WRITER_LOW)
    cmpq $47, gopen_phase(%rip)
    jne 992f
    movq $3, gopen_state+208(%rip)
    movq $3, gopen_state+EXEC_IO_V2_ACTIVE_OFD_MODE_AT(%rip)
992:
#endif
#ifdef HEPTAKERNEL_EXEC_IO_V2_BAD_GRAPH_LOW
    cmpq $47, gopen_phase(%rip)
    jne 993f
    /* Unaddressed FD7 points outside the eight-object table. */
    movq $9, gopen_state+232(%rip)
993:
#endif
