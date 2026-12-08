/* SPDX-License-Identifier: GPL-2.0-only
 * TEST-ONLY injection of unreachable internal states. This is not part of
 * the HIA implementation or positive guest. The inspector checks the complete
 * exact pre-call state against these explicitly declared word changes. This
 * include runs before the original dispatch transaction snapshots its state.
 */
#ifdef HEPTAKERNEL_EXEC_PIO_BAD_PIN
    cmpq $47, gopen_phase(%rip)
    jne 991f
    xorq $1, gopen_state+9016(%rip)
991:
#endif
#ifdef HEPTAKERNEL_EXEC_PIO_ACTIVE_WRITER
    cmpq $47, gopen_phase(%rip)
    jne 992f
    movq $3, gopen_state+208(%rip)
    movq $3, gopen_state+EXEC_PIO_ACTIVE_OFD_MODE_AT(%rip)
992:
#endif
