/* SPDX-License-Identifier: GPL-2.0-only
 * Test-only impossible owner states, before the original dispatch snapshot.
 * No instruction is emitted for the normal image.
 */
#ifdef HEPTAKERNEL_TRUNCATE_BAD_PIN
    cmpq $38, gopen_phase(%rip)
    jne 991f
    xorq $1, gopen_state+9016(%rip)
991:
#endif
#ifdef HEPTAKERNEL_TRUNCATE_ACTIVE_WRITER
    cmpq $38, gopen_phase(%rip)
    jne 992f
    movq $3, gopen_state+208(%rip)
    movq $3, gopen_state+TRUNCATE_ACTIVE_OFD_MODE_AT(%rip)
992:
#endif
