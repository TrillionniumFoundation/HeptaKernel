# Actual ARM EABI reuses existing padded32 LE ABI (zero new exports)
Actual ARM EABI target compilation of original pinned internal time structures
confirmed 16-byte timespec64/align8, pair32/stride16, same as the independently
qualified MIPS O32 padded LE layout. The exact existing 160-export provider
and its two actual cold physical copies were reused, not recreated or
duplicated with a separate architecture-specific HIA implementation.

Two independent complete ARM EABI target C test runs used the exact original
MIPS deterministic 880-case transcript, with 96 no-write guards and 64
input-pad pairs through each pair of real joint libraries. Freestanding
original C bodies built actual ARM ELF32 LE EABI5 O0/O2, both returned zero
under independently verified QEMU user-mode. The altered expected value
returned 2. Separate original padding observations O0/O2 both retained the
sentinel; HIA canonical zero pad is explicit policy, not original C byte
behavior. Only ordinary process termination by reference ELF. Both complete
receipts and first/second archived C/ELF bytes are identical. No new exports,
no actual clock/timer/user memory/syscall dispatch, no physical ARM HIA claim.
