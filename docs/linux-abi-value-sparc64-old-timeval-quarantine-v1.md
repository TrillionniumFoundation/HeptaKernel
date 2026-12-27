# Qualification correction: SPARC64 old timeval

Original arch/sparc/include/uapi/asm/posix_types.h supplies its own native
legacy timeval: 64-bit signed seconds, 32-bit signed microseconds, 4-byte
tail padding. The generic original header conditionally skips its own
definition. The earlier SPARC64 BE rusage and native itimerval C harnesses
incorrectly extracted generic 64-bit microseconds, despite executing
actual SPARC64 BE ELF64. Thus those specific results are generic-layout BE
fixtures, not the exact target native layout.

Quarantine three native HIA exports immediately:
- native_linux_sparc64_compat_rusage_be_values_v1
- native_linux_itimerval_sparc64_be_get_lp64_v1
- native_linux_itimerval_sparc64_be_put_lp64_v1

The previous rusage zero-export composition receipt is also generic-layout
fixture evidence only. Historical v20 physical link (135 symbols) is
unchanged, but at most 132 of those exports retain independent target
qualification until this correction is resolved. Historical full79
unaffected. Compat32 itimerval uses an independent old_timeval32 source
structure, not the arch native override; direct actual-target header
recheck is pending. Timespec64 and statfs family not affected by this
legacy timeval override. Prior source and receipts retained exactly and
not retroactively rewritten. No default/runtime integration. Correct
target source, padding controls and original C must be separately proven
before replacing these three target API qualifications.
