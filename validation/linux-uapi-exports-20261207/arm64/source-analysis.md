# Retained arm64 source-slice failure

The first invocation exited 2 because the host input selector did not include
`arch/arm64/tools/syscall_64.tbl`. The fixed tree contains that path with mode
`120000`, blob `63135cf34b6595a4a656e4939839ed4912a77082`, whose literal target
is `../../../scripts/syscall.tbl`. The pinned
`arch/arm64/kernel/Makefile.syscalls` sets `syscalltbl` to
`arch/arm64/tools/syscall_%.tbl`; `scripts/Makefile.asm-headers` requires it to
generate `arch/arm64/include/generated/uapi/asm/unistd_64.h`.

This failure diagnoses an incomplete host source slice. It does not establish
that upstream arm64 headers_install is unsupported. The original report and
full work/evidence archive are retained in the arm64 capsule. The separate
`arm64-symlink-inputs` attempt uses the corrected 2,780-entry slice and passes
two actual runs and independent installed-set verification. The original
2,778 input identities and original failure bytes are unchanged.
