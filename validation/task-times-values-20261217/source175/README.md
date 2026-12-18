# Native times value snapshot

The new HIA component converts four supplied nanosecond counters into the native
x86-64 signed 64-bit tms fields in Linux order. Its explicit USER_HZ=100 contract
uses exact unsigned division by 10,000,000. Each input counter may use the entire
u64 range; the maximum output, 1,844,674,407,370, fits signed64. Aggregation and
CPU-time adjustment precede this conversion so per-thread truncation cannot
change the group result.

The caller supplies a live, fully allocated, stable 48-byte input and exclusive,
disjoint 32-byte output. Complete length, version and USER_HZ fields are checked
before publication. Four conversions precede the first output write. Success
replaces every output byte; a record refusal preserves the complete output.
These sequential stores do not provide concurrent atomic publication.

Five production source files retain the implementation, ABI, deterministic
author, independent integer oracle and documentation. Qualification here includes
eight actual source/CLI checks, 159 listed model cases and independent full-source
review. Complete original commands, both source-check attempts, ten pinned Linux
reference files and all peer inputs remain in the byte-checked archive. The
author dependency is pinned and unchanged.

These are source qualification results. The planned one-object, one-export ABI
still requires its own actual machine-code and ordinary host evidence. Real
task/group accounting, child-reap accumulation, synchronization, elapsed-clock
return, optional user output, copy-out, syscall routing and compatibility layouts
remain separate work. Full Linux acceptance remains HOLD.
