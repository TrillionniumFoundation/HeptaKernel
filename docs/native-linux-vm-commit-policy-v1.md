# Native Linux virtual-memory commit-policy snapshot v1

## Scope and source

Pinned Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, original `mm/util.c` blob `bf0513d1d3d0866759c84340ba892c338849c3c8`. The test verifies all source-data SHA-256 and Git object IDs in the source lock and extracts the exact original bodies of `vm_commit_limit`, `__vm_enough_memory`, `vm_acct_memory`, `vm_unacct_memory` and `percpu_counter_read_positive`. The test C translation unit supplies only the LP64 type/configuration boundary, sampled globals, and accounting/warning sinks. It does **not** claim the live kernel's global state, percpu batching, mm lifetime, locking, fault paths, or scheduler has been replaced.

The native HIA function computes the actual original unsigned 64-bit arithmetic, signed low-32-bit C inputs, signed strict comparison, positive-counter clamp, precedence of ALWAYS and GUESS, absolute-kbytes override, root reserve, user reserve and success/failure rollback plan. The source profile is x86_64 LP64 and CONFIG_PAGE_SHIFT=12. The adversarial raw-word extension checks the same compiled two's-complement result with GCC -fwrapv/-fno-strict-overflow; this is not a portable C claim for out-of-domain signed-shift cases. Neither the HIA entry nor the test modifies host memory-accounting policy.

## ABI

- `native_linux_vm_commit_limit_v1(ram, huge, swap, raw_ratio, kbytes) -> u64`: original unsigned page-limit result. Ratio is the low 32 bits interpreted as C int. kbytes overrides ratio iff nonzero.
- `native_linux_vm_enough_memory_v1(readbuf, mutbuf) -> u64`: exact input length 104, exact output length 32. Both buffers may be unaligned. Native wrapper requires disjoint input/output storage. Invalid extent returns the 64-bit word for -EINVAL and writes nothing. Scalar output is the word for 0 or -ENOMEM. Little-endian snapshot words:

| Word | Meaning |
|---:|---|
| 0 | requested pages, raw C long |
| 1 | overcommit mode, low 32-bit C int |
| 2 | CAP_SYS_ADMIN truth, low 32-bit C int |
| 3 | mm presence token (nonzero); never dereferenced |
| 4 | totalram_pages |
| 5 | hugetlb_total_pages |
| 6 | total_swap_pages (raw long bits) |
| 7 | ratio (low 32-bit C int) |
| 8 | absolute overcommit kbytes |
| 9 | admin reserve kbytes |
| 10 | user reserve kbytes |
| 11 | mm->total_vm |
| 12 | sampled raw signed post-account percpu count |

Output words: requested accounting delta, compensating unaccount delta (negative pages on failure), warning presence (0/1), bytes_failed (0 on success). This is an **accounting/warning plan** only. A future real caller must establish ownership, run accounting before taking the observation, commit/rollback exactly once, and preserve concurrency/error ordering; publishing a plan is not adoption into mmap.

## Verification

Run:
```sh
make -f tools/linux_vm_commit_policy_native.mk test-native-linux-vm-commit-policy \
  VM_POLICY_COMPILER=/path/to/verified/disjoint/compiler-rebuilt-2
```

The compiler is accepted only at the existing disjoint profile SHA-256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`. Two empty-PATH native compilations must be byte-identical. ELF export set, relocation/undefined/NEEDED boundaries, exact original C bodies at O0/O2, independent integer oracle, guarded input/output, all eight alignments, shape refusal and five executable semantic-difference controls are required. The generated receipt uses content identities rather than personal paths.

No kernel boot, live percpu authority, broader VM subsystem, or full Linux closure is asserted here.
