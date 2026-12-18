# Owned-buffer task resource-usage values

This component adds a numeric resource-usage layer for future getrusage and wait4 composition. It normalizes explicitly supplied accounting samples, combines disjoint numeric contributions, and projects a complete native x86-64 rusage byte layout. It does not obtain resource usage from a running task and does not implement either system call.

The existing 128-byte task terminal/wait ledger contains lifecycle, PID/incarnation, status and epoch fields. It has no CPU, RSS, page-fault, I/O or context-switch counters. Its source and ABI remain unchanged. A separate value record is necessary before a real accounting producer can be connected to task lifecycle operations.

## Pinned semantics and current scope

The Linux reference is gregkh/linux commit [7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d). The normative source paths are:

- [kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c): getrusage, maintained fields, thread/group/children distinction, RSS maximum and final time conversion.
- [kernel/exit.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c): wait_task_zombie and parent children-accounting accumulation.
- [kernel/time/time.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c): ns_to_timespec64 and ns_to_kernel_old_timeval, including negative normalization.
- [include/linux/task_io_accounting_ops.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/task_io_accounting_ops.h): per-task 512-byte I/O accounting and the disabled-configuration zero result.
- [resource.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/resource.h) and [time_types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/time_types.h): field order and embedded old timeval layout.
- [x86-64 POSIX types](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/posix_types_64.h), [generic POSIX types](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/posix_types.h), and [x86 bitsperlong](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h): native LP64 slots. x32 and compat are outside this ABI.
- [include/vdso/page.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/page.h): PAGE_SIZE derives from CONFIG_PAGE_SHIFT. This component carries page_shift explicitly instead of inventing a configuration.

Complete source hashes and Git blob identities are recorded in compatibility/task-rusage-values-abi.json. Source text and these rules do not establish that an input came from an authentic, coherently sampled task.

## Three callable operations

| Export | Owned roots, in order | Result |
|---|---|---|
| native_task_rusage_normalize_sample | readbuf sample96, mutbuf raw88 | A normalized raw record; task I/O bytes are converted per contributor. |
| native_task_rusage_merge | readbuf left88, readbuf right88, mutbuf output88 | Eight wrapping sums and one unsigned RSS maximum. |
| native_task_rusage_snapshot | readbuf raw88, mutbuf rusage144 | Every byte of native x86-64 rusage, including the seven zero fields. |

All exports return u64 zero on success. Invalid lengths, versions, configuration flags or page units return the u64 representation of -22 and leave every output byte unchanged. This is the component's record-refusal status, not a claim about a Linux syscall error path.

Every input must be a live ordinary caller-owned allocation. Inputs may share read access, while output must be disjoint from all inputs and any other live root. No source may change during a call. The caller must not expose a mutable output to a concurrent reader. Successful output stores are not atomic publication; the final function return is the completion boundary.

The HIA profile is hepta.hia.program.disjoint.v1, with no external imports, allocation, task lookup or callbacks. The source uses the existing integer, buffer, call and CFG operations. Unsigned division and remainder have fixed nonzero divisors; checked shifts use statically bounded byte indices or an admitted page_shift.

## Exact records

All internal fields are little-endian 64-bit words. A full range of bit patterns is supported for the counters. The headers are numeric format checks, with no task or evidence authority.

The 96-byte sample contains:

| Offset | Field | Meaning |
|---:|---|---|
| 0 | version | Exactly 1 |
| 8 | page_shift | 10 through 63; caller must bind the actual producer configuration |
| 16 | task_io_accounting_enabled | Exactly 0 or 1, bound by the caller to CONFIG_TASK_IO_ACCOUNTING |
| 24 | utime_ns | Supplied adjusted user-time accounting bits |
| 32 | stime_ns | Supplied adjusted system-time accounting bits |
| 40 | maxrss_pages | Supplied appropriate RSS high-water value in base pages |
| 48 | minflt | Minor-fault count |
| 56 | majflt | Major-fault count |
| 64 | read_bytes | One contributor's task I/O read-byte counter |
| 72 | write_bytes | One contributor's task I/O write-byte counter |
| 80 | nvcsw | Voluntary context switches |
| 88 | nivcsw | Involuntary context switches |

The 88-byte raw record removes the configuration flag, retains version and page_shift at offsets 0 and 8, and stores these nine fields at offsets 16 through 80:

utime_ns, stime_ns, maxrss_pages, minflt, majflt, inblock_512, oublock_512, nvcsw, nivcsw.

The raw I/O counters are already converted blocks. They are suitable for merging with another pre-aggregated raw record without reconverting bytes. Distinct internal record lengths prevent a sample from being accepted accidentally as a raw record.

Both inputs to merge must carry the same page_shift. The numeric range 10 through 63 keeps page-to-KiB scaling well-defined in this value contract; it is not a claim that every such configuration is a valid x86 Linux build.

## Arithmetic rules

CPU nanoseconds, minor/major faults, block input/output, voluntary switches and involuntary switches use addition modulo 2^64. Peak RSS uses the unsigned maximum of the page counts. Summation is associative and commutative for disjoint contributions, but it is not idempotent: supplying the same task twice doubles its additive counters. The record has no PID, event token or deduplication mechanism.

I/O conversion is floor(bytes / 512) for each task contribution before aggregation. For example, two separate 511-byte contributions yield zero input blocks; converting their combined 1022 bytes would incorrectly yield one. When accounting is disabled, both block fields are zero. The fields are not counts of read/write system calls.

CPU times remain in nanoseconds throughout all merges. Two 500 ns contributions yield 1000 ns and therefore one microsecond. Converting each contribution first would lose that result.

The final time projection interprets the accumulated u64 bits as signed s64, as the pinned ns_to_kernel_old_timeval parameter does on this target. It produces normalized seconds plus a nonnegative microsecond remainder:

- For a nonnegative value, seconds is floor(ns / 1000000000), and microseconds is floor((ns modulo 1000000000) / 1000).
- For a negative value, seconds refers to the earlier second; microseconds remains between 0 and 999999.
- The bit pattern 0xffffffffffffffff therefore represents -1 ns and becomes tv_sec=-1, tv_usec=999999.
- The signed minimum is handled without negating INT64_MIN in a signed type. The HIA source uses the unsigned complement to obtain magnitude-minus-one, then the exact negative normalization formula.

Large-counter wrap is explicit. There is no saturation and no invented overflow refusal. The time conversion happens after the low-64-bit aggregate is formed.

RSS is first maximized in pages, then multiplied by 1 << (page_shift - 10), retaining the low 64 bits. This matches the order of the fixed source's page-to-KiB conversion. Comparing already converted values could give a different result at wrap boundaries.

## Native rusage layout

The output is 144 bytes: eighteen consecutive 8-byte native __kernel_long_t slots. The first four are user seconds, user microseconds, system seconds and system microseconds. They are followed by maxrss, ixrss, idrss, isrss, minflt, majflt, nswap, inblock, oublock, msgsnd, msgrcv, nsignals, nvcsw and nivcsw.

The pinned implementation first zeroes the structure and only fills its maintained fields. This component therefore writes zero to ixrss, idrss, isrss, nswap, msgsnd, msgrcv and nsignals. It does not invent estimates for them. Output time seconds and large counters preserve their signed ABI bit patterns. The raw record itself retains unsigned counter representations.

## Source acquisition that remains necessary

The three functions manipulate supplied values. A real producer must still establish all of the following:

- Appropriate task/group CPU adjustment. Summing separately adjusted per-thread times is not asserted equivalent to thread_group_cputime_adjusted.
- Correct signal/mm RSS high-water accounting. In particular, RUSAGE_THREAD does not imply a private per-thread RSS peak.
- Live and dead-thread event counters, per-task I/O counters, configuration identity and required synchronization.
- RUSAGE_SELF, RUSAGE_THREAD, RUSAGE_CHILDREN and internal RUSAGE_BOTH selection. Children-only snapshots must not pick up the current parent's mm peak.
- Task/PID/incarnation association and a real exactly-once reap transaction. A selected child snapshot for wait4 includes that child's own group plus its previously reaped descendants. It is distinct from the parent's cumulative children total.
- Consistent stats-lock/RCU observations, publication ordering, syscall routing and actual user-memory output.

No real accounting provider or wait4 mutation is added here. The three new exports do not call the existing terminal owner. Integrating the values into that lifecycle requires an independently reviewed ownership and accounting contract.

## Reproduction and evidence

Generate a new source file with:

    python3 tools/author_task_rusage_values.py --write-to /owned/new/task_rusage_values.hepta

Check the checked-in source with:

    python3 tools/author_task_rusage_values.py --check src/task_rusage_values.hepta

Run only the pure numeric oracle with:

    python3 tests/task_rusage_values_oracle.py --report /owned/new/rusage-oracle.json

The author emits deterministic HIA text and refuses to overwrite an existing output. The oracle uses signed Python divmod and explicit byte packing. Its cases cover field offsets, configuration-dependent I/O, per-contributor rounding, time aggregation before truncation, negative normalization, signed and unsigned wrap boundaries, maximum-versus-sum, page-unit mismatch, zeroed fields and unchanged output on refusal.

Static checks and data-oracle results are separately recorded. Neither is HIA execution, compiler acceptance, native execution or proof of real task accounting. Native qualification and syscall completion remain pending.
