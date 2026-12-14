# Read-only x86 TLS hardware snapshot — source draft

This component drafts one typed kernel-buffer export:

```text
native_x86_tls_snapshot(snapshot: mutbuf) -> u64
```

The only public view must have length 32. Its SysV transport is the existing
address/length pair from `hepta.hia.program.kernel-buf.v1`; the source never
extracts or accepts a separate raw destination address. The source is
`src/x86_tls_snapshot.hepta`, with an independent ABI in
`compatibility/x86-tls-snapshot-abi.json`.

**This component has not been compiled, linked or executed.** The referenced
compiler has its own successful [qualification run
49340737632](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49340737632)
at source `423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65`. That result does not
qualify the new component, its caller or hardware state.

## Admission and operation order

The function first compares `buffer.len(snapshot)` with 32. A different
length returns full-width `-22` without reading the payload or invoking a
hardware-read primitive.

For an exact view it reads RFLAGS and requires both IF and DF to be clear.
The mask is `0x600`: IF is bit 9 and DF is bit 10. A nonzero masked value
returns full-width `-1`, leaving the destination unchanged and performing
no MSR or selector read. These are local component statuses; this source
does not add a Linux syscall.

After admission it acquires these values, in this order:

| Destination bytes | Value | Primitive |
|---|---|---|
| 0–7 | Full 64-bit FS base | `x86.msr.read(0xc0000100:u32)` |
| 8–15 | Full 64-bit inactive user GS base, under the caller's active-GS invariant | `x86.msr.read(0xc0000102:u32)` |
| 16–23 | Visible FS selector, zero-extended into u64 | `x86.fs.selector.read()` |
| 24–31 | Visible GS selector, zero-extended into u64 | `x86.gs.selector.read()` |

All four results are held in local values before the first destination
store. The private writer publishes each word in little-endian byte order,
at fixed offsets 0, 8, 16 and 24. Its loop index is restricted to 0–7, so
the largest shift is 56 and the highest destination byte is 31. It does
not read any previous payload byte. The public function returns zero only
after all four word writes finish.

No MSR write, selector load, SWAPGS, CLI, STI, CLD or STD appears in the
source. Ordinary arithmetic can change arithmetic flags; this is not a
promise to preserve the full RFLAGS register.

## Caller authority and consistency

The RFLAGS test establishes only the two sampled flag bits. It establishes
neither CPL0, active-GS state, current-task identity, ownership, migration
exclusion nor NMI exclusion.

Before calling, an independently qualified caller must establish all of
the following:

- Execution is in x86-64 long mode at CPL0, with the two fixed MSR reads
  supported and permitted.
- Kernel GS is active throughout acquisition. The inactive base stored in
  `MSR_KERNEL_GS_BASE` must belong to the intended user context. This function
  cannot determine which context that is.
- CPU and task identity remain fixed for the call, with migration and task
  switching excluded by an external mechanism.
- Asynchronous NMI, machine-check, SMI, tracing, instrumentation or
  hypervisor activity is excluded or preserves and restores every sampled
  register and the active-GS relationship before this component resumes.
  IF=0 does not establish that condition.
- The 32-byte destination is live, resident, writable, exclusively owned
  and disjoint from executing code, active stack frames and unrelated live
  objects. It remains owned until the complete return.
- Concurrent readers and writers of the destination are excluded during
  publication. A valid aligned SysV frame and an independently proved
  sufficient stack are available.

Under stable hardware state, the four acquired values describe that
state. Without the external stability contract, they are a sequence of
four observations and can represent different times. The function does
not provide an atomic hardware read, a generation counter or a task
identity proof. A zero result does not establish missing caller authority.

The 32-byte output is also not atomically published. An interruption
during the byte stores can leave a prefix updated. There is no embedded
validity word, rollback, exception recovery or concurrency protocol.
Consumers must wait for successful completion under their own ownership
and exclusion rules. Source-level read-before-write order still requires
binding to the eventual complete native object before any runtime claim.

## Compiler and object boundary

The expected export record is `([mutbuf] -> u64, effects=28, imports=0)`.
Effects 28 retain privilege, write and trap. The two fixed MSR reads retain
the original privilege/trap contract. RFLAGS and selector reads retain
the original privilege effect. Byte stores and checked shifts retain the
write/trap effects they require.

The expected object has one export, no imports or external relocations,
and one contract-7 record in `.hia.kbuf` (`HIAKBF01`, 32-byte header and
320-byte record). These are requirements for a future compiled object,
not measurements of an object produced in this draft. Four local calls
to the private word writer do not constitute imported call sites.

The original production profiles, locks, kernel providers, default runtime
and capacity policies are unchanged. This is not an ordinary `.hia.abi`
gate-24 object or a mixed-profile composition qualification. No new builder,
workflow, guest, host hardware test or default syscall integration is added.

## Fixed Linux reference and limitations

The reference is Linux commit
[`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
Its [MSR definitions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/msr-index.h)
identify FS base and the GS shadow indices. Its
[flag definitions](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/processor-flags.h)
identify IF/DF.

Linux's
[FS/GS helpers](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/fsgsbase.h)
and [task-state handling](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/process_64.c)
distinguish current CPU state from stopped-task state, FSGSBASE paths,
legacy saved-base rules and descriptor fallback. The current thread's
cached bases can differ from the hardware values. This component captures
the specified raw hardware tuple only; it does not replace those Linux
selection rules or establish FRED/Xen/platform parity.

The visible GS selector is a literal visible-selector observation. Its
meaning is not promoted to a saved user-task selector by reading the
inactive GS base beside it. Base values retain all 64 bits; no SET_FS/SET_GS
address limit is applied to a raw read. These four raw words match the snapshot32 data shape accepted by the existing
arch-prctl planner. Its 20-word, 160-byte record is a plan, with no task ID or
epoch fields. The caller must separately establish active-GS authority, which
task the visible selectors belong to, identity, generation and exclusion;
neither this snapshot nor that plan proves those facts.

## Work still required

The source can express the bounded destination, flags refusal, original
typed primitives and publication order without a new compiler operation.
It cannot express or prove the external CPL0, active-GS and task/exclusion
authority described above.

Future qualification must bind the exact source to the original qualified
producer, inspect complete contract-7 metadata and text, prove the actual
call stack including RFLAGS' transient push/pop, and bind a declared caller
and owned destination. Any isolated normal-boot hardware observation
must retain its specific environment and consistency assumptions.
There are currently zero component compiler invocations, native objects,
host calls, privileged calls, guest executions or fault probes.

Consistent hardware snapshot qualification, current-task authority,
default arch-prctl 158, TLS hardware commit, runtime integration and full
Linux acceptance remain unqualified; full Linux acceptance is **HOLD**.
