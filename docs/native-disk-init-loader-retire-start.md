# Native loader-retirement start owner: additive source candidate

`src/disk_init_loader_retire_start.hepta` moves the loader-retirement call-count
and status sequence into one HIA owner. It uses the already released
`hepta.hia.program.kernel-tlb.v1` compiler, with no imports, new profile, compiler
lock change or bootcall/timercall allowlist change. It is a separately built
candidate. The existing standalone retirement source, default boot composition
and selected runtime102 image remain unchanged.

The [versioned ABI](../compatibility/disk-init-loader-retire-start-abi.json)
binds the complete new source, all 17 original functions and three additions.
The new exported function is `f0(request:u64,tables:u64,receipt:u64,observation:u64)
-> u64`, renamed only at the ELF symbol boundary to
`native_disk_init_loader_retire_start`. There are four scalar register words.
The original three arguments retain their exact ABI.

## Observation and refusal contract

| Argument | Bytes | Alignment | Required ownership |
| --- | ---: | ---: | --- |
| `request` | 320 | 8 | Original immutable paging-v3 request and adjacent genuine frame claim |
| `tables` | 24,576 | 4,096 | Original complete active six-page table slab |
| `receipt` | 64 | 8 | Original retirement publication |
| `observation` | 16 | 8 | Exclusive writable count and full-width status words |

The wrapper first checks only numbers. The complete observation extent must
fit within `[0x100000,0x5df000)`, have eight-byte alignment and be disjoint from
the three declared original roots. Its separation predicate uses ordered
subtraction, so even arbitrary `u64` root arguments cannot wrap an end-address
addition into an apparent valid observation. This does not validate the
original roots; the unchanged retirement helper retains that responsibility.

If observation admission fails, the wrapper returns `u64(-22)` before any
caller-root memory access or privileged CPU-state reads. The ABI's
`invalid_observation_before_any_memory_access` field describes explicit HIA
root accesses; native call-frame stores and compiler spills still occur on
the admitted stack. On admission, it reads the count at
offset zero, increments it once modulo 2^64, stores the count, calls the original
retirement helper once, stores the exact returned `u64` at offset eight, then
returns that same status. The previous status remains until the helper returns.
The new outer observation refusal precedes the original helper's IF check;
the original helper's own refusal and publication order is unchanged.

All word accesses retain the original two ordered 32-bit read/store helpers.
Neither the individual 64-bit word operations nor the whole sequence are
atomic. Count advancement does not establish successful retirement. If the
original helper returns an ordinary refusal, its status is still recorded.
If it traps or never returns, this contract does not fabricate a returned status.

The caller must supply a complete mapped exclusive observation. Numeric
admission does not prove provenance, writable mapping or actual final-image
extent. A future final-image binding must keep the observation inside that
image and outside code, active stacks, page tables, immutable inputs and the
8 KiB copy window. Original ownership, alias lifetime, fixed-image and exclusive
BSP requirements continue to apply, including exclusion of reentrant/NMI/SMP
users. No request field is loaded early to manufacture an ownership claim.

## Preservation of the original retirement

The full original source is retained after renaming only its entry definition
from `f0` to `retire_original`. Its SSA names and every body byte are preserved.
The original 16 other functions are copied verbatim. Reversing the definition
rename recovers the complete 44,188-byte original source and its pinned SHA-256
`5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec`.
The existing original source binder still validates its seven previously
derived helper bodies and original ABI.

The original helper continues to check IF, paging mode, numeric root geometry,
the genuine request/claim, empty receipt, actual CR3, required parents and all
3,072 entries. Success still clears the five original loader leaves, reloads
the same CR3 and publishes the original retirement receipt. It retains every
physical frame and every initial user mapping. This change adds no workspace
mapping, physical allocator release, process switching or SMP shootdown.

Fresh original and candidate native compilation provides a stronger check than
source spelling alone: the build finds the complete original internal native
text, before the three-argument public shim, as one byte-identical region in
the candidate. It checks that all 17 original native function entries map into
the candidate's reachable call graph. The public shims differ because the new
entry has four arguments. The whole original/new objects are not claimed equal.

## Reproduction and exact scope

Use a fresh output directory and the unchanged qualified kernel compiler root:

```sh
python3 -B tests/test_disk_init_loader_retire_start_source.py
python3 -B tests/disk_init_loader_retire_start_build_support.py \
  --kernel-compiler-dir /path/to/qualified/kernel-r2 \
  --output build/loader-retire-start
python3 -B tests/disk_init_loader_retire_start_build_support.py \
  --verify-saved build/loader-retire-start/report.json
```

The full build requires a clean source commit. The existing compiler-directory
validator rechecks the lock, qualification report, compiler source, native
generations and two rebuilt compiler identities. There are six compiler
invocations: two identical empty-PATH builds each of the original retirement,
new wrapper and separately derived pure observation predicate. All raw compiler
outputs, command receipts, source inputs, object identities and results are
retained. Sealed object snapshots protect the pure fixture's link input and
verification readback. This is not an ordinary mixed-profile admission gate.

Only the pure numerical predicate executes on the host. Its three functions
are exact retained bodies under one entry-definition rename, with no privileged
operations, memory operations or imports. Finite boundary and seeded scalar
cases compare actual native results to an independent unbounded-integer
interval oracle. These entries do not count as retirement or wrapper behavior
qualification. Both privileged entry counts and all guest counts are zero.
Saved verification rereads artifacts and recomputes static proofs; it does not
compile or execute native functions.

The unchanged boot-stack analyzer examines every reachable native function
from both exported entries. Capacity stays 65,536 bytes, with the existing
`3 * (C + 8) + 4096` requirement. The separate original and candidate stack
results, critical chains and complete function records are in the report.
These standalone bounds are inputs to a future full-image proof; they do not
replace complete boot, fault, syscall and IRQ stack obligations.

## What a runtime successor still requires

A separately selected runtime103 candidate would have to bind this exact new
object, preserve the existing graph admissions, replace the two observation
calls and original retirement call with one four-scalar call, and prove the
actual observation/root storage, instruction arguments, return status guard,
ELF-fill ordering and later stack-setup ordering in both ELF images. It would
also need all four actual stack proofs and actual guest observations for success
and supported refusals. The original retirement guard, historical evidence
and runtime102 sources must remain independently identifiable.

This increment does not switch a default, qualify a new runtime, activate the
owner-v2 physical workspace or close whole-Linux acceptance. Those remain
**HOLD** until their own source-bound native and guest requirements are met.
