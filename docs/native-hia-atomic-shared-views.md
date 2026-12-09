# Native HIA shared atomic views

## Scope and current evidence

This is a separate compiler and ABI foundation for native x86-64 host memory.
The qualification completed a four-generation native fixed point:
the pinned kernel compiler builds the seed, and three native successor builds
produce the same 833,770-byte executable. Its SHA-256 is
`c157b973545fd3619a0035b961910ad5d0d29517444bad69ade2cd6eed79b46a`.
The complete bounded host campaign is **PASS**: 154 native calls with complete
value/memory comparisons, 53 rejected programs, 20 runtime guard observations,
29 exact old-compiler comparisons, 12 dirty/reused-workspace observations,
31 gate observations, 17 native-compiled wrong-compiler controls, and four
native wrong-gate controls. All 36 runtime source inputs and all tools were
reread after qualification. This is not Linux concurrency acceptance, guest SMP
evidence, or a general ownership proof.

The retained report SHA-256 is
`f96a0a0cdb42cf620be33beb10096be0cae907ac7defe7e617105707c40e4db0`.
The source and complete raw evidence are published on
`work/hia-atomic-views-20261209`; see
[`validation/native-hia-atomic-views-20261209`](../validation/native-hia-atomic-views-20261209/README.md).

## Type and lifetime contract

The program header is `hia-asm.v1 hepta.hia.program.atomics.v1 selfhost_elf`.
The self-rebuild header is
`hia-asm.v1 hepta.hia.atomic-compiler.v1 selfhost_exec`.

`atomicbuf` has type tag 17 and carries a pointer and a byte length. It is a
distinct shared atomic capability, not an exclusive mutable loan. Multiple
atomic descriptors, including two arguments of the same call, may overlap.
Its two words are transported through exported wrappers, imports, ordinary
internal calls, CFG edges, and self-tail calls. Six SysV register words are the
public limit. Internal slots remain 16 bytes per source value.

This minimal program profile rejects all ordinary `readbuf`, `mutbuf`, owned
buffer and chain types, even in unexported functions. It cannot mix atomic and
ordinary buffer access. It also rejects ordinary loads, stores, `buffer.len`,
borrows, scalar casts, descriptor construction, and returned atomic views.
Atomic descriptors enter through a trusted external synchronous ABI and may
be forwarded during that call. They cannot be stored or retained by this
profile. Scalars and ordinary scalar computation remain available.

The external caller must keep the described range allocated, mapped, writable,
and backed by ordinary coherent write-back memory throughout the call and all
competing calls. Only atomic access may occur concurrently on shared atomic
locations. Mapping lifetime, initialization, publication, and reclamation
authority are external preconditions. An untrusted integer pair is not proof
that these preconditions hold. A kernel ownership bridge that establishes them
is still open. A supplied object must also be separate from executable text and
the callee's live private stack/metadata; private implementation storage is not
an externally owned atomic object.

Old Core, scalar-link and borrowed-view headers keep their old behavior in this
compiler. Their separate locks remain unchanged. The subviews and static
disjoint profiles continue to use their existing locked compilers; the atomic
compiler does not replace or claim to accept those profiles. The old exclusive
loan access, ancestry and call rules are unchanged.

## Strong sequentially consistent u64 compare-exchange

```text
old:u64 = atomic.cmpxchg64(view, offset, expected, desired)
```

The operand types are `(atomicbuf, usize, u64, u64)` and the result is `u64`.
The declared effects must include `read,write,trap,atomic`, whose mask is 46.
The result is the actual observed old 64-bit value. Success means precisely
`old == expected`; success replaces that value with `desired`, and failure
preserves the observed value. There is no weak or relaxed variant. Intel's
[CMPXCHG instruction reference](https://intel.github.io/SDM/instruction/CMPXCHG.html)
also specifies a write cycle on a failed memory comparison: preserving the old
value does not make the memory operand read-only. The writable-memory and
`write`-effect requirements therefore apply on both paths.

Before its first shared-memory access, every operation checks:

- Pointer, descriptor byte length, and byte offset are multiples of eight.
- Length is at least eight.
- `pointer + length` does not overflow u64.
- `offset <= length - 8`.

These checks imply that `pointer + offset + 8` is representable and inside the
descriptor. The descriptor whose pointer is `U64_MAX - 7` and length is eight
is refused because its exclusive endpoint would wrap. Invalid descriptor
geometry traps before executing LOCK or accessing the proposed location. There is no
recoverable page-fault contract: a numerically valid descriptor can still
violate the external mapping preconditions.

The backend emits `LOCK CMPXCHGQ`. The sequential consistency claim is scoped
to successful admission and stable ordinary WB memory. Intel's Software
Developer's Manual, Volume 3A, sections 10.2.3.8 and 10.2.3.9, specifies total
ordering of locked instructions and their ordering with loads and stores:
<https://cdrdv2-public.intel.com/835754/253668-sdm-vol-3a.pdf>.
This does not extend the contract to MMIO, device memory, fault recovery, or
mapping changes. Finite host executions can test this implementation but do
not constitute a formal proof of every concurrent history.

## Separate ABI gate

Atomic objects use `.hia.abi` magic `HIALAV01`, metadata version 1, and contract
2. Their bundle envelope is `HIALAS01`; an accepted gate reply is `HIALAO01`.
The separately locked gate has the existing 16-object, 1,024-record,
256-byte-reply and 65,536-byte-workspace bounds. Atomic parameters consume two
register words, and ordinary buffer parameter tags are rejected. Result tags
remain scalar/unit. Allocation, privilege, unknown effects, incompatible
signatures and the old ABI are refused. The old 16- and 24-object view gates
remain separate and unchanged.

This gate validates exact object geometry, signature metadata, call edges and
relocations. It does not infer a capability's mapping authority from integers
or prove the semantics of arbitrary executable text. As in the existing native
profiles, production use must bind locked compiler outputs to immutable
admitted objects, linked text and loaded text.

## Actual concurrency and controls

Two independently scheduled processes ran the native HIA increment/retry loop
against the same cell through `(base,16,8)` and `(base+8,8,0)` descriptors. Each
process made 20,000 calls. One campaign started at zero; another started at
`U64_MAX-10000` and crossed the u64 wrap. Each produced exactly 40,000 unique,
consecutive modulo-u64 tickets, with final counters 40,000 and 29,999. All
surrounding mapped bytes and guard regions were checked. Python coordinates
processes and records results; it does not implement the target increment or
its CAS retry loop.

The store-buffering campaign ran 1,000 iterations with two persistent processes
and native CAS for every shared read and write. It observed `(0,1)` 686 times,
`(1,0)` 224 times, `(1,1)` 90 times, and no forbidden `(0,0)`. Initialization
occurred only after both processes completed the prior iteration. These are
finite observations of this host and this source, not a general SMP proof.

The 17 native compiler variants alter old-value return, desired value, width,
LOCK, each of the six pre-access guards, each transport path's length word,
profile-state reset, and ABI contract. Every variant was produced from authored
HIA by the pinned native producer. The ordinary-return variants were caught by
actual value, memory, guard or competing-process observations. In particular,
the no-LOCK candidate returned normally from 100,000 calls but produced only
99,717 unique tickets and a final count of 99,717. Four independently compiled
gate variants wrongly accepted an ordinary mutable type, the old contract, an
eight-register-word atomic signature, or the privilege effect; the original
gate refused the same exact input bytes.

All object execution followed native gate admission, sealed immutable object
snapshots, exact relocation binding, and full loaded-text comparison. The
deliberately malformed gate inputs were never executed. Old 16- and 24-object
view gates refused both the new envelope and new objects inside their old
envelope. The new gate accepted exactly 16 separate objects and refused 17;
the inherited 1,024-record bound remains unchanged in its source.

## Reproduction and remaining integration work

```sh
python3 -I -S -B tools/bootstrap_hia_atomic_views.py \
  --root .toolchain/hepta \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --output .toolchain/atomic-views-compiler

python3 -I -S -B tests/test_hia_atomic_views.py \
  --root .toolchain/hepta \
  --compiler-dir .toolchain/atomic-views-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/native-hia-atomic-views
```

The host campaign requires Linux memfd sealing and at least two schedulable
CPUs. `tools/hia_atomic_views.mk` defines `bootstrap-hia-atomic-views` and
`test-native-hia-atomic-views`; the new workflow bootstraps the pinned original
Core, kernel and borrowed-view compilers before this profile. Workflow YAML and
quoted Make argument expansion were checked locally. No hosted CI result is
claimed by this evidence.

These gaps remain open: a trusted kernel ownership bridge,
initialization/publication/reclamation protocols, and guest SMP scheduling and
memory-lifetime evidence. None is closed merely by adding an atomic ABI. The
first host attempt is retained as a failure in the evidence: its observer
passed a hash mapping where the existing seal helper required an ordered list,
and refused to link before any target execution. The successful second attempt
fixes only that observer call; the locked compiler and gate bytes did not change.
