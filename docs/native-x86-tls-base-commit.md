# Restricted FS/GS base commit terminal

## Checkpoint scope

This source checkpoint has not compiled or executed the new component.
The typed producer's prior qualification is separate from qualification
of a new privileged subject.

```text
native_x86_tls_base_commit(
    expected: readbuf32,
    receipt: mutbuf128,
    option: u32,
    desired: u64
) -> u64
```

Actual source types are `readbuf` and `mutbuf` with exact runtime length
checks. The four logical arguments occupy six ordinary SysV words. The
expected object contains one contract-7 export in `.hia.kbuf`: parameters
`[6, 7, 3, 1]`, result 1, effects 30, zero imports and zero external
relocations. It is not an ordinary gate-24 admission.

The supported subset is SET_FS or SET_GS with the **selected visible
selector already zero**. Nonzero selected selector returns full-u64 -95
before receipt/MSR writes and does not complete SET. There is no selector
load, SWAPGS, GET/copyout, cached thread update or default syscall 158
connection.

## Source and producer

`src/x86_tls_base_commit.hepta` is 15,699 bytes, SHA-256
`c58e26a0f37a75bd917f3ec0a1c46516542d930ddd00e94f75b3f62decb2ed8c`.
It has six functions and 26 blocks; those are source counts.

The existing qualified 912,902-byte compiler has SHA-256
`b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a`,
from
[423908b](https://github.com/TrillionniumFoundation/HeptaKernel/commit/423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65).
The unchanged isolated stack observer is
`tools/check_hia_kernel_buffer_stack.py`, SHA-256
`9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`,
from
[a8dad10](https://github.com/TrillionniumFoundation/HeptaKernel/commit/a8dad10577216e929e19b9bddf244d01f81349b6).
The canonical boot checker, compiler capacities and all released locks
remain unchanged.

Word helpers copy original ordinary planner `ap_read` / `ap_write`,
changing only their function names. Their complete original/renamed
hashes are recorded in the ABI and checked by the builder. The original
ordinary provider is not modified or executed by this builder.

## Fixed domains and guard order

| Option | Value | Only MSR written | Other base retained |
| --- | ---: | --- | --- |
| ARCH_SET_FS | 4098 | FS_BASE, `0xc0000100` | Inactive user GS |
| ARCH_SET_GS | 4097 | KERNEL_GS_BASE, `0xc0000102` | FS |

The caller must keep kernel GS active, making `0xc0000102` the intended
inactive user GS. Active GS_BASE, `0xc0000101`, is read before and after
and must remain equal; it is never written.

Desired must be below `0x7ffffffff000` for the pinned four-level, 4 KiB
profile. Zero is accepted. Old bases retain their full 64 bits. Desired
is never dereferenced, so acceptance does not prove a future relative
address is mapped.

The exact source order is:

1. Check expected length 32 and receipt length 128 before payload or
   register operations.
2. Read RFLAGS and require IF=DF=0; recognize SET_FS/SET_GS and check the
   desired-base limit.
3. Read all four expected words completely into HIA locals. Then sample
   FS base, inactive GS, both visible selectors and active GS.
4. Compare the full expected tuple, then require selected selector zero.
   Every precommit refusal preserves all receipt bytes.
5. Initialize the private receipt with ATTEMPTED first; perform exactly
   one WRMSR in the fixed selected domain.
6. Read all five postwrite hardware values into locals before any
   postwrite receipt publication.
7. Compare selected base to desired, unselected base and both selectors
   to their prior values, and active GS to its prior value. Publish after
   fields and full status, then APPLIED or OBSERVED_MISMATCH last.

The flags guard does not prove CPL0, active-GS authority, task identity,
migration exclusion or NMI exclusion.

## Expected root and private receipt

Expected has four little-endian u64 words at offsets 0, 8, 16 and 24:
FS base, inactive user GS base, visible FS selector and visible GS selector.
It is read only. Both roots must be fully allocated, resident, exclusive
for their roles and disjoint from each other, stacks, text and other live
objects. No pointer introspection establishes that physical ownership.

Receipt has sixteen little-endian u64 words:

| Offset | Meaning |
| ---: | --- |
| 0 | Version 1 |
| 8 | ATTEMPTED=1, APPLIED=2, OBSERVED_MISMATCH=3 |
| 16 | Zero-extended u32 option |
| 24 | Fixed target MSR |
| 32 | Desired base |
| 40 | Before FS base |
| 48 | Before inactive user GS base |
| 56 | Before FS selector |
| 64 | Before GS selector |
| 72 | Before active kernel GS base |
| 80 | After FS base |
| 88 | After inactive user GS base |
| 96 | After FS selector |
| 104 | After GS selector |
| 112 | After active kernel GS base |
| 120 | Full u64 status |

ATTEMPTED initializes after words to zero and status to -115. These zeros
are placeholders, not hardware observations. Actual after values and
status 0 or -5 are written before the final phase.

Every word uses eight byte stores. Final-phase ordering is **not atomic
publication**, a release operation or permission for concurrent readers.
An interrupted receipt can contain partial words. No asynchronous observer
or exception recovery is supported.

A rejected precommit call preserves old receipt bytes, including an old
APPLIED phase. **Any nonzero return must not authorize that stale
receipt.** Current application requires full-u64 return zero, current
phase/status APPLIED/0, and stable current request/expected/ownership
bindings. Zero does not itself establish task or lifecycle authority.

## Normal return meanings

| Signed u64 interpretation | Meaning | Effects |
| ---: | --- | --- |
| -22 | Wrong root shape | No payload/register operations |
| -1 | Nonzero IF/DF or out-of-profile desired base | No receipt/MSR writes |
| -95 | Unsupported option or selected selector nonzero | No receipt/MSR writes |
| -116 | Full expected tuple stale | No receipt/MSR writes |
| 0 | WRMSR returned and five comparisons matched | APPLIED under external caller conditions |
| -5 | WRMSR returned but a comparison failed | OBSERVED_MISMATCH; hardware may have changed |

These are component statuses, not completed Linux syscall results.
Nonzero-selector refusal is this subset's limitation. No rollback is
attempted or claimed after mismatch. ATTEMPTED does not prove WRMSR
completed, and an absent final phase does not prove no hardware change.

## Trusted ordinary plan connection

The existing ordinary validator recomputes all twenty words of its
160-byte plan. A future caller must reuse that full validator and freeze
the entire request, authoritative snapshot and plan throughout this call.
This terminal receives none of the plan itself; it cannot claim to
validate or import that original provider because contract 7 has no imports.

Future transport must require the original validator's full-u64 zero
result, supported SET, planned result zero, hardware pending set, copyout
pending clear, the correct MSR, proposed selected selector zero, and the
same desired and complete expected tuple used here. Those field checks
do not replace all-20-word validation.

A separate trusted task owner must establish task/CPU identity, epoch or
generation and exclusion, then publish cached thread base and plan
lifecycle under that same authority. This source clears no pending bit
and writes no task ID, epoch, cached thread state or user result.

CPL0/long mode, permitted supported MSR access, kernel-GS-active, aligned
SysV entry, exclusive resident roots, and sufficient stack are external
preconditions. Surrounding code must tolerate the changed base. NMI,
machine-check, SMI, tracing, instrumentation and hypervisor activity must
be absent or preserve and restore the relevant state consistently; IF=0
does not establish this.

## Fixed Linux semantics and composition boundary

The baseline is
[gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
Its
[do_arch_prctl_64](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/process_64.c)
checks SET range, prevents preemption, clears the selected selector, and
updates hardware and cached thread base for a current task.
[page_64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/page_64.h)
defines the four-level range, and
[fsgsbase.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/fsgsbase.h)
separates task helpers, current FS access and inactive GS access. The ABI
binds exact retained source bytes and Git blobs.

Already-zero visible selectors provide a bounded architectural-tuple
subset. Omitting Linux's selector load does not prove equality of every
hidden descriptor attribute. Full SET still needs selector-write support
and qualification, task ownership, cached-state publication and actual
transport. GET still needs correct eight-byte copyout.

The released contract-7 observer binds one complete `.hia.kbuf` document
to one whole object. A second snapshot object cannot simply be appended
and called qualified. Future explicit composition must preserve every
original object and metadata document. Ordinary-to-privileged transport
likewise needs separate qualification. No old metadata gate is weakened.

## Compile-only builder

The authored invocation is:

```sh
python3 -B tests/x86_tls_base_commit_build_support.py \
  --compiler /absolute/path/to/qualified/compiler-3 \
  --output /absolute/new/output
```

When run, the builder requires exact b610 compiler identity, compiles twice
with empty PATH, checks identical full objects and the contract, then links
one library for static inspection without loading it. Whole original text
and metadata, source closure, command inputs/outputs, tools and the complete
artifact set are saved and reread.

The structural inventory requires six RDMSR sites, one WRMSR, two
FS-selector reads, two GS-selector reads and one RFLAGS push, all reachable.
These are static sites, not execution counts. Selector writes, SWAPGS and
alternate base-writing instructions are rejected.

The unchanged isolated analyzer follows all reachable direct calls:

```text
required = 3 * (8 + measured exported-function stack bound) + 4096
required <= 65536
```

Eight bytes are the caller return address. No source-based stack estimate
is substituted and no budget is enlarged. A later normal guest fixture
must bind its additional caller debt, physical roots and complete loaded
image. This standalone proof would not qualify exceptions, nesting, task
authority, default158 or a complete guest path.

Static declarations, call/edge types and effects were reviewed during
authoring. No compiler invocation, subject call, hardware write, guest,
fault probe, protected-memory probe or modified-code execution has been
performed for this component. Subsequent qualification uses only fully
allocated normal configurations and the unaltered HIA write object with
an independent assembler before/after hardware oracle. Logical
precondition refusals are separate from applied observations. Broader
runtime and Linux completion remain HOLD.
