# Linux VM mapping classification: two scalar source components

These two inactive HIA sources implement the exact numeric predicates
`is_data_mapping` and `is_exec_mapping` from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
Each accepts one `u64` flag word and returns a `u64` value of zero or one.
Neither source reads a VMA, touches an MM record, updates a counter, or changes a
runtime route.

This delivery was authored while the executor was offline. The actual work was
pinned-source retrieval, complete-byte hashing, canonical text checks, and
integer reasoning about the masks. The Python author, Python AST parser, HIA
source interpreter, original compiler, linker, native entries, libraries, and
guests were not run. Expected object metadata is a future check, not observed
object evidence.

## Exact profile and relation

The explicit profile is x86-64 LP64 with `CONFIG_STACK_GROWSUP=n`. It excludes
x32/ILP32 and upward-growing stacks. It does not infer a running kernel's build
configuration. The predicates use no page-size value.

| Linux flag | Bit | Numeric value |
| --- | ---: | ---: |
| `VM_WRITE` | 1 | 2 |
| `VM_EXEC` | 2 | 4 |
| `VM_SHARED` | 3 | 8 |
| `VM_GROWSDOWN`, also `VM_STACK` in this profile | 8 | 256 |

The pinned definitions are in
[mm/vma.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/vma.h).
The bit numbers, typed flag construction, and stack-direction branch are in
[include/linux/mm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h).
`vm_flags_t` is an unsigned long in
[include/linux/mm_types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm_types.h);
the width premise is fixed by
[x86 bitsperlong.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h).

| Export | Exact numeric relation | True condition |
| --- | --- | --- |
| `native_linux_is_data_mapping(flags)` | `u64((flags & 266) == 2)` | WRITE set; SHARED and GROWSDOWN clear |
| `native_linux_is_exec_mapping(flags)` | `u64((flags & 262) == 4)` | EXEC set; WRITE and GROWSDOWN clear |

Every other bit is ignored, including bits unknown to the scoped Linux flag
definitions. No known-flag whitelist, address check, capability check, alignment
check, or extra refusal is introduced. For example, WRITE|EXEC is a data
mapping according to the first predicate; EXEC|SHARED is an executable mapping
according to the second predicate. Adding bit 63 preserves either result.
The return relation is numeric conversion of C's boolean to zero or one in
a full `u64`; it does not assert that a native C `_Bool` return register ABI is
identical to the proposed HIA scalar ABI.

## Source and ABI

The source files are
`src/linux_is_data_mapping.hepta` and
`src/linux_is_exec_mapping.hepta`.
They deliberately remain separate single-export components. Each uses the
unchanged `hepta.hia.program.link-scalar.v1` profile and only `const`,
`bit.and`, `compare.eq`, `branch`, and `ret`.

Each component has one function, three blocks, six value instructions, and
three terminators. Both terminating paths contain seven instructions. There
are no loops, calls, imports, memory roots, loads, stores, borrowed views, or
declared effects. The one `u64` argument consumes one public machine word,
within the original six-word limit.

The future native descriptor is one 320-byte export record in a 352-byte
`.hia.abi` section: `HIALNK01`, version 1, kind 2, arity 1, `u64` parameter
and result, zero effects, and zero imported call sites. This remains an
expectation until the exact original scalar compiler is run and its complete
object is verified. No compiler, profile, allowlist, prelink gate, or lock was
changed by this delivery.

The pinned compiler lock remains
`compatibility/hia-link-scalar-toolchain-lock.json`, Git blob
`2dc048e20e4c208c0eccb1bf280792bbc342ef08`, with compiler SHA256
`399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936`.
The saved original lowering and wrapper sources are explanatory inputs and
were not executed.

## Conditional source relation

Each mask contains exactly three bits. Its eight possible projections
exhaust the relevant values for every one of the 2^64 input words. Exactly
one projection equals the expected pattern. The other 61 bits do not reach
the comparison.

The matched branch returns the typed constant one, and the other branch
returns zero. The two branches are disjoint, exhaustive, and terminating.
This gives the pinned Linux numeric relation conditional on the stated HIA
bitwise, equality, branch, constant, and return semantics. The two proof JSON
files retain the complete eight-row projections, instruction counts, exact
source and ABI hashes, premises, and limits. They are not a proof of an
unobserved compiler or emitted machine bytes.

The source author is `tools/author_linux_vm_mapping_class.py`. It describes a
deterministic reproduction of both sources, both ABIs, both conditional
proofs, this document, and the input manifest. Its future check mode compares
complete bytes and rereads all input identities. The author has not run in
this offline delivery, so neither reproduction success nor Python syntax
admission is claimed here.

## Relationship to MM accounting

The existing `linux_may_expand_vm` component accepts a supplied
`is_data_mapping` boolean. The new data predicate implements the missing
flag-to-boolean numeric relation for a future caller. The existing 64-byte
record, its ABI, all default routes, and current brk/mmap providers are
unchanged. A caller still must obtain the correct current VMA flags under the
proper lifetime and locking rules.

The pinned
[vm_stat_account implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c)
updates total_vm and then chooses exec, otherwise stack, otherwise data.
Its stack predicate also considers `VM_SHADOW_STACK`. In x86 builds that
enable `CONFIG_X86_USER_SHADOW_STACK`, that flag uses bit 37; when disabled,
`VM_SHADOW_STACK` is zero. These two classifiers do not inspect that bit,
but a complete accounting transition must preserve it and the branch
priority. A true data predicate by itself therefore does not certify that
the accounting code reaches the data branch.

No `vm_stat_account` transition is implemented in this batch. Its future
numeric snapshot must first fix the actual shadow-stack configuration.
For LP64 unsigned counters and a signed-long page delta, Linux's usual
arithmetic conversions imply addition modulo 2^64, including negative
deltas represented by their two's-complement bits; adding saturation or
underflow refusals would change the relation. Such a serialized numeric
transition would still not supply Linux's live WRITE_ONCE operation,
authoritative VMA events, initialization, commit/rollback behavior, MM guard,
or authentic task/MM identity.

## Retained evidence

`validation/linux-vm-mapping-class-source-8180/input-manifest.json`
binds 17 complete original files by repository, commit, original path,
retained path, byte count, SHA256, and Git blob identity. Original notices
remain in the retained input bytes. The input snapshot contains the exact
Linux definitions, configuration alternatives, scalar lock, existing HIA
examples, and original lowering/wrapper source.

The separate static source receipt records the actual text and integer
checks and explicitly records zero author, model, compiler, linker, native,
library, and guest execution. Later execution or compiler evidence, if
authorized and produced, must be separately attributed to its exact source
and tool bytes.
