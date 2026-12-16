# Static machine relation for the original mlock-future object

This checker is specific to the original released-scalar object for
`native_linux_mlock_future_ok`. It reads retained files, decodes bytes, and
symbolically propagates words and stack ownership. It does not execute the
object, load a subject library, compile HIA, link, enter a native prelink gate,
run a guest, or activate the helper in HeptaKernel.

The independently reviewed frozen checker has now completed one pure-static
analysis and emitted PASS. Its source remains blob
`a634eb26c4b98ce843abb27fe981e114832ea454`; the shared core remains unchanged.
The full raw report is 308013 bytes, SHA256
`9327bab8b47f1dbabd1b15a4deed6448ca98321ee7425d668a37ca99703b5a0a`, Git blob
`c1d8fc5a8924cd6fe44bfad3fbd0087303e08915`. It was saved without JSON-number
reserialization and read back from GitHub byte for byte.

The successful relation covers five ordinary return partitions, whose static
instruction counts are 64, 96, 124, 164 and 164. It reread 112 recorded
input/tool/output identities unchanged and bound all 51 selected CI archive
members. The two earlier build receipts record actual original compilation
and static linking; this analysis itself made zero compiler, linker, subject,
native-library, prelink or guest invocations. Its only subprocesses inspected
the fixed objdump version and original instruction bytes.

The separate independent read-only review is blob
`2e2540dee56436ef0950085152656d662cd00704`. The resumed-input identity readback
is blob `ea61b0298aab556797c88897a6c88136f55bfce4`. The final evidence manifest
binds these records, the raw report, all four raw disassembly streams, and the
unchanged checker and core.

## Fixed inputs and independent provenance

The source component is the five-file version included in commit
`5498375da09c73e02b05763a8b3d3854b6f63912`. Its HIA source is 1860 bytes,
SHA256 `52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809`.

The exact object is 2144 bytes, SHA256
`5ecad57efa7d635fec1e5b4830420c86a9babcc4302a820619ae012da45fc07e`.
The complete text is 1035 bytes, SHA256
`627240f21ace9a05bdbc7495a97addff235562d6cd3036e33f26395cb65e0a8a`.
The complete 352-byte HIALNK01 section is also pinned. It declares five u64
parameters, a u64 result, effect mask 8, one export, no imports, and no external
relocations. The effect remains `trap`; proving its fixed guards excludes the
two trap edges in this model does not rewrite the original ABI.

The checker pins distinct complete raw local and CI build reports, rather than
treating two different directory names as independent provenance. The CI final
receipt is pinned as well and must bind the exact build receipt and source
commit. The retained official run is 49789504048, job 153393151069. This run
identity comes from the parent's frozen GitHub audit; the checker makes no live
GitHub query.

Each original build report binds 13 source inputs, 26 compiler inputs and
50 saved artifacts. Every named artifact is read and hashed. All four original
compiler generations, both original compile streams, full source identities,
ABI and proof identities, directory member sets, and final input/tool bytes are
rechecked. The optional archive input must have SHA256
`13a61c8c986778ea7a58c43fa69c908fb6ff0e44c1aa7bd925bcf69a4f1d3b8d`;
all 51 selected component members must equal the retained tree. This does not
claim semantic qualification of other members elsewhere in the ZIP.

## Reuse without changing prior models

`tools/hia_linux_scalar_machine.py` remains the exact existing blob
`7e98daf8b3cde83c59f76d150f78b10fac9058ff`, SHA256
`a9325953ea558519cabf0bbeaca87fa2fbc097cd9c75fcf850642dbb9dd6a8e2`.

The new standalone checker verifies the raw core bytes and executes that same
immutable Python source buffer to define its helpers. It does not use a project
module import or cached bytecode, mutate the shared module, replace its globals,
or change its data/mmap/brk profiles. Nineteen existing pure helpers are reused
for file identities, archive byte comparison, symbolic stack/control-word
ownership, and read-only disassembly auditing. These helpers make no compiler or subject invocation.

The new local decoder and symbolic function add only the observed encodings:

| Encoding | Operation | Admitted semantic rule |
|---|---|---|
| `0f 96 c0` | SETBE AL | CF or ZF from the preceding unsigned CMP |
| `0f 94 c0` | SETE AL | ZF from the preceding CMP |
| `48 83 e0 01` | AND RAX, 1 | Preserve an already proven full-width 0/1 Boolean |
| `48 83 f9 40` | CMP RCX, 64 | Compare the full unsigned 64-bit operands |
| `72 02` | JB +2 | Take the edge only after propagated operands equal 12 and 64 |
| `48 d3 e8` | SHR RAX, CL | Logical right shift, with propagated full RCX equal to 12 |
| `0f 0b` | UD2 | A reached trap fails the ordinary-path relation |

The prior AND-register rule is specialized when both operands are already
complete Boolean words: their bitwise AND is conjunction. AND-immediate and
arithmetic/shift flags are forgotten after their result is recorded. The shift's
OF is undefined for count 12 and is not consumed. Any later unsupported flag
use fails.

The architecture basis is Intel SDM revision 088, June 2025:
[Volume 2A](https://cdrdv2-public.intel.com/858446/253666-088-sdm-vol-2a.pdf)
for CMP, JB and AND, and
[Volume 2B](https://cdrdv2-public.intel.com/858447/253667-088-sdm-vol-2b.pdf)
for SETcc, SHR and UD2. In 64-bit mode the shift masks CL to six bits;
the propagated count is exactly 12, so this masking preserves 12. These
explicit instruction rules are part of the trusted model. Objdump independently
checks byte spans and instruction boundaries only; it is not used to certify
the semantic rules.

## Relation and exhaustive path partition

Let the five u64 inputs in SysV order RDI, RSI, RDX, RCX, R8 be
`locked, capable, bytes, locked_vm_pages, soft_bytes`. Define:

- `V = (locked <= 1) && (capable <= 1)`.
- `U = (locked == 0)`.
- `C = (capable == 1)`.
- `P = ((bytes >> 12) + locked_vm_pages) mod 2^64`.
- `L = soft_bytes >> 12`.
- `W = P <= L`.

The independent expected formula admits exactly these five partitions:

| Input partition | Full RAX result |
|---|---:|
| not V | 0 |
| V and U | 1 |
| V and not U and C | 1 |
| V and not U and not C and W | 1 |
| V and not U and not C and not W | 0 |

This is successive Boolean bisection on V, U, C and W, which covers every input
and has no overlapping leaves. The instruction decoder does not emit this
partition table. The symbolic engine obtains path predicates from propagated
CMP/SETcc/TEST branches and compares the resulting expressions with the
separately stated formula. This is a conditional finite symbolic check using
trusted Python rules, not a proof assistant result or a full formal CPU proof.

The relation retains unsigned wrapping addition, shifts bytes before adding
pages, and has no infinity shortcut or page-rounding substitution. Invalid
fact encodings return zero. Canonical encodings do not authenticate the
capability or VM_LOCKED fact.

## Reachability and complete byte accounting

The exact disassembly has 177 instructions covering 1035 bytes. The retained
PASS report establishes the following disjoint classification:

- 175 ordinary reachable instructions cover 1031 bytes across five return paths.
- Two UD2 instructions cover four bytes and are proven unreachable.
- Their disjoint union is every decoded instruction and every text byte.

The trap positions are 0x2e6 and 0x31e. Each has only its preceding JB fallthrough
as a static incoming edge. The JB instructions at 0x2e4 and 0x31c consume flags
from `CMP RCX,64` at 0x2e0 and 0x318, respectively. The engine propagated full
RCX equal to 12 at both compares. Unsigned 12 < 64 establishes CF=1, so each JB
takes its shift edge. A hardcoded expectation of count 12 alone is insufficient;
each visited guard has its own live operand witness. Any alternate incoming
edge, missing witness, reached UD2, undecoded byte, or other unvisited
instruction fails.

The check does not label all 177 instructions reachable. Its report exposes
reachable, proven-unreachable, and total-accounted counts separately. The
derived public-entry stack depth is 1272 bytes below incoming RSP, plus the
eight-byte incoming return word, for 1280 bytes. The analysis verified this
depth, the one internal CALL/RET, saved control words, all callee-saved registers,
full RAX return, and the original incoming return address. The outer caller's
stack use remains outside this measured component boundary.

The compiler's initial stack probe reads arbitrary old stack data. The model
keeps that read as an unknown symbolic word; exact return-expression identity
must establish that it has no effect on any returned value or path condition.
The probe is not silently initialized to zero.

## Invocation and evidence boundary

The completed run placed this checker beside the unchanged pinned shared core
and supplied the original retained build receipts. Its command, with workspace
paths shortened for readability, was:

```sh
python3 -I -S -B tools/check_linux_mlock_future_machine.py \
  --ci-report retained-ci/mlock_new/build/linux-mlock-future-native/report.json \
  --local-report local-rechecks/linux_mlock_future-compile-v1/report.json \
  --ci-archive retained-ci/mlock_compile_49789504048.zip \
  --output results/linux-mlock-future-machine-01
```

The fixed final CI receipt is read from the sibling
`linux-mlock-future-ci/report.json`. The output directory was fresh and
disjoint from all input trees. Any later rerun requires a different fresh output
directory; the completed `linux-mlock-future-machine-01` evidence stays intact. The read-only objdump tool is also pinned to the
observed binary bytes; an arbitrary executable path is not admitted.

The retained PASS receipt is limited to this original object under explicit
ordinary-mode, stack, code-address, and no-interference assumptions. It cannot
close process/MM ownership, synchronization, live resource-limit custody,
actual VM_LOCKED/capability authentication, check_brk_limits, page population,
the external caller's stack, architectural syscall return, syscall 12, or the
full Linux rewrite. A failed analysis or failed final byte readback must not
leave an unverified PASS receipt.
