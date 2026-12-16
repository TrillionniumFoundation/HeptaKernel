# Static machine relation for the original mmap-hint object

## Current verified-source continuation

The three-profile core `7e98daf8b3cde83c59f76d150f78b10fac9058ff` and fixed entry `88407ae1f62af54ca5cbe095e62ff2891ee11b64` have a new actual static `PASS`. The complete 151,473-byte report has SHA256 `06ef48b70ee79e9512218270cd7f82c8bc0d198d0b7ae6f64a6c2a998a9b60ca` and Git blob `1f60aa03adbe357f56e520749d5888f69a6e93cb`. It is retained at `validation/linux-scalar-machine-verified-loading-8180/mmap/report.json`.

The result still covers 586 bytes, 100 instructions and three paths with lengths 49, 85 and 71 modeled steps in report order. The component depth remains 968 bytes, or 976 bytes including the incoming return word. Complete `object_binding`, `original_complete_text_hex`, `instruction_decoding` and `relation` sections equal the earlier shared-core report `58f6be082873e5228ce6a27051a9fc352382adab`, including all path and memory journals.

The new receipt binds CI run `49773193128`, source commit `dcd136b4b1cfef7d89c0909468bcae7c98613dd1`, and a fresh independent local compile receipt. All five original source pins, both locks, all four compiler generations and the original object remain unchanged. The same original CI ZIP SHA256 `efe495d12afb35cfd40b96e9e69b16365e9c7fda4cb86a6c8ab666bb4dd50794` is retained; all 51 selected native-component members compare byte for byte.

Final identity readback covers 111 files. The fixed loader uses the exact immutable SHA256-verified Python analysis buffer, with no core bytecode-cache lookup. One Python analysis-source compilation is explicitly separate from zero HIA compiler, native linker, subject-entry, subject-library and guest invocations. See [the loading boundary](linux-scalar-machine-loading.md) and [the third-profile relation](linux-brk-preflight-machine-relation.md).

## Historical two-profile checkpoint and common relation

The following retained measurements and core identities describe the earlier `d38b5a5f9c24a3bc6a74c713fa716032a25682d2` checkpoint. They remain historical evidence and are not rewritten as results of the new loader.

The fixed entry `tools/check_linux_mmap_hint_machine.py` uses `tools/hia_linux_scalar_machine.py` to establish a **conditional, mechanically checked symbolic relation for one exact original object**. The retained invocation covers every byte and instruction of its public wrapper and private implementation. All three ordinary-return paths match the frozen two-scalar formula.

This is a finite symbolic derivation under explicit x86-64, SysV and stack premises. The Python implementation and its narrow instruction model are trusted; they have not been verified in a proof assistant. The checker does not load a subject native library, execute a subject entry, compile, link or modify an object.

## Exact subject and retained evidence

The CI artifact and the existing independent local compile receipt contain the same 1,696-byte `original.o`. Each independently retains two original compilation stdout streams equal to that object. Those compilations preceded this static task; this task invokes no compiler.

| Bound item | Bytes | SHA256 |
| --- | ---: | --- |
| Original object | 1,696 | `d9b192f77e61e49e33350f7d5a913a7738033534ba4ee18c3b56eded4102df97` |
| Complete original `.text` | 586 | `478b0ab5c7aa80bbf3fa3b59420bd8ec9270047b856a1ff83cbbf5a7f5ce34f0` |
| Original `.hia.abi` | 352 | `593a822ed70afbc295e2bed6a8211f39c4e026fd720e8e0f63ff0b7558f7f3ea` |
| Frozen HIA source | 939 | `2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf` |
| Shared analysis core | 47,021 | `401f60218252fd71cfde3da06423a968f5dde8439d136bfa9baf74e67b1ad913` |
| Fixed mmap entry | 612 | `f3d00d72b9d60546a4e3af54c42a4aca236bf4c4c5630df6f6b43bf72275897c` |
| Actual symbolic report | 148,179 | `214c5394774a7f8d0fbcb961a39991620252672a14c4b46b3162a55e2eb38f11` |

The retained report `scalar-machine-mmap-shared-01/report.json` has schema `heptakernel.linux-mmap-hint-machine-relation.v1` and status `PASS`. It covers **100 instructions and all 586 text bytes**: 87 private instructions and 13 public wrapper instructions. The three traces contain 49, 71 and 85 modeled instruction steps. These are static path lengths, not observed native calls or returns.

Each receipt's complete 50-file artifact inventory is rehashed, including its frozen source inputs, compiler generations, compilation streams and analysis artifacts. The five original author/source/ABI/source-relation/documentation identities are fixed by the profile. The scalar compiler lock and all four compiler generations retain the prior data-checker's exact requirements.

This run also exercises the optional CI archive binding. The original archive is 14,378,932 bytes, SHA256 `efe495d12afb35cfd40b96e9e69b16365e9c7fda4cb86a6c8ab666bb4dd50794`. Its 51 members under `build/linux-mmap-hint-native/` total 17,474,260 uncompressed bytes and compare byte for byte with the verified CI input tree, including its report. Duplicate member names, unsafe component paths, symlinks, encrypted members, unexpected member sets, excessive component size or unequal bytes fail. The checker reads this archive in memory and extracts or executes nothing.

Final readback covers 111 input, analysis-source, tool and saved inspection-output files. Every saved stdout/stderr is compared with its captured bytes and included in final identity readback. The final JSON is also reread byte for byte before success; failed output verification returns `FAIL` and attempts to remove the unverified report, reporting any cleanup failure explicitly.

## Frozen Linux value relation

The original ABI and source-level relation are in `compatibility/linux-mmap-hint-abi.json` and `compatibility/linux-mmap-hint-static-proof.json`. The Linux basis is `mm/mmap.c::round_hint_to_min` at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, scoped to x86-64 LP64 and 4 KiB pages.[1]

For all pairs of unsigned 64-bit inputs:

```text
M    = 2^64
MASK = 0xfffffffffffff000
H    = hint & MASK
N    = (H != 0)
B    = unsigned(H < mmap_min_addr)
A    = ((mmap_min_addr + 4095) mod M) & MASK

result = A if N && B else H
```

The hint is floored before its zero test. Original hints from zero through 4095 therefore take the zero branch. The minimum comparison is strict and unsigned; equality leaves the floored hint unchanged. PAGE_ALIGN's addition wraps before masking, including at the highest minimum values. No saturation, overflow refusal, canonical-input condition or alignment premise on the supplied minimum is introduced.

Its Linux use remains a future **non-fixed mmap stage**, after the caller has handled fixed-flag rules, including MAP_FIXED_NOREPLACE normalization. This relation supplies no flags handling, authenticated minimum owner, free-area search, security hook, address-space validation, VMA, page table or physical mapping. The two scalar inputs are not dereferenced.

## Wrapper and exact instructions

The public export `native_linux_round_hint_to_min` starts at text offset `0x20f` and spans 59 bytes. Its 527-byte private implementation precedes it. Exact ELF and HIALNK01 metadata bind one export, arity two, two `u64` arguments, a `u64` result, no effects, no imports and no external relocations.

Let `S` be RSP at public entry. The SysV wrapper receives `hint` in RDI and `mmap_min_addr` in RSI.[2] Their eight-byte words are stored at `S-104` and `S-88`. The private vector pointer is `S-104`; its distinct result pointer is `S-72`. Unused slot bytes may initially be arbitrary.

The direct relative CALL at `0x23c` targets private offset zero and saves the continuation for `0x241`. The checker follows all private instructions, verifies the owned return address and restored caller frame, and follows the full eight-byte result reload at `0x241` through public LEAVE/RET.

| Offsets | Original instructions | Checked meaning |
| --- | --- | --- |
| `0x32`, `0x51` | MOVABS page mask; AND RAX,RCX | Full-width `H = hint & MASK` |
| `0x7a`, `0x7d`, `0x80` | CMP; SETNE AL; MOVZX EAX,AL | `N = (H != 0)`, after masking |
| `0x91`, `0x94` | TEST; JE | First split into `N` and `!N` |
| `0x122`, `0x125`, `0x128` | CMP; SETB AL; MOVZX EAX,AL | Strict unsigned `H < mmap_min_addr` |
| `0x139`, `0x13c` | TEST; JE | Second split, only after `N` |
| `0x1bf` | ADD RAX,RCX | Wrapping `mmap_min_addr + 4095` |
| `0x1d7` | AND RAX,RCX | Page mask applied after the wrapping sum |
| `0x1ef` or `0x206` | Eight-byte result store | Full-width `A` or `H` |
| `0x241` | Eight-byte load into RAX | Full 64-bit public result |

Only two encodings were added to the reviewed subset: `48 21 c8` implements 64-bit AND of RAX and RCX as an `and64` expression; `0f 95 c0` implements SETNE AL from the supported preceding CMP's exact operands as a `neq64` predicate.

SETNE and SETB change AL alone. The model retains a partial-low-byte value until MOVZX EAX,AL explicitly zero-extends it and clears RAX's upper 32 bits.[3] ADD and AND flags are conservatively forgotten; any later flag use without a supported CMP/TEST definition is rejected.

The remaining forms retain their prior semantics: exact-width stack access, register moves, LEA, MOVABS, arithmetic, branches, owned saved-RBP/return words, direct CALL and LEAVE/RET. Unsupported encodings, unresolved addresses or flags, repeated instruction visits, unexpected calls, unknown returns and incomplete coverage fail.

## Exhaustive path relation

| Guard | Full RAX expression | Static steps |
| --- | --- | ---: |
| `!N` | `H`, zero under this guard | 49 |
| `N && !B` | `H` | 71 |
| `N && B` | `A` | 85 |

The checker compares exact expression trees and guards, without concrete scalar sampling or an SMT oracle. It need not simplify the first expression to literal zero: the guard is exactly the negation of `H != 0`, and the frozen source formula returns `H` there.

These cases form a complete Boolean partition. Their instruction union must cover all 100 decoded boundaries and all 586 original bytes. The graph contains one internal call site, two conditional sites, no external calls and no loops. Both the wrapper and private implementation are included.

The read-only `objdump` audit independently compares byte spans and boundaries with the decoder. It does not independently prove the symbolic rules; the report records `independent_machine_semantics_validation: false`.

## Stack, probe and control-word premises

| Event | RSP |
| --- | --- |
| Public entry | `S` |
| Public PUSH RBP | `S-8` |
| Public 96-byte allocation | `S-104` |
| Internal CALL return word | `S-112` |
| Private PUSH RBP | `S-120` |
| Private 848-byte allocation | `S-968` |
| Completed public RET | `S+8` |

Every ordinary modeled memory operation is an aligned eight-byte access inside the active allocated local stack. Ordinary writes cannot overwrite a live saved-RBP or return word. Public return preserves the caller's original return word and restores RBX, RBP and R12–R15.

At `0x0b`, the private code reads the word at the deepest RSP. The model introduces an arbitrary initial-stack symbol for this exact probe. The value is overwritten before influencing a guard or return; exact expression comparison confirms that the initial symbol is absent from both. Later scratch stores may reuse that word, and the full memory journal follows those writes. No other uninitialized ordinary read is admitted.

The component reaches **968 bytes below public entry RSP**. Including the eight-byte incoming caller return word gives **976 bytes** of addressed footprint. These figures exclude outer caller debt, exception/interrupt/signal frames and architectural entry/return machinery. They are not a boot-stack or syscall-stack capacity proof, and no stack budget is relaxed.

The conditional statement requires ordinary x86-64 long mode, normal flat addressing, DF clear, TF clear, and CET/IBT/shadow-stack enforcement disabled. It also requires:

- `S mod 16 = 8`, `S >= 968` and `S+8 <= UINT64_MAX`.
- Every addressed code/stack location is canonical and pointer arithmetic does not wrap.
- `[S-968,S)` is exclusively available readable/writable stack; `[S,S+8)` contains a readable valid caller continuation.
- Initial local stack bytes and callee-saved register values may be arbitrary.
- If executed later, loaded code equals the complete original text, remains immutable and does not overlap the stack.
- No synchronous fault, debug trap, interrupt, signal, DMA or concurrent mutation interferes with ordinary return.

These are code and stack premises. They do not constrain the two scalar values to canonical addresses or assert an actual mapping.

## Shared core and retained data relation

One shared core serves two fixed small entries. Each profile fixes the source/object hashes, export metadata, formula, instruction count, branch/call offsets and stack depth. There are no caller-supplied formulas, semantic callbacks or execution hooks.

Relative to the reviewed standalone data checker, 17 functions have unchanged ASTs: identity/hash helpers, tagged-value rendering, stack addressing, ordinary memory operations, owned control-word handling, disassembly audit and instruction formatting. Other functions are parameterized by a closed profile or extended with AND/SETNE. The CALL check additionally fixes the call-site offset.

Both entries retain the same two-independent-receipt requirement. Every receipt must retain two original compilation stdout streams equal to the pinned object, complete inventories and frozen source identities, and exact compiler generations. Complete text/metadata, all symbolic paths, control-word and stack rules, and input/output readback conditions remain mandatory.

The entry scripts refuse an existing shared-core bytecode cache and disable new cache writes. The core checks the exact fixed entry template and records both source identities. This makes the new shared source an explicit input; Python and its standard library remain in the trusted base.

The fresh shared-core data report has SHA256 `f56e46b25236aa14b3d8971c8cd31357c5119807efbea99f74491acd5085301b`. Its entire object binding, original text, decoded-instruction list and **full symbolic relation, including every path and memory journal**, are exactly equal to the standalone result. The original implementation and evidence remain preserved in commit `6c9a646e84ea4c1dfdc83e5392e9eaff110edc23`; this refactor is a separate attributed increment.

The trusted base includes the Python implementation, narrow decoder and symbolic rules, Python runtime/standard library, ordinary x86/SysV semantics and file-reading/hashing environment. Executable tool hashes are bound, but this is not a verified operating system, proof-assistant-verified checker or full transitive attestation of interpreter/tool dependencies. Authentication of the original GitHub workflow and artifact download is separate from the retained-content validation performed here.

## Static reproduction

Use both retained compile trees, the original CI archive and a fresh output directory:

```sh
python3 -I tools/check_linux_mmap_hint_machine.py \
  --ci-report /path/to/extracted-ci/build/linux-mmap-hint-native/report.json \
  --local-report /path/to/independent-local-mmap-build/report.json \
  --ci-archive /path/to/linux_mmap_compile_49773193128.zip \
  --objdump /usr/bin/objdump \
  --output /path/to/fresh-mmap-machine-relation
```

Each input tree must retain its complete artifact inventory. A supplied archive is read and matched against the CI tree; the checker extracts nothing. Existing output directories and overlap with input trees are refused. Its two bounded subprocesses are `objdump --version` and read-only `objdump -drw -Mintel --section=.text`, using an empty PATH.

The report records zero subject entries, subject-library loads, native-prelink entries, compiler invocations, linker invocations and guest executions. Runtime activation, observed native semantics, physical-effect qualification, full-runtime stack qualification and full Linux acceptance remain false.

## References

[1] [Pinned Linux mm/mmap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c), `round_hint_to_min` and its non-fixed caller stage. The frozen source ABI/proof records the complete LP64 and 4 KiB scope.

[2] [System V AMD64 ABI, version 1.0](https://raw.githubusercontent.com/wiki/hjl-tools/x86-psabi/x86-64-psABI-1.0.pdf), section 3.2.

[3] [Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2B, revision 088](https://cdrdv2-public.intel.com/858447/253667-088-sdm-vol-2b.pdf), MOVZX; [Volume 1](https://cdrdv2-public.intel.com/812382/253665-sdm-vol-1.pdf), long-mode registers and conditional instruction overview. These specifications inform the trusted finite model; the checker is not a verified implementation of the manuals.
