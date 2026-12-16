# Static machine relation for the original RLIMIT_DATA object

## Current verified-source continuation

The three-profile core `7e98daf8b3cde83c59f76d150f78b10fac9058ff` and fixed entry `6030f2d872b285bd5421eedf646c2ec96575b148` have a new actual static `PASS`. The complete 162,444-byte report has SHA256 `e65187cb6a9eda03e18a3d564d3ee625a360d986137fd30ae114bbd1cd89bbda` and Git blob `2fb197e929c99f538490e0c7d8d139a0925afd31`. It is retained at `validation/linux-scalar-machine-verified-loading-8180/data/report.json`.

The result still covers 602 bytes, 104 instructions and three paths of 53, 95 and 95 modeled steps. Its component stack depth remains 1,048 bytes, or 1,056 bytes including the incoming return word. Complete `object_binding`, `original_complete_text_hex`, `instruction_decoding` and `relation` sections equal the earlier shared-core report `338f9ff05b8714198b817513ee8c38f81781378f`, including all path and memory journals.

This new receipt uses shared-data CI run `49773192304`, source commit `dcd136b4b1cfef7d89c0909468bcae7c98613dd1`, and a fresh independent local compile receipt. The earlier source commit is not silently relabeled: all five frozen source pins, both locks, all four compiler generations and the exact original object were checked unchanged before this analysis. The original CI ZIP SHA256 is `d140f8d02507cb469f9cf3d5f0a0b3d6ee1faeec2e73b56611d87d1be215261d`; its 51 selected native-component members match the retained CI tree.

Final identity readback covers 111 files. The fixed loader reads, hashes and directly compiles/executes the same immutable Python analysis-source bytes; it does not perform a core bytecode-cache lookup. The report records one Python analysis-source compilation and zero HIA compiler, native linker, subject-entry, subject-library or guest invocations. See [the loading boundary](linux-scalar-machine-loading.md) and [the third-profile relation](linux-brk-preflight-machine-relation.md).

## Historical checkpoints and common relation

This document preserves the standalone result published in commit `6c9a646e84ea4c1dfdc83e5392e9eaff110edc23`. Its original checker and report identities remain historical evidence. The historical two-profile entry delegates to the shared core described under “Shared-core continuation” below; that continuation has its own measured receipt.

The checker in `tools/check_linux_data_rlimit_machine.py` establishes a **conditional, mechanically checked symbolic relation for one exact original object**. It decodes the object's complete 602-byte text, follows its public wrapper and private implementation, and compares every resulting symbolic return with the frozen five-scalar formula. It does not load the object, execute a subject entry, invoke a compiler or linker, or alter the object.

This is an executable check relative to an explicit, narrow x86-64 model. The Python checker and that model are part of the trusted base; neither has been verified in a proof assistant. The word “proof” below refers to the finite symbolic derivation and its stated premises, not a formally verified implementation of all x86 semantics.

## Exact subject and measured result

Both independently retained compile receipts contain the same 1,712-byte `original.o`. The checker rehashes their complete artifact inventories, including the frozen source, ABI, source-level relation, author, original documentation, compiler lock, four compiler generations, and original compilation streams. It then checks their original objects for byte equality.

| Bound item | Bytes | SHA256 |
| --- | ---: | --- |
| Original object | 1,712 | `5b9937ad57aa999d222c16eaa8e17d08c7c95c61824e4fe8843551bb11d67539` |
| Complete original `.text` | 602 | `6fa6816a3c69abcfbc80af94d31b506bd5117973e82c36f1f74c666e2771f572` |
| Original `.hia.abi` | 352 | `a18da0a87c694c7bea734ab60fe485a5d428dbd0e6de23ee879a744eeb57046e` |
| Frozen HIA source | 1,020 | `e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8` |
| Checker used for the retained result | 38,083 | `dc9eba7725f2d605393a0788728ecf56c7b55bd0dda23087abb49fdf95f055ac` |
| Retained symbolic report | 156,593 | `eee357dc33c3c97db18b7568bd0c5dc1c6574d45e0c616ea373fd8002711bfac` |

The retained check returned `PASS`, covered all **104 instructions and 602 text bytes**, and produced exactly **three symbolic return paths**. These paths contain 53, 95 and 95 modeled instruction steps respectively. Those counts describe static paths, not observed native calls or observed native returns.

The checker identifies and rereads 107 input, tool and generated inspection-output files. All four saved `objdump` stdout/stderr files are compared byte for byte with their captured streams and are included in the final identity readback. The final JSON report is also reread byte for byte before a successful result is emitted. A report-write or readback failure returns `FAIL` and attempts to remove the unverified report from that invocation's fresh output directory; any cleanup failure is reported explicitly.

The earlier draft report in `data-rlimit-machine-01` predates this output-readback closure. The retained result described here is `data-rlimit-machine-02`.

## Formula and source boundary

The original source relation is pinned to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `include/linux/mm.h::check_data_rlimit`, under the x86-64 LP64 profile described by `compatibility/linux-data-rlimit-static-proof.json`.[1]

Let all five arguments be unsigned 64-bit values, and let `M = 2^64`:

- `F = (rlim < M-1)`, using unsigned comparison.
- `U = (((new_brk-start_brk) mod M) + ((end_data-start_data) mod M)) mod M`.
- `G = (U > rlim)`, using unsigned comparison.
- The result is `0xffffffffffffffe4` when `F && G`, and zero otherwise.

The nonzero result is the numeric conversion of the original C `int` value `-ENOSPC = -28` to the chosen `u64` result. The HIA export deliberately returns a full 64-bit value. It is not an assertion that the Linux C helper's `int` return-register ABI is identical to this export.

The source formula already permits unsigned subtraction and addition to wrap. The machine relation neither introduces a saturation rule nor rejects underflow or overflow.

## Public wrapper and private argument transport

The public symbol is `native_linux_check_data_rlimit`, located at text offset `0x201`, with 89 bytes of public wrapper code. The preceding 513 bytes are its private implementation. The ELF symbol and the exact `HIALNK01` metadata record bind one export, five scalar arguments, a `u64` result, no effects, no imports and no external relocations.

The wrapper uses the ordinary System V AMD64 integer argument registers.[2] Let `S` denote RSP at public entry:

| Scalar | Public register | Private vector word |
| --- | --- | --- |
| `rlim` | RDI | `[S-152]` |
| `new_brk` | RSI | `[S-136]` |
| `start_brk` | RDX | `[S-120]` |
| `end_data` | RCX | `[S-104]` |
| `start_data` | R8 | `[S-88]` |

Each used word is eight bytes wide; the compiler's vector slots are spaced 16 bytes apart. No assumption is made about unused slot bytes. Before the internal call, the wrapper sets RDI to the vector at `S-152` and RSI to the distinct eight-byte result slot at `S-72`. At `0x24c`, the direct relative CALL targets private offset zero and pushes the return address for `0x251`.

The checker does not replace the private call with an assumed function summary. It follows every private instruction on each path. At return it verifies the owned internal return word, restored RBP, restored caller RSP and continuation offset. The instruction at `0x251` then loads the full eight-byte result into RAX before the public LEAVE/RET.

## Instruction relation and path partition

The decoder reads the original text bytes directly. Its supported forms are limited to the exact register, stack, arithmetic and control-flow encodings needed by this object. An unsupported encoding, unresolved address, unsupported flag dependency, repeated instruction on one path, unexpected call, unknown return or incomplete text coverage fails the check.

| Text offsets | Actual role | Symbolic rule checked |
| --- | --- | --- |
| `0x7b`, `0x7e`, `0x81` | CMP / SETB AL / MOVZX EAX,AL | Unsigned `rlim < UINT64_MAX`; full-width Boolean after zero extension |
| `0x92`, `0x95` | TEST RAX,RAX / JE | Fork into `F` and `!F` |
| `0x13f`, `0x157` | SUB RAX,RCX | Two independent modulo-`2^64` differences |
| `0x16f` | ADD RAX,RCX | Modulo-`2^64` sum `U` |
| `0x187`, `0x18a`, `0x18d` | CMP / SETA AL / MOVZX EAX,AL | Unsigned strict `U > rlim` |
| `0x19e`, `0x1a1` | TEST RAX,RAX / JE | Fork the finite-limit branch into `G` and `!G` |
| `0x1b1`, `0x1d0` | MOVABS / eight-byte result store | Full `0xffffffffffffffe4` |
| `0x1d9`, `0x1f8` | MOVABS / eight-byte result store | Full zero |
| `0x251` | Eight-byte result reload | Identical full-width RAX result at public return |

SETcc writes AL alone. The symbolic machine preserves that distinction with a partial-low-byte value until MOVZX EAX,AL. The latter zero-extends AL into EAX and, under the admitted long-mode instruction semantics, clears RAX's upper 32 bits.[3] No earlier partial-register value is silently treated as a full Boolean.

Arithmetic operations build explicit `add64` and `sub64` expression nodes. CMP records its exact operands; SETB and SETA consume that CMP state with unsigned predicates. The arithmetic flags from other operations are conservatively discarded. Any subsequent supported branch that requires an unresolved flag is rejected.

The final path set must be exactly:

| Path guard | Full RAX expression | Static instruction steps |
| --- | --- | ---: |
| `!F` | `u64(0)` | 53 |
| `F && !G` | `u64(0)` | 95 |
| `F && G` | `u64(0xffffffffffffffe4)` | 95 |

The checker compares the derived expression trees and guards with these exact frozen expressions. These three Boolean cases form an exhaustive partition. There is no random input sampling, concrete scalar test suite, SMT invocation or unproved path-pruning heuristic.

All 104 decoded instructions must occur in the union of the three traces; their spans must cover all 602 bytes. The read-only `objdump` audit independently checks the instruction boundaries and raw byte spans. It does **not** independently validate the symbolic machine semantics; the report records `independent_machine_semantics_validation: false`.

## Stack, probe and control-word obligations

The symbolic stack is addressed relative to public entry RSP. Local stack words begin as arbitrary values rather than implicit zeroes. The checker marks saved frame pointers and return addresses as owned control words and refuses ordinary writes to them.

| Event | RSP relative to public entry |
| --- | ---: |
| Public entry | `S` |
| Public PUSH RBP | `S-8` |
| Public 144-byte allocation | `S-152` |
| Internal CALL return word | `S-160` |
| Private PUSH RBP | `S-168` |
| Private 880-byte allocation | `S-1048` |
| Completed public RET | `S+8` |

The private instruction at `0x0b` reads eight bytes from `[RSP]` at the deepest stack point. This is a real memory-read premise, even though its loaded value is subsequently overwritten. The checker introduces one arbitrary initial-stack symbol for that exact probe, requires the same probe on every path, and verifies that no initial-stack symbol appears in any return expression or branch guard. Every other ordinary read must have a traced initialized value.

Every modeled ordinary memory operation is an aligned eight-byte access inside the currently allocated local stack. The internal call receives only proven local stack pointers. The input scalars are never dereferenced. The full public return restores RBX, RBP and R12–R15, preserves the original caller return word and leaves RSP at `S+8`.

The maximum depth below public entry is **1,048 bytes**. Including the eight-byte incoming caller return word, the addressed footprint is **1,056 bytes**. This is a component geometry result, not a boot-stack or syscall-stack capacity proof. It excludes the outer caller's live frame, interrupts, exceptions, signal frames and architectural entry/return machinery. No existing stack budget or policy is changed.

## Preconditions and trusted base

The conditional statement requires all of the following:

- Ordinary x86-64 long-mode semantics for the supported instructions, flat normal addressing, DF clear, TF clear, and CET/IBT/shadow-stack enforcement disabled.
- Public entry RSP `S` has `S mod 16 = 8`; `S >= 1048`; `S+8 <= UINT64_MAX`; every addressed stack and code location is canonical and pointer arithmetic does not wrap.
- `[S-1048,S)` is exclusively available readable/writable stack storage. `[S,S+8)` holds a readable valid caller return address. Initial local stack contents and initial callee-saved register values may be arbitrary.
- The five full-width scalar values are supplied in the stated SysV registers.
- If the component is ever executed, its loaded text equals every bound original text byte, is immutable during that execution and does not overlap the stack.
- No synchronous fault, debug trap, asynchronous interrupt, signal, DMA activity or concurrent mutation interferes with the modeled ordinary return.

The trusted base includes this Python implementation, its finite decoder and symbolic rules, the Python runtime and standard library, the ordinary x86/SysV specifications, and the file-reading/hashing environment. The checker binds the Python executable and `objdump` executable used for the retained run; it does not claim a verified operating system or a complete transitive attestation of those executables' dynamic dependencies.

Receipt content is rehashed and checked for internal consistency. Authentication of the original CI run and artifact download is a separate provenance step performed when retaining the inputs; this checker does not contact GitHub or authenticate remote workflow execution.

## Reproducing only the static check

Use the two retained compile output directories and a new, nonoverlapping output directory:

```sh
python3 tools/check_linux_data_rlimit_machine.py \
  --ci-report /path/to/retained-ci/build/linux-data-rlimit-native/report.json \
  --local-report /path/to/independent-local-build/report.json \
  --objdump /usr/bin/objdump \
  --output /path/to/fresh-static-relation-output
```

The CLI requires the two original compile receipts, exact source identities, exact object identity and complete retained inventories. It refuses an existing output directory or overlap with either input tree. It runs `objdump --version` and `objdump -drw -Mintel --section=.text` with an empty PATH and a bounded timeout; those commands inspect files and do not execute the subject.

The report contains the original complete text hex, decoded instruction rows, disassembly audit, all path conditions, symbolic return expressions, full memory-access journals, internal call records, stack geometry and exact file identities. A successful invocation records:

- `subject_entries_executed = 0`
- `native_libraries_loaded = 0`
- `native_prelink_entries_executed = 0`
- `compiler_invocations = 0`
- `linker_invocations = 0`
- `guest_executions = 0`
- `runtime_activation = false`
- `formally_verified_checker_or_full_x86_model = false`

This evidence closes a machine-byte relation for the supplied scalar primitive under the stated model. Process resource-limit ownership, locking, task state, RLIMIT_DATA policy integration, physical heap effects, full caller-stack qualification and full Linux acceptance remain separate obligations.

## Shared-core continuation

The current `tools/check_linux_data_rlimit_machine.py` is a fixed 614-byte entry into `tools/hia_linux_scalar_machine.py`. The shared core also handles the separately pinned mmap-hint object. It contains exactly two fixed profiles with their formulas and byte identities; users cannot provide a formula, opcode rule, semantic callback or evaluation hook.

The core used for the continuation is 47,021 bytes, SHA256 `401f60218252fd71cfde3da06423a968f5dde8439d136bfa9baf74e67b1ad913`, Git blob `d38b5a5f9c24a3bc6a74c713fa716032a25682d2`. The data entry is SHA256 `39f66ed892d1e64e6177276b071ab8404a7e392885281f0fd65a24e2ea05d16e`, Git blob `9b39660282b76e25eed18502b12e975bf9aec067`.

The fresh shared-core data report is 157,276 bytes, SHA256 `f56e46b25236aa14b3d8971c8cd31357c5119807efbea99f74491acd5085301b`. Its `object_binding`, `original_complete_text_hex`, `instruction_decoding` and **complete `relation` object, including every path and memory journal**, compare exactly equal to the retained standalone report. The added core-source identity increases this invocation's final input/tool/output readback from 107 to 108 files. All original two-receipt, source, compiler-generation, object, metadata, control-flow, flag, memory, stack, coverage and output-readback conditions remain in force.

Seventeen utility, memory, control-word and inspection functions have unchanged ASTs relative to the reviewed standalone. The only added machine encodings are the mmap object's 64-bit AND and SETNE AL; the fixed data object uses neither. The direct CALL check additionally binds the call-site offset to its fixed profile.

Both small entries refuse an existing bytecode cache for the shared core and disable new cache writes before importing it. The core checks the exact fixed entry template and binds both source identities. The interpreter and standard library remain in the explicit trusted base.

Use `python3 -I` with the existing CLI for the current shared entry. Checking the historical standalone itself requires its historical checkout. Neither invocation calls a subject entry, invokes a compiler or linker, runs a guest, or loads a subject native library. These are separately attributed static receipts for the same exact original object.

## References

[1] Pinned Linux source: [check_data_rlimit in include/linux/mm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h). The frozen source-level ABI and proof also bind the LP64 type, RLIM_INFINITY and ENOSPC definitions.

[2] [System V AMD64 ABI, version 1.0](https://raw.githubusercontent.com/wiki/hjl-tools/x86-psabi/x86-64-psABI-1.0.pdf), section 3.2: register assignments, preserved registers and stack alignment.

[3] [Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2B, revision 088](https://cdrdv2-public.intel.com/858447/253667-088-sdm-vol-2b.pdf), MOVZX and instruction semantics; [Volume 1](https://cdrdv2-public.intel.com/812382/253665-sdm-vol-1.pdf) for the long-mode register model and conditional instruction overview. These specifications inform the explicitly trusted finite model; the checker is not a verified implementation of the manuals.
