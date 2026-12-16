# Static machine relation for the original brk preflight object

## Current qualification checkpoint

**PASS for the exact original object under the stated finite model and preconditions.** The actual static invocation covers all 822 text bytes and 139 instructions, follows the six-register public wrapper and private implementation, and produces exactly four matching symbolic return paths. Their modeled step counts are 55, 87, 129 and 129. These are static paths; no subject entry or native return was observed.

The two independent retained compile inputs are the CI artifact from run `49779073281`, source commit `005752efc0d7852be38e81b2ce5db5c955ac35d3`, and the fresh local receipt `linux_brk_preflight-source-loading-recovery-v1/report.json`. Each retains two original compiler stdout streams equal to the exact object. Those compile-only operations were performed independently before this static check. This check invokes no HIA compiler, native linker, subject entry, native subject library or guest.

The complete new report is 220,954 bytes, SHA256 `ffe391f5219840c14ded126f02c5345d9147751e6465ac14526726114c7e1967`, Git blob `286a079754810551273d30b275067358b9498aec`. Its schema is `heptakernel.linux-brk-preflight-machine-relation.v1`. It is retained at `validation/linux-scalar-machine-verified-loading-8180/brk/report.json`, alongside all four captured objdump streams.

The new data and mmap checks also pass. Python equality checks confirm that each old report's complete `object_binding`, `original_complete_text_hex`, `instruction_decoding` and `relation` sections are unchanged under this core. That comparison includes complete path and memory journals, rather than only top-line counts. Historical reports remain attached to their original core and source identities.

## Frozen subject

The unchanged original object is bound independently in the retained CI and fresh local compile receipts. It is not rebuilt, linked, loaded or modified by this static task.

| Bound item | Bytes | SHA256 |
| --- | ---: | --- |
| Original object | 1,928 | `46cc4efd32a54ef3f6f20634e69b56ab64ebf6620854080dd0f374ecfdbfeb22` |
| Complete original `.text` | 822 | `2845da4f461c1d1ad2f47b5efe638100c09e056cea4a9bbb9432b2ba2ec58db7` |
| Original `.hia.abi` | 352 | `9433870ceea5bf1f52b8ac0fd34007537e7b7ee98b5eb1dd75131ed443de8d74` |
| Frozen HIA source | 1,290 | `782457a8fdedeba59842f4e8118f87ef516e0d9e00604af3af4c534517520017` |
| Verified shared core | 51,039 | `a9325953ea558519cabf0bbeaca87fa2fbc097cd9c75fcf850642dbb9dd6a8e2` |
| Fixed brk entry | 851 | `7f1fee2b85e3ae7a393a3a5bf781867221a6589458f0c94fd19f6777ca3a3781` |

The export is `native_linux_brk_preflight`. The observed original text has 139 instruction boundaries: 118 private implementation instructions and 21 public wrapper instructions. Public entry is `0x2d3`; its wrapper spans 99 bytes after the 723-byte private implementation. The completed symbolic receipt requires the union of its four paths to cover these exact instruction spans and all original text bytes.

## Value relation and priority

The frozen ABI and source derivation are in `compatibility/linux-brk-preflight-abi.json` and `compatibility/linux-brk-preflight-static-proof.json`. They follow the ordered early checks in pinned Linux `mm/mmap.c::SYSCALL_DEFINE1(brk)` and `include/linux/mm.h::check_data_rlimit`, commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, with x86-64 LP64 unsigned-long semantics.[1]

All six arguments are full unsigned 64-bit values:

```text
(new_brk, min_brk, start_brk, end_data, start_data, rlim)

M = 2^64
B = unsigned(new_brk < min_brk)
F = unsigned(rlim < M-1)
U = ((new_brk-start_brk) + (end_data-start_data)) mod M
G = unsigned(U > rlim)
```

The fixed expected partition is:

| Guard | Internal full-u64 decision |
| --- | ---: |
| `B` | 0 |
| `!B && !F` | 1 |
| `!B && F && !G` | 1 |
| `!B && F && G` | 0 |

The minimum check has priority. Only its non-refused branch reaches the finite-limit test, and only a finite limit reaches the wrapping arithmetic and strict unsigned greater-than comparison. Equality with a finite limit is admitted. Infinity does not bypass a failing minimum. There is no same-page bypass, shrink bypass, hidden range-order premise, saturation or additional overflow rejection.

The return is an internal decision: zero refuses these early checks, one admits them. It is neither the Linux brk syscall's returned break nor the C helper's errno. The caller still owns preservation/return of the old break on refusal and all later checks.

The profile performs no PAGE_ALIGN. The caller supplies the raw new break, authoritative minimum and consistently acquired process scalars. It also owns CONFIG_COMPAT_BRK/randomization-based minimum selection and the distinction between file-backed `end_data`, ELF memory extent and the address ceiling. No process metadata acquisition, locks, resource-limit permission, VMA check, allocation, locked-memory check or physical publication is supplied by this value primitive.

## Sixth argument and exact wrapper transport

Under SysV AMD64, the six integer arguments arrive in RDI, RSI, RDX, RCX, R8 and R9 respectively.[2] Let `S` be RSP at public entry:

| Argument | Register | Eight-byte private-vector slot |
| --- | --- | --- |
| `new_brk` | RDI | `S-168` |
| `min_brk` | RSI | `S-152` |
| `start_brk` | RDX | `S-136` |
| `end_data` | RCX | `S-120` |
| `start_data` | R8 | `S-104` |
| `rlim` | R9 | `S-88` |

The new supported encoding is exactly `4c 89 c8` at offset `0x310`: a full-width MOV from R9 to RAX. The following eight-byte store at `0x313` saves that value in the sixth vector slot. The private implementation's load at `0x5c` reads `[RDI+0x50]`, the same sixth slot. This is not a stack-passed seventh argument or a truncated 32-bit transport.

The wrapper points RDI at `S-168` and RSI at the separate result slot `S-72`. The CALL at `0x328` targets private offset zero and saves the continuation for `0x32d`. The final eight-byte reload at `0x32d` returns the private decision in full RAX.

The checker initializes six symbolic argument words, validates all six transported vector words before the internal call, and follows the private implementation rather than assuming its summary. The original generic full-register MOV rule supplies the semantics of the new encoding; no new arithmetic or flag rule is introduced.

## Observed decision instructions

| Offsets | Original role |
| --- | --- |
| `0x78`, `0x7b`, `0x7e` | CMP / SETB AL / MOVZX EAX,AL for `new_brk < min_brk` |
| `0x92` | First JE, selecting the minimum-pass branch |
| `0x14d`, `0x150`, `0x153` | CMP / SETB / MOVZX for finite `rlim` |
| `0x167` | Second JE, selecting infinity admission |
| `0x211`, `0x229`, `0x241` | Two wrapping subtractions and one wrapping addition |
| `0x259`, `0x25c`, `0x25f` | CMP / SETA / MOVZX for strict unsigned exceedance |
| `0x273` | Third JE, selecting finite admission |
| `0x283`, `0x2a2` | Full zero and its eight-byte result store |
| `0x2ab`, `0x2ca` | Full one and its eight-byte result store |

The private implementation initially loads all six supplied scalar values. “Minimum first” describes the decision and subsequent data-limit computation order; it does not claim that the already-supplied rlim word is never loaded on a minimum-refusal path.

## Component stack geometry and model boundary

The observed frame arithmetic is:

| Event | RSP |
| --- | --- |
| Public entry | `S` |
| Public saved RBP | `S-8` |
| Public 160-byte allocation | `S-168` |
| Internal CALL return word | `S-176` |
| Private saved RBP | `S-184` |
| Private 992-byte allocation | `S-1176` |
| Expected completed public RET | `S+8` |

The completed symbolic check confirms a component depth of 1,176 bytes and an addressed footprint of 1,184 bytes including the incoming return word. They exclude the outer caller's live frame and all interrupts, exceptions, signals and architectural entry/return machinery.

The probe at `0x0b` reads the deepest active stack word. The existing model introduces an arbitrary initial value for that exact read, tracks subsequent scratch reuse, and requires that no initial-stack value affect the final guards or results. All other reads must have known initialized symbolic values. Live saved-RBP and return words remain protected from ordinary writes.

The relation is conditional on the same explicit finite-model premises as the earlier components: ordinary x86-64 long mode, normal addressing, DF and TF clear, CET/IBT/shadow-stack enforcement disabled; canonical immutable code and accessible exclusive local stack; no pointer wrap, faults, interrupts or concurrent mutation. The new component additionally requires `S mod 16 = 8`, `S >= 1176`, `S+8 <= UINT64_MAX`, local stack `[S-1176,S)` and a valid caller return word in `[S,S+8)`. These are code/stack premises, not restrictions on the six scalar values.

The Python implementation, narrow decoder, symbolic rules, runtime/standard library and ordinary x86/SysV semantics remain trusted. This is not a proof-assistant-verified checker or a complete x86 model. No runtime, physical-memory or full Linux qualification follows from this component alone.

## Minimal shared-core increment

The instruction/model increment retains twenty-four function ASTs before the separately described loader repair. With that repair, twenty-two function ASTs remain unchanged from the qualified two-profile core `d38b5a5f9c24a3bc6a74c713fa716032a25682d2`. The three changes in the instruction/model part are:

- `decode`: adds only the exact `MOV RAX,R9` encoding; every old fixed encoding keeps its original order and the memory-encoding table is identical.
- `expected_relation`: adds the closed six-argument, four-path preflight formula. The old data and mmap formula-branch ASTs remain identical.
- `symbolic_paths`: replaces the literal path count three with the fixed profile's `return_paths`. Existing profiles explicitly retain three; preflight requires four. Restoring literal three makes that function's AST identical to the previous one.

The global argument-register list is extended through R9. Every old profile field is unchanged apart from adding its explicit `return_paths = 3`. All three entry files use the separately reviewed verified-source loader below; their historical versions remain preserved. All identity, receipt, opcode, memory, flag, CALL/RET, coverage and output-readback checks remain active. Unknown profiles and unsupported machine behavior fail.

The two additional changed functions are `wrapper_source` and `main`: all three entries now pin a complete analysis-core SHA256, read its immutable Python source bytes once, verify that digest, and directly compile/execute that exact buffer. The core does not pass through import or bytecode-cache lookup. `main` receives the same bytes, compares them with its source-file readback, and checks the fixed entry template with the actual source digest. The report separately records one Python analysis-source compilation; HIA compiler, native linker, subject-entry and subject-library counters remain zero. No cache fixture or vulnerability reproduction is performed. See [verified analysis loading](linux-scalar-machine-loading.md) for the precise loading boundary.

## Static invocation and evidence custody

With both complete retained receipts present, the fixed entry is:

```sh
python3 -I tools/check_linux_brk_preflight_machine.py \
  --ci-report /path/to/extracted-ci/build/linux-brk-preflight-native/report.json \
  --local-report /path/to/linux_brk_preflight-source-loading-recovery-v1/report.json \
  --ci-archive /path/to/original-brk-preflight-ci.zip \
  --objdump /usr/bin/objdump \
  --output /path/to/fresh-brk-preflight-machine-relation
```

The same invocation rules apply: fresh output, no overlap with input trees, two independent original compile receipts, complete inventories, optional archive-to-CI-tree byte binding, exact fixed source/object identities and final output self-readback. It uses only bounded read-only objdump processes and Python symbolic analysis. It never invokes a subject entry, HIA compiler, native linker, guest or subject native library.

The actual run binds the original CI ZIP SHA256 `a8b14ea1fbf23a4c6c0d8d89c8853307cdc7f86d5853dc95b78d191aef425907`. Its 51 selected members under `build/linux-brk-preflight-native/` compare byte for byte with the retained CI component tree. This is exact custody of the selected component; it does not claim semantic qualification of unrelated archive members.

Final readback covers 111 input, analysis-source, tool and saved inspection-output files. All four saved objdump stdout/stderr files are compared with captured bytes and reread by identity. The final JSON report is read back byte for byte before success. A failed output verification returns failure and attempts to remove the unverified report, reporting any cleanup failure explicitly. Objdump checks raw instruction boundaries and bytes; it is not an independent validation of the symbolic machine semantics.

The current inputs retain the original five source pins and unchanged scalar compiler and Linux-source locks. Their SHA256 identities are respectively `ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb` and `6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27`. All four retained compiler generations have SHA256 `399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936`. Neither inputs nor gates were relaxed to accept the new CI provenance.

## References

[1] Pinned Linux [mm/mmap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c) and [include/linux/mm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h). The frozen source ABI and proof record the exact files, lines and LP64 scope.

[2] [System V AMD64 ABI, version 1.0](https://raw.githubusercontent.com/wiki/hjl-tools/x86-psabi/x86-64-psABI-1.0.pdf), section 3.2.
