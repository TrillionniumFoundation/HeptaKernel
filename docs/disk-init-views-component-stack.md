# Conditional static stack bounds for two original views objects

The fixed checker in `tools/check_disk_init_views_component_stack.py` has completed two actual static checks. It binds each original object to retained CI and independent local compilation receipts, decodes the complete original text, and applies the unchanged allocation/RSP rules from the existing boot-stack Analyzer. It invokes no subject entry, subject native library, compiler, linker or guest.

## Measured results

| Component | Text bytes | Instructions | Functions including wrapper | Direct CALL sites | Unexecuted UD2 boundaries | Depth below public-entry RSP | Including incoming CALL word |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ELF accounting | 24,676 | 3,889 | 11 | 57 | 29 | 11,400 | 11,408 |
| RLIMIT_DATA snapshot | 7,089 | 1,095 | 5 | 33 | 4 | 4,440 | 4,448 |

These are static graph counts and conditional allocation bounds. They are not observed native calls, observed returns, input-value proofs or execution traces.

The unchanged policy requires three times the component plus its incoming CALL word, followed by a 4,096-byte reserve:

| Component | Required standalone capacity | Margin against 65,536-byte boot capacity | Margin against 262,144-byte syscall capacity |
| --- | ---: | ---: | ---: |
| ELF accounting | 38,320 | 27,216 | 223,824 |
| RLIMIT_DATA snapshot | 17,440 | 48,096 | 244,704 |

Both comparisons are component-only. If `D` is an actual caller's already-live debt and `B` is the component bound, a composed peak includes `D + 8 + B`. The enclosing runtime must analyze its actual entire call chain and apply its policy. These margins do not supply that caller proof. No capacity or margin policy is relaxed.

## Exact subjects and reports

| Component | Original object bytes | Original object SHA256 | Complete text SHA256 |
| --- | ---: | --- | --- |
| ELF accounting | 25,784 | `6fba4cb1ed5bdc1512d736d2be8d05ba961c91b5041e8922f4abb12a0e2ba689` | `2939e1222a6c3a65aabd0ed4d60c1a21c6ac7f001464beef7dce7bfefc099d20` |
| RLIMIT_DATA snapshot | 8,208 | `b5a87d8edd7b5e3bdecbcf4f912d4d829b1cabbc95f3efa9bdda19a2d50f1f45` | `2a53c9764f6124ca307d3781704a1910d47cbe5b9f12c8d1c3817456b587d43b` |

Both are canonical ELF64 x86-64 ET_REL objects with one public wrapper, no imports and no external relocations. Their complete 352-byte HIALVW01 records fix result type 3 (`u32`), effects 14 (read/write/trap), contract 1, symbol index 2 and zero external metadata call sites. ELF accounting has readbuf/mutbuf parameters (`[6,7]`, four machine words); snapshot has readbuf/readbuf/mutbuf (`[6,6,7]`, six words). This stack check does not prove data-value semantics.

| Component | Raw report bytes | SHA256 | Git blob |
| --- | ---: | --- | --- |
| ELF accounting | 187,566 | `09c4bf56f24b6b4a0d4f6624ccb4552c33303e958a7a19047909edc6993babef` | `f840e5aab888a9f4304d314e0af061b4c57c933a` |
| RLIMIT_DATA snapshot | 113,030 | `8c22afd4c69763adfac41077ea3dca061700515d9f59991bb3d8504c8cd77fd1` | `d650ea6b93b43766af99015f670cd46a9f2af3eb` |

The [evidence directory](../validation/views-component-stack-8180/README.md) retains those complete reports, every decoded instruction, full objdump output, diagnostics and version streams. The ELF run rereads 161 bound files and the snapshot run rereads 159. Saved outputs must match captured bytes and final identities. The final report is reread byte for byte before success; failed verification returns failure and removes the unverified report when possible.

## Unchanged Analyzer and verified loading

The complete original `tools/check_disk_init_boot_stack.py` is pinned by blob `21dc285a6edaff200e0207a59ad6c95a097646c6`, SHA256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`. The existing policy is pinned by blob `69d99ca24efd3b8eae23675a713657bfe5342869`.

The checker validates the complete source bytes and parses that same immutable buffer. It selects these original definitions without modification:

`ProofError`, `require`, `Instruction`, `direct_target`, `push_pop_register`, `immediate`, `_frame_access`, `Analyzer`.

It also selects `ENTER_TAIL`, `CONDITIONAL`, `ORDINARY`, `READ_ONLY`, `SP_NAMES`, `BP_NAMES`, `R12_NAMES`, `REG64`, and the original `from __future__ import annotations` directive. Each of the 17 nodes has its source lines and unchanged AST hash recorded. Their complete selected AST SHA256 is:

```text
86f4c3578d3b6619009999899fb2de5fa032e09a8b37dd69957a2efa24b511c4
```

A symbol-table walk records every referenced global and rejects unresolved dependencies. The actual external closure is standard-library `re`/`dataclass` and builtins `ValueError`, `any`, `bytes`, `dict`, `frozenset`, `int`, `len`, `property`, `set`. A temporary dedicated Python namespace supports the original dataclass annotations and is removed after loading.

The original nodes are compiled as Python analysis code, checked unchanged afterwards, and their complete source is reread. The runtime module and builder dependencies are never imported. There is no cache lookup for the selected analysis-source program. One executable Python analysis-AST compilation is recorded separately from zero HIA/native compiler or subject invocations. Python, its standard library and the original Analyzer remain trusted; they are not formally verified here.

## Boundaries and call composition

Fixed function starts come from every actual direct CALL target and the original public ELF symbol. The checker partitions the complete text at those addresses. Instructions must remain inside one partition, ordinary branches within one function, and calls must target fixed private starts. The unchanged Analyzer then validates canonical frame entries. Prologue-pattern guessing does not establish the boundaries.

Source names annotate this numeric graph. Their frozen order and complete per-caller/per-callee call multiplicities must match the retained source graph. ELF accounting has 56 source-local sites plus the wrapper CALL; snapshot has 32 plus its wrapper CALL. Analysis follows the private machine instructions.

Each function records all fixed allocation chunks and stack-probe reads. The checker rejects stack-pointer mutation outside the prologue; the original Analyzer verifies path-sensitive debt, explicit frame accesses, call alignment, balanced LEAVE/RET and exact debt merges. Loops may merge only with the same stack state; value-dependent termination is not proved. Recursion, indirect calls, cross-function branches and unsupported effects fail.

Every call retains this equation:

```text
call_bound = caller_debt + 8 + child_bound
function_bound = max(own_frame_peak, every call_bound)
```

The eight bytes are that call's return address. The public-entry bound excludes the incoming caller word, so exactly one additional eight-byte word is added for the standalone comparison.

### ELF accounting frames

| Function / public wrapper | Original text start | Own frame, including saved RBP | Transitive bound |
| --- | ---: | ---: | ---: |
| native_disk_init_elf_accounting, private | 0 | 1,080 | 11,288 |
| elf_accounting_header_profile | 1,368 | 840 | 3,128 |
| elf_accounting_publish | 1,914 | 1,368 | 3,656 |
| elf_accounting_admit | 3,800 | 7,912 | 10,200 |
| read16 | 19,345 | 776 | 776 |
| read32 | 19,656 | 744 | 1,528 |
| read64 | 20,007 | 744 | 2,280 |
| layout_policy | 20,358 | 1,752 | 2,792 |
| layout_read | 22,779 | 1,032 | 1,032 |
| elf_accounting_store64 | 23,744 | 968 | 968 |
| native_disk_init_elf_accounting, public wrapper | 24,595 | 104 | 11,400 |

The longest chain is wrapper → private export → admission → read64 → read32 → read16. Six local frames plus five internal return words total 11,400 bytes. Admission's 7,904-byte allocation is split into 4,096 and 3,808-byte chunks, each with a probe read; its saved RBP adds eight bytes.

### RLIMIT_DATA snapshot frames

| Function / public wrapper | Original text start | Own frame, including saved RBP | Transitive bound |
| --- | ---: | ---: | ---: |
| native_disk_init_data_rlimit_snapshot, private | 0 | 1,864 | 4,312 |
| data_rlimit_valid_brk_state | 3,527 | 1,432 | 2,440 |
| data_rlimit_read_word | 5,253 | 1,000 | 1,000 |
| data_rlimit_write_word | 6,137 | 968 | 968 |
| native_disk_init_data_rlimit_snapshot, public wrapper | 6,988 | 120 | 4,440 |

The longest chain is wrapper → private snapshot → brk-state validator → word reader. Four local frames plus three internal return words total 4,440 bytes.

## Trap and memory premises

All 29 ELF and four snapshot UD2 sites remain explicit, unexecuted terminal boundaries with original bytes, offsets and function ownership. The bound stops before exception entry. Trap delivery/recovery, nested faults, interrupts, signals and architectural return frames are not included.

The Analyzer checks explicit stack-relative accesses and allocation geometry. Indirect borrowed-root accesses remain governed by the original HIA view/loan contracts. Preconditions include valid stable roots, required writable disjointness, no root alias with stack/control words, exclusively owned accessible stack, immutable code, supported x86-64/SysV entry and no asynchronous/concurrent mutation. Public-entry RSP is eight modulo sixteen; the component stack and incoming return word must have canonical nonwrapping addresses.

These results do not establish arbitrary memory safety, source-to-machine output values, process/MM ownership, concurrent snapshot safety, physical publication, full runtime capacity or full Linux acceptance. No runtime route is activated.

## Fixed CI provenance gate

Both components require a retained CI build report, a distinct independent local build report and the exact retained CI `compile-ci.v1` receipt. Each build receipt retains two empty-PATH compiler stdout streams equal to the original object. Complete source/compiler/artifact inventories and all four pinned compiler generations are rehashed.

The CI receipt is pinned by full byte count, SHA256, Git blob, schema and source commit:

| Component | Retained CI run | Source commit | Exact CI receipt blob |
| --- | --- | --- | --- |
| ELF accounting | 49777488635 | `6b9906981fa80ff82287fc8769d16dbf447d8fcb` | `ac55dad962fd116492de21be94535702055923d2` |
| RLIMIT_DATA snapshot | 49788236988 | `ebf9bf0a3431333cbfba2c152fd531e37b3d6a0e` | `0d0f6ce7edb0d0a5de8e01c3909450fafea2203c` |

The gate checks PASS, clean source tree, complete inventory, exact compilation count and zero subject/guest execution. The CI receipt's build-report bytes/SHA/Git must equal the actual raw report. Source/compiler/artifact counts and complete metadata/text bindings must agree. Its original object and statically linked analysis-ELF identities must equal retained bytes. Identical CI/local report bytes are refused.

The retained ZIPs and workflow logs were independently verified when recovered. This checker binds those exact retained CI receipts; it does not contact or independently attest the GitHub service.

Earlier static reports before this CI gate remain preserved as blobs `c40df33243512c280dd7ba2929a7822fb46a5ac5` and `1e33b080fa8dc0ccb7e90e685bb32e1c64c6fcbf`. Their complete object binding, original text, stack graph and Analyzer-loading sections compare equal to the final reports; new provenance fields retain their own source attribution.

A first metadata-only authoring check refused a scalar-style tail requirement. Both original borrowed-view records have `(2,0,1)` tail words: symbol, external call count and contract. The gate was corrected to require exactly contract 1. Original objects and metadata hashes did not change. That failed attempt did not reach objdump, Analyzer loading or any subject entry.

Independent review read the final checker, source pins, full raw reports, decoded bytes, every CALL equation and exact AST subset without running checker, Analyzer, objdump or subject. The metadata and CI attribution findings above were closed; the final source and reports passed that read-only review.

## Static invocation

```sh
python3 -I tools/check_disk_init_views_component_stack.py \
  --component disk-init-elf-accounting \
  --ci-report /path/to/retained-ci/build/disk-init-elf-accounting-native/report.json \
  --ci-attestation /path/to/retained-ci/build/disk-init-elf-accounting-ci/report.json \
  --local-report /path/to/independent-local/report.json \
  --output /path/to/fresh-static-stack-output
```

For snapshot, select `disk-init-data-rlimit-snapshot` and its matching receipts. Defaults select the pinned original Analyzer/policy at their repository paths and `/usr/bin/objdump`; explicit paths must retain the same fixed source identities. Output must be fresh and disjoint from input trees.

Each successful invocation starts two bounded read-only objdump processes and runs the selected Python analysis rules. It performs zero subject entries, subject native-library loads, HIA compiler/native linker invocations and guest runs.
