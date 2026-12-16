# Conditional stack bounds for the three-entry MM-policy lifecycle

`tools/check_mm_policy_lifetime_stack.py` inspects one exact original,
three-export lifecycle object. It uses the unchanged boot stack Analyzer and
the original capacity rule, then evaluates each public entry independently.
This is static allocation analysis. It performs no HIA compilation, native
linking, subject call, native library loading, prelink entry or guest execution.

The retained local and CI objects are identical: 38,768 bytes, SHA-256
`1b9e57355b8c27de086a94d6b796aca5a32fd0957c0884896acafd79020ddc55`.
The analysis does not modify that object or any existing checker.

## Observed result

The first complete analysis passed. The bounds below include the external
CALL's eight-byte return address. Each column describes one entry; the entries
are not simultaneous stack users and their budgets must not be added together.

| Public entry | Bound inside wrapper, bytes | Including incoming CALL, bytes | `3 × inclusive bound + 4096`, bytes | Reachable machine functions | Reachable instructions | Direct CALL sites |
|---|---:|---:|---:|---:|---:|---:|
| `native_task_mm_policy_init` | 8,184 | 8,192 | 28,672 | 15 | 3,474 | 74 |
| `native_task_mm_policy_replace` | 9,640 | 9,648 | 33,040 | 18 | 5,058 | 131 |
| `native_task_mm_policy_invalidate` | 9,240 | 9,248 | 31,840 | 15 | 3,559 | 78 |

The reachable source-function counts are 14, 17 and 14 respectively; each entry
also has its own SysV wrapper. Their reachable text extents total 22,116,
32,366 and 22,632 bytes respectively. These overlapping sets are reported
separately. Their union covers all 23 machine functions, all 5,770 instructions
and all 36,914 original text bytes. There is no remaining unreferenced function
in this object.

All 145 source-local calls match the actual machine call targets in the same
order within each source function. Each of the three appended wrappers has one
direct call to its corresponding source export, giving exactly 148 machine
CALL sites. This correspondence binds call targets and their order; it does not
prove argument values, return values or a general source-to-machine relation.

The 14 explicit UD2 sites are all accounted for. Static reachability explores
both sides of supported conditional branches; it does not assert that every
instruction or trap can occur on a concrete valid-input execution.

### Longest call chains

The init bound follows its wrapper, the init source function, the payload
format validator, the observation validator, the brk-state validator, the
offset-aware reader and the original brk word reader.

Replace and invalidate each add the live-record validator between their source
entry and the payload format validator. The replace entry has the larger
caller frame, so it has the largest conditional bound of the three entries.
The report records all function starts, frame allocations, probe reads, return
sites and each `caller debt + 8 + child bound` equation, rather than recording
only these longest chains.

## Fixed original object and metadata

The unsplit HIA source is 45,999 bytes, SHA-256
`9d28b7565d246945355a14868d102bd81ca817feb31fd1511843ad0be40a0739`,
Git blob `3dbe4f55c5d70bc014ba256d9266e6fd17defb9b`. It has 20 functions and
three declared exports. The compile-only adapter is the unchanged
`e1320072b51667dbbee48cbcbb632533986a2cfb` source. No single-export source
substitutes are compiled or analyzed.

The stack checker independently reconstructs the whole canonical ET_REL
envelope: the complete ELF header, all eight section headers, section and
symbol strings, padding, five symbols and all 992 bytes of HIALVW01 metadata.
The metadata has a 32-byte header and three ordered 320-byte export records.
All records return u32, have effects mask 14 and view contract 1. Imports,
external relocations and metadata external-call counts are zero. Local source
calls remain a separate count of 145.

| Entry | Symbol index | Text offset | Wrapper bytes | Metadata offset | Logical parameter IDs | Machine argument words |
|---|---:|---:|---:|---:|---|---:|
| init | 2 | 36,651 | 81 | 32 | `[6,7]` | 4 |
| replace | 3 | 36,732 | 101 | 352 | `[6,6,7]` | 6 |
| invalidate | 4 | 36,833 | 81 | 672 | `[6,7]` | 4 |

The private entry offsets are 0, 2,020 and 4,937. The three wrapper spans are
consecutive and end at the end of the complete text section. The original text
SHA-256 is
`bcdfa57f9ae14b6633fbb7394a87cf00b6156527b9ff7a24ccb2988c254f3687`;
the metadata SHA-256 is
`c7ba18cba98b630cf1dadb35e3ef3ac5c27157e55fd72a262310f435d570185c`.

## Analysis procedure and evidence closure

The implementation loads the exact verified Python bytes of
`check_disk_init_views_component_stack.py`, Git blob
`6e9e75f1a4e3293e481e36c28636c350fd8a39bc`. Its original Analyzer loader selects
an unchanged, closure-complete AST subset from `check_disk_init_boot_stack.py`,
Git blob `21dc285a6edaff200e0207a59ad6c95a097646c6`. The full boot-stack module
and its runtime builder are not imported. No project bytecode cache supplies
either analysis source. This Python source loading is distinct from executing
HIA or native subject bytes.

The read-only objdump binary is fixed by byte identity. The checker runs only
its version query and disassembly command. It verifies every decoded byte and
instruction boundary against the original text and checks direct control
targets from their machine encodings. Recorded objdump ordinary mnemonics and
operands remain a trusted input to the narrow Analyzer; this is not an
independent complete x86 decoder or CPU proof.

Each public wrapper receives a fresh Analyzer instance. The source call graph
and object call graph must produce the same per-entry transitive closure. The
checker requires full local CFG coverage within that closure and the expected
CALL sites. Shared functions must receive identical bounds in the independent
entry analyses. Only then are their coverage sets combined to check the entire
object. The old single-entry payload checker and its separately analyzed
formatter are unchanged and provide no execution credit to this component.

The retained local compile report is Git blob
`0e5a44137e26635d7c9a90079496e2717bfdb961`. The checker reads its complete
79-artifact directory, its 25 source snapshots, all 43 compiler-directory
snapshots, all three tool snapshots and every original command stream. Four
compiler generations remain byte-identical to the locked 810,457-byte views
compiler, SHA-256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The two retained empty-PATH compiler stdout streams must each equal the whole
original object. These are existing compilation records; this checker does
not repeat their commands.

The retained CI ZIP is 14,981,361 bytes with SHA-256
`710e61b0c9fe4310e421e37a68d67471294c6d9b6910ec13721234e1ee72cdb8`.
It contains 2,652 members. The checker hashes the complete ZIP and verifies
81 selected members: the complete 79-artifact lifecycle build directory, its
original build report and its original CI receipt. Their pinned report blobs
are `c21a6530b8f4c4266442fbfc619d8ae713398087` and
`cdcbeeb7d862f8611a8b3b1a008a74f7fcabefbb`. The receipt records source commit
`8771a7a47eb671643df4e5fc942f5c2f2db99771` and the same original object. The
other ZIP members do not receive semantic qualification from this analysis.
The checker makes no new GitHub service query and triggers no CI run.

At completion, 92 physical input, tool and saved-output files are reread
unchanged. The local retained directory and the generated output file set are
also checked again. The final report is written and compared byte-for-byte;
failure removes any unverified report before returning failure.

The actual first report is 388,128 bytes, SHA-256
`002098a70edd573f06d6ad58eebbd8b234cfbd47d94fb2869b0172d5c76626a8`,
Git blob `b7c6f8dbaf02edb3f64392df2bbc9d7557fb60dc`. The report schema is
`heptakernel.task-mm-policy-lifetime-component-stack.v1`.

## Policy and scope

The original policy blob is
`69d99ca24efd3b8eae23675a713657bfe5342869`: three times the incoming-CALL-inclusive
bound plus 4,096 bytes. The three required standalone capacities are below the
65,536-byte boot reference and 262,144-byte syscall reference. These comparisons
do not establish a complete boot or syscall stack budget. They exclude the
real enclosing caller's live debt, architectural entry and return frames,
exception entry, IRQs, signals and concurrent execution.

The bound is conditional on immutable original text, supported SysV entry,
incoming RSP equal to 8 modulo 16, a valid return address and sufficient
canonical nonwrapping exclusive stack storage. The ordinary view preconditions
also apply: complete stable roots, immutable read roots and a mutable root
disjoint from the inputs. Fixed stack probe reads are recorded; unknown initial
stack contents are not treated as proven values. The analysis stops at ordinary
RET or explicit UD2. It proves neither loop termination nor memory-value safety.

The component remains an inactive, trusted-caller, **live-child ledger** metadata
protocol. It does not authenticate current task/MM ownership or capability,
install a process resource policy, provide lifetime synchronization, or bind the
default PID 1 / PPID 0 path. The original ledger admission is unchanged. Source
model evidence, native compilation evidence and this conditional allocation
analysis each retain their own scope; none is an actual lifecycle producer or
runtime activation receipt.

All report counters for compiler, linker, subject, native library, prelink,
privileged and guest execution are zero. Full runtime stack qualification is
false, and full Linux acceptance remains `HOLD`.

## Reproduce the static inspection

Use the exact retained local build directory and exact CI ZIP above. The output
directory must be fresh and separate from the evidence and analysis inputs.

```sh
python3 -I -S -B tools/check_mm_policy_lifetime_stack.py \
  --compile-report /absolute/retained-local/report.json \
  --ci-archive /absolute/mm-policy-lifetime-ci-49916548732.zip \
  --output /absolute/fresh-static-stack-output
```

The repository supplies the frozen legacy utility source, original Analyzer and
policy. Optional path arguments select copies of those exact bytes; they cannot
change their accepted identities. The objdump argument likewise accepts only
the recorded binary identity. The checker has no compiler or linker argument,
subject loader or native invocation path.
