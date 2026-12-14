# Normal selector-clear TLS SET observation

## Authored scope

This fixture is authored for the original `native_x86_tls_set_commit` object under the isolated kernel-TLS contract 8. Qualification remains pending until its new producer, component builder and both guest runs pass. Earlier base-only terminal results are separate evidence.

Only ordinary successful boot and normal returns are tested. One BSP runs at CPL0 with IF=DF=0, fully allocated roots, legal zero or data selectors and canonical FS/user-GS/kernel-GS bases. No altered HIA instructions, exception probes, invalid memory, protected pages, arbitrary selector values or host-privileged subjects are executed.

## Producer and original object

First run [the isolated producer qualification](native-hia-kernel-tls-qualification.md), which requires four identical native compilers, predecessor object preservation and the ordinary typed ABI. Then invoke:

```text
python3 -B tests/x86_tls_set_commit_build_support.py \
  --compiler-report <producer-output>/report.json \
  --output <new-component-output>

python3 -B tests/test_x86_tls_set_commit_normal.py \
  --native-report <new-component-output>/report.json \
  --qemu <pinned-qemu-invoker> \
  --qemu-binary <pinned-qemu-ELF> \
  --output <new-normal-output>
```

The component compiles the exact source twice and requires identical contract-8 objects. The normal driver performs no additional HIA compilation. It copies the measured original object unchanged and links it once into the GNU observer. Its digest comes from the verified new component report; the older base-only object hash is not a substitute.

QEMU is fixed at 10.0.13, SHA256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`. PC and Q35 each use qemu64, TCG, one CPU, 64 MiB and no network device.

## Independent hardware oracle

GNU assembly establishes long mode, identity maps the allocated fixture region, and installs legal data selector 0x10 and 64-bit code selector 0x18. Nonzero bases lie in three separate allocated 4 KiB arenas; active kernel GS and inactive user GS differ.

The observer independently samples FS_BASE/MSR 0xc0000100, inactive user GS/MSR 0xc0000102, active kernel GS/MSR 0xc0000101 and both visible selectors before and after each HIA call. It also samples RFLAGS, CS, RSP and all six SysV callee-saved registers. IF/DF must stay clear and CPL zero; arithmetic flags may change.

Successful SET_FS clears FS to zero, writes the desired FS base and preserves GS state. Successful SET_GS clears GS to zero through the original paired-SWAPGS lowering, writes inactive user GS and preserves FS state. Both must preserve the active kernel-GS base. The selected and unselected selectors may independently be 0 or legal 0x10; a nonzero unselected selector must survive unchanged.

## Same-allocation sequence

Each board runs eight configurations, each with these sixteen steps on the same expected and receipt allocations:

| Steps | Input | Expected normal return |
|---|---|---|
| 0–1 | SET A, then repeat A | Apply twice |
| 2 | Unsupported GET option | -95 |
| 3–6 | One stale expected word at a time | -116 |
| 7 | Desired equals the exclusive limit | -1 |
| 8–11 | Declared lengths 31/33 or 127/129 | -22 |
| 12 | Legal selected selector 0x10, SET A | Clear and apply |
| 13–14 | Restore legal baseline, SET B twice | Apply twice |
| 15 | Both lengths zero on allocated roots | -22 |

The expected snapshot comes from GNU reads at each call. Stale cases alter only ordinary expected data. Step 12 is a successful clear, whereas the older base-only terminal refused it.

The designed two-board inventory is 256 entries: 80 applied, 176 refusals. Applied entries include 40 SET_FS, 40 SET_GS, 64 selected-zero and 16 selected-data16 calls, plus 40 calls preserving an unselected data16 selector. The chosen data yield 44 base changes, 36 same-value applications and 32 repeated applications on the same allocation. Refusals comprise 80 shape, 64 stale, 16 limit and 16 option returns. Final counts are derived from actual captures; these are authored expectations, not observed qualification.

## Surviving APPLIED receipts

Receipt bytes are seeded once per configuration. Every refusal follows an applied call and must retain the complete previous APPLIED receipt, including its zero stored status. Authorization uses the current full-u64 result: any nonzero result rejects the receipt regardless of an old phase. The number of nonzero returns authorized by the oracle must be zero.

For success, the oracle builds all 128 receipt bytes from the actual before state, requested option/base and required after state, including selected selector zero and preserved active kernel GS. It compares the complete result. Final phase is not treated as atomic publication, exception recovery or a task-cache update.

## Complete allocated buffers and capture

The expected allocation is 32 guard + 64 payload + 32 guard bytes, with public extent 32. The receipt allocation is 32 guard + 160 payload + 32 guard bytes, with public extent 128. Short, long and zero declared lengths always use these complete allocated backing objects.

The 104-byte header declares the format and original text length. Each 1,040-byte record contains call identity/arguments, configuration, both hardware states, both callee-saved states and complete before/after copies of both allocations. Across the designed 256 entries this compares 114,688 allocated payload bytes, 65,536 guard bytes and 512 hardware states. Complete loaded HIA text is also copied before/after each board and must remain equal to the original object.

## Full image and fixed synchronous stack

ELF64 and converted ELF32 images must have identical load bytes, allocated sections, symbols and complete `.hia.ktls` metadata. Each contains the complete original HIA text. A direct REL32 call targets the exact original export; its preceding 30 bytes transport all six ABI words, and the following instruction stores full RAX.

All root allocations, page tables, arenas, records, text copies and the 65,536-byte stack are bounded and disjoint. Writable objects must belong to writable load segments. Fixed GDT and configuration bytes are checked.

The independent TLS stack checker analyzes the complete original subject and every reachable GNU helper. With measured subject bound C:

```text
maximum = main return 8 + observer frame 40 + subject return 8 + C
required = 3 * maximum + 4096 <= 65536
```

C is remeasured in the full new image and must equal the new component receipt. The old C=5048 is not reused. No indirect call, recursion or unknown stack mutation is admitted, and no fixed budget is enlarged.

## Readback and practical limits

Every command, raw output, object, image, source snapshot, tool identity and artifact is retained. `verify(report.json)` replays all observations and static bindings without another boot or subject call.

Source-admitted WRMSR and selector-clear counts derive from exact source and observed normal results; they are not instruction-execution traces. GNU setup operations are distinct from the original HIA subject.

This fixture does not prove NMI/debug/SMI/MCE exclusion, migration exclusion, task identity, epoch freshness, hidden-descriptor equivalence, concurrent receipt publication, interrupted-write recovery, postwrite mismatch recovery, production CPU coverage, complete Linux SET semantics or default syscall 158 integration. The caller must establish CPL0, kernel-GS-active meaning, serialization and asynchronous-entry constraints. The task cache and immutable canonical plan lifecycle remain outside this isolated fixture.
