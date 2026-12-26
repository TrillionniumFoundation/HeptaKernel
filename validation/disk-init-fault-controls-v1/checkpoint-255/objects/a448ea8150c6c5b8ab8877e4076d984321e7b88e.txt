# Independent first-entry IST1 stack proof

## Native publication in the current default runtime

The v2 proof requires an explicit capture selection. `original-assembly-capture-v1` retains the original 111-byte prefix described below. The current runtime selects `hia-fault-publish-v1`, binding the complete 82-byte caller and original HIA publisher in both final ELF encodings. An earlier capture selection cannot silently accept the native image.

The native prefix retains the 176-byte architectural frame and pushes CR4, CR0, CR3 and CR2 to form `[CR2, CR3, CR0, CR4, frame176]`. Six register words pass the capture208, record256 and runtime512 views. The exact CALL targets `native_disk_init_fault_publish`; `ADD RSP,32` restores the original stop-entry stack without changing the full-width diagnostic in RAX. HIA owns the record copy, control-word publication, phase and diagnostic computation.

The unmodified Analyzer measures the publisher and stop graphs separately. The publisher returns and the temporary control words are released before the stop graph executes. Therefore the whole-stack policy is:

`maximum = max(176 + 32 + 8 + publisher_transitive_bound, 176 + fatal_transitive_bound)`

`required = 3 * maximum + 4096 <= 16384`

The proof records both peaks, the 208-byte caller debt, return address and restored 176-byte debt. The main build and its verifier both require this proof. The native static campaign defines 40 controls, including publisher capacity, exact argument/call/restoration bindings and rejection of the wrong capture selection. The original selection retains its 32 controls. Altered images remain data and are never executed; actual successful counts belong to each run's receipt.

## Original capture and preserved entry contract

This checker adds a separate capacity proof for the fixed 16 KiB fault stack. The existing 64 KiB boot-stack checker and policy remain unchanged. The proof follows the exact loaded fatal-status call graph, including any HIA stop coordinator added later, while retaining the original stop-report terminal as a bound native object.

The checker distinguishes the original direct stop-report envelope from the later HIA stop-start envelope in its report. Each image needs its own fresh proof; success for the original path supplies no result for a changed coordinator.

The original 86-object path passed native build and static qualification in [run 49213736294](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49213736294), job 151399216591, at commit `660bfe4802204c5a51925c9beae6884d68326a2c`. The measured fatal call graph contributes 2608 bytes; with the 176-byte entry debt, the maximum is 2784 bytes. The unchanged policy requires `3 * 2784 + 4096 = 12448` bytes within the reserved 16384, leaving 3936 bytes. All 32 static rejection controls passed. No guest or privileged host execution is credited by this campaign.

The exact structured receipt and complete job log are retained in [the fault-stack evidence receipt](../validation/native-boot-coordination-20261213/86-object-fault-stack.json). The retained artifact is 16719436567, SHA-256 `42540260fbeda94506bf5b708c581c9cd7cb72f3619e84ef9d7eea00ac14afa2`; its full image, report and altered data-only control images are independently reproducible from the pinned sources. The result remains conditional on the entry preconditions below, including the stated FRED/CET configuration.

## Scope and hardware entry

The entry contract requires a first, non-reentrant, nonrecovering exception after successful GDT/IDT/TSS publication and IDT/TR activation. IST1 must already contain the exact 16-byte-aligned fault_top. The current IDT interrupt gates, complete source/object bindings and resident-root ownership must have passed the existing full runtime verifier.

[Intel SDM revision 090, Volume 3A](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf), sections 7.13,7.14.2 and7.14.5, documents the eight-byte frame pushes, saved SS:RSP, stack alignment and IST selection. The proof assumes traditional IDT delivery, with FRED and CET/shadow stacks disabled. It excludes software INT n and external delivery that fail to provide the hardware error word expected by an error-code stub.

The fixed entry arithmetic is:

| Contribution | Bytes |
| --- | ---: |
| SS, RSP, RFLAGS, CS and RIP |40 |
| Hardware error code or synthetic zero |8 |
| Vector number |8 |
| Fifteen saved GPRs |120 |
| Total at fatal_status |176 |

The 176-byte debt is divisible by 16. After exact entry binding, the unchanged Analyzer therefore starts at fatal_status with its aligned-origin boot mode. Its limit is 16384-176. The required capacity is:

`required = 3 * (176 + fatal_transitive_bound) + 4096 <= 16384`

The whole first-entry consumption, including the hardware frame, receives the threefold multiplier. The formula permits at most 3920 additional bytes after fatal_status. The report supplies the measured bound from the actual image; this document does not substitute an estimate.

## Complete entry binding

The checker constructs each of the 256 trap stubs independently of the assembler source. It requires the exact optional zero push, exact vector constant and a direct relative jump to the unique fatal_trap. Constants 0–127 use the signed immediate-byte encoding; 128–255 use an immediate doubleword so their positive vector values are preserved. Short and near jump widths must match the exact GAS layout. The next stub or fatal_trap forms the boundary, leaving no room for extra instructions.

The retained omit-zero set is 8,10,11,12,13,14,17,21,29,30. Binding these bytes does not assign architectural or execution credit to every vector. In particular, platform-specific vectors 29/30 remain unqualified under the Intel model. IRQ 32 installs the original native IRQ entry rather than trap_32. NMI, machine-check, reserved or platform-specific event semantics, software-injected error-code vectors and nested entry remain outside this proof.

The 111-byte fatal_trap prefix is independently reconstructed in full:

- The existing 15-register push order is fixed.
- CLD, the RSP source, fault_record destination,22-word count and REP MOVSQ width are exact.
- CR2, CR3, CR0 and CR4 are captured into record offsets 176,184,192 and200.
- PHASE15 is published at runtime_state+16.
- The vector at record+120 is shifted by32 and ORed with the error word at record+128.
- The prefix must fall through exactly to fatal_status, whose first byte must be CLI.

The captured 176-byte frame fills the record through offset 175. The four additional control-register words extend its written range through 207. Its256-byte resident root must remain disjoint from all four fixed stacks.

## Image, native-code and physical ownership

Both retained ET_EXEC containers are read before the proof. Their relevant symbol values, allocated sections and load-map semantics must agree. Section bytes are also checked against their actual file-backed PT_LOAD locations; a matching section header alone is insufficient.

Every native row from the original executable receipt is rebound to its complete loaded text. The two images must carry identical native rows. Exports must resolve to the corresponding complete nonoverlapping native object spans, and the function-export inventory must be complete. The original stop-report object remains in that inventory. The existing full runtime verifier separately establishes the original source, compiler, import/relocation, metadata and linked-object custody before the baseline proof.

Physical-root checks cover the supplied resident inventory, complete RX and RW/NX segment ownership and all fixed stack extents. The fault_record, runtime state, stop observation, descriptor request, IDTR, GDT and descriptor table roots retain their exact extents. The complete 2128-byte descriptor request binds all 256 installed targets and the original fault/IRQ stack bounds. The IDTR pointer remains bound to the 4096-byte IDT. These static bindings do not claim to observe live CPU IDTR/TR activation; successful activation is an explicit entry precondition.

## Fatal call graph and termination

The checker reuses the unchanged boot-stack Analyzer with terminal=-1. It begins at the actual fatal_status address and follows all reachable direct calls through the complete native spans. The saved-r12 alignment/restore envelope uses the existing labeled sites. As a result, a later HIA stop coordinator is included through its actual CALL target and transitive callees without a fixed direct-terminal shortcut.

Indirect calls, recursion, unknown stack-pointer changes, unknown frame-pointer changes, inconsistent merge depths, unsupported instructions and invalid stack-relative accesses remain refusals from the original Analyzer. The fault path must have no stack handoff and must reach the original CLI/HLT/backward-jump terminal. It cannot return to the interrupted context.

Reachable UD2 sites are reported. A further exception while handling the first one violates the stated preconditions. This proof does not demonstrate absence of such faults, safe nesting, recovery, NMI handling, machine-check handling or IRQ/syscall stack capacity.

## Static rejection campaign

The companion test first runs the complete original runtime verifier. It then copies both image files and refreshes their copied identities before changing selected bytes. The original images and their source/object artifacts remain unchanged.

The 32 authored controls cover stub constants and error placeholders, jump targeting, first/last GPR pushes, direction flag, copy source/destination/count/width, control-register capture slots, phase/vector/error synthesis, fatal CLI, the halt loop, physical-symbol mismatch and ELF32/ELF64 divergence.

Three controls exercise native text and capacity directly. They select a native frame that is reachable from the successful baseline fatal call graph. A frame changed to 8192 bytes must fail the threefold-margin check; one changed to 16384 bytes must exhaust the available extent. Both controls update the copied loaded-text hashes, so an unchanged saved hash cannot explain their rejection. A separate changed-frame control intentionally retains stale native text hashes and must fail that binding.

Changed images are always parsed as data and are never executed. Python assertions must remain enabled. Compiler refusal, guest execution and privileged host execution are not counted as static-control success.

## Invocation and evidence

The checker performs baseline runtime verification before proving an image:

```sh
python3 -I -S -B tools/check_disk_init_fault_stack.py \
  --runtime-report build/disk-init-runtime/report.json \
  --capture-kind hia-fault-publish-v1 \
  --output build/disk-init-fault-stack/proof.json
```

The static campaign uses the same runtime report:

```sh
python3 -I -S -B tests/test_disk_init_fault_stack.py \
  --runtime-report build/disk-init-runtime/report.json \
  --capture-kind hia-fault-publish-v1 \
  --output build/disk-init-fault-stack-controls
```

Use the actual current runtime-report path when its build output lives elsewhere. The report itself supplies the exact linked and converted image paths.

The low-level `prove(executable, physical_binding)` API exists for independent static controls. It does not replace baseline verification. Its result records the entry layout, all stubs, named prefix parts, physical bindings, native text custody, direct-call graph, initial debt, transitive bound and required margin. Source, policy, old Analyzer, decoder, interpreter and both images are read again after the proof. The test retains complete mutated image copies, patch manifests, rejection reasons and a reread artifact inventory.

A successful result remains a conditional capacity proof for this fixed one-BSP entry contract. It is not general Linux acceptance; that state remains HOLD.
