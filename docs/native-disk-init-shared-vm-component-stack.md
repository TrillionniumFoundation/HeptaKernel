# Static shared-VM component stack

tools/check_disk_init_shared_vm_component_stack.py measures the three shared
VM coordinator entry chains with the real compiled publisher and original
zero owner. It never loads a native library, invokes any subject entry, boots
a guest, or changes a runtime image. The analysis artifact is a newly linked
ELF used only for byte inspection and disassembly.

Run the checker with completed, original build receipts and a fresh sibling
output directory:

    python3 tools/check_disk_init_shared_vm_component_stack.py \
      --coordinator-report /absolute/coordinator/report.json \
      --publisher-report /absolute/publisher/report.json \
      --output /absolute/component-stack

The output must not be inside either input build directory. Input report
paths, retained sources, compiler qualifications, tool identities, original
objects, and linked text are checked again before a PASS receipt is written.

## Exact graph and source custody

The checker first uses the existing compile-only coordinator verifier and
publisher verifier. The coordinator report supplies seven selected ordinary
objects with eight exports and its single VM caller object. The publisher
report supplies the separately qualified heap publisher object. The original
privileged source binding and capacity-safe zero-reader binding must still
match the repository.

Only src/disk_init_arena_anon_zero.hepta is compiled anew. The existing
_compile_standalone helper compiles its exact bytes twice with the qualified
kernel compiler under an empty PATH, requires identical output, and renames
only public ELF symbol f0 to native_disk_init_anon_zero. The zero source and
complete raw/named native objects are rebound without invoking their code.

The final ten objects are:

| Component | Objects |
| --- | ---: |
| Selected original ordinary providers | 7 |
| Real heap publisher | 1 |
| Original zero owner | 1 |
| Shared VM caller | 1 |

There are no arithmetic terminal substitutes. Linux sealed memfds hold all
ten exact object payloads through linking and text inspection. The linker
uses those same descriptors with no undefined symbols and local binding.
The resulting ET_DYN artifact has entry address zero and is made nonexecutable
as a filesystem file; it is never mapped as a native library.

Every complete original .text region is compared with the final link. Only
the VM caller's 18 declared PC-relative CALL relocations may differ.
The original VM structural observer rechecks all 13 metadata records and
the relocated call targets. All 13 public functions must belong to the
expected ten objects, and their text spans must be disjoint. Linker alignment
padding is recorded separately and is outside admitted native-function spans.
The full linked text hash is retained. This is exact structural binding,
not a general mixed-profile native prelink proof.

## Component bounds and unchanged budgets

The checker imports the unchanged Analyzer and load_policy from
tools/check_disk_init_boot_stack.py. The analyzer receives only the bound
object spans and decodes the complete linked text. It follows actual direct
CALL targets, checks path-dependent stack debt and exact merges, and refuses
unsupported instructions, stack mutations, recursion, or indirect calls.

Each coordinator entry is analyzed separately:

| Entry | Intended existing stack |
| --- | ---: |
| Initialization | 65,536 bytes, boot |
| Anonymous mmap/mprotect/munmap | 262,144 bytes, syscall |
| Brk | 262,144 bytes, syscall |

For every entry, both capacities are shown in the report. The intended
capacity is also the Analyzer ceiling and the pass/fail budget. A failed
comparison against the other capacity remains visible and does not change
either budget.

The Analyzer function bound includes all internal CALL return addresses.
The checker adds eight bytes for the external CALL into the component.
With function bound F, the reported component requirement is:

    inclusive_component = F + 8
    policy_requirement = 3 * inclusive_component + 4096

The multiplier and reserve come from the existing immutable stack policy.
There is no capacity override or weakened margin. The critical call chain,
every analyzed function, reachable instruction counts, synchronous trap sites,
and both budget comparisons are retained in report.json.

## What remains outside this result

The current caller's stack debt is not measured. Later composition must use
caller_debt + 8 + F and analyze the actual surrounding caller and image.
A component PASS does not prove boot assembly, syscall capture/return,
architectural return instructions, interrupt or fault stack capacity,
asynchronous nesting, or actual fixed-image stack placement.

UD2 sites are synchronous precondition violations for this component result;
a stack-debt terminal does not qualify exception recovery. Source-level memory
and loan contracts, stable image/root custody, and the existing exclusive
execution preconditions still apply.

Compilation and byte inspection establish no actual zeroing, page-table or
TLB effect. The report keeps subject calls, coordinator/publisher/zero entries,
native library loads, guest runs, and runtime-image changes at zero. Runtime,
physical effects, architectural return, and full-runtime stack qualification
remain false. The stopped native transaction campaign is not a dependency
and is not recreated by this checker.
