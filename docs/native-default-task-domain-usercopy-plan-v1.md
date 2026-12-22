# Domain-aware ordinary usercopy planning

The versioned planner connects the existing user-view directory caller to the HKDDOM01 task domain and HKDVMC01/HKDVMS01 current state. A graph selects exactly one provider of native_disk_init_usercopy_plan.

## Native interfaces

| Export | Root lengths | Result |
| --- | --- | --- |
| native_default_task_domain_usercopy_bind_v1 | config read64, owners mut65600 | Full u64 status |
| native_disk_init_usercopy_plan | request read64, owners read65600, plan mut192 | Full u64 status |

Both use the original Disjoint profile and effect mask14. The single imported native_default_task_domain_owner_check uses effect mask10 and the complete owner-v2 object. Original VM-state and paging contracts retain their source bindings; the new combined graph explicitly checks owner-v2's reversible frame split.

The caller initializes domain ownership, initial paging and VM state. The bind export performs complete current-state admission using the original dc_admit closure, verifies all64 cache bytes are zero, and copies the admitted64-byte paging config to context[57344:57408]. Every other context byte is preserved. Nonempty cache and invalid admission refuse before writing. Binding requires serialized initialization.

The planner borrows the cached config and disjoint context prefix and performs complete admission again. Its original request checks, zero-count semantics,4096-byte budget, two-segment bound, generation checks and output-preservation algorithm remain complete functions. Initial roles are code0, stack1 and data2–5. Frame addresses come from the immutable domain at offset41088. The192-byte plan keeps its original layout with versioned magic HKDCP001.

A valid zero-count request still requires full owner admission. After that check it does not dereference the requested address. Physical addresses in ordinary views remain numeric values; this component does not access physical memory.

## Source derivation

The author pins six original source/ABI inputs by complete bytes, SHA256 and Git identity. It retains19 complete VM-state helpers, preserves the whole planner entry and record algorithm, and reverses six explicit constant-line changes. The new source contains28 functions with every call resolved. Original sources remain available unchanged.

    python3 -I -S -B tools/author_default_task_domain_usercopy_plan_v1.py --check

## Ordinary graph qualification

Four complete objects are compiled twice with the qualified Disjoint compiler and empty PATH. The unchanged cap24 gate, compiled by pinned Core, admits4 objects,14 ABI records and5 external rel32 sites. Complete text checks retain10 exports and allow only declared relocations. Each export is analyzed under the existing65536-byte standalone stack policy.

    python3 -I -S -B tests/default_task_domain_usercopy_plan_v1_build_support.py \
      --core-compiler CORE_COMPILER \
      --disjoint-compiler-dir DISJOINT_DIRECTORY \
      --output FRESH_OUTPUT

    python3 -I -S -B tests/default_task_domain_usercopy_plan_v1_build_support.py \
      --verify-report FRESH_OUTPUT/report.json

The builder records actual commands, complete streams, input snapshots, compiler qualifications, gate data, linked bytes and stack analysis. Static linking does not load the subject library. A successful build requires9 HIA compiler processes and1 ordinary gate call; an execution report must establish those counts. The separate ordinary host campaign records its own calls and exact buffers.

Runtime transfer, hardware mapping identity, immediate pre-copy validation, guest adoption and default-kernel integration remain separate obligations. This component does not establish full Linux completion.
