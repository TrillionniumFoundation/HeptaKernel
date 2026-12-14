# Native anonymous-initialization coordinator

The candidate moves the remaining anonymous-initialization counter, exact view construction and full-width status publication from boot assembly into src/disk_init_anon_start.hepta. The existing native_disk_init_anon_init provider and all its dependencies remain unchanged.

## Public roots and sequence

The exported native_disk_init_anon_start accepts exactly two mutable buffers:

| Root | Bytes | Existing storage |
| --- | ---: | --- |
| system | 65,600 | Prefix of system_context |
| observation | 16 | anon_init_state |

Other lengths return u64 -22 before any write or import. After admission, observation[0:8] increments modulo 2^64. The old status remains in observation[8:16] while the provider executes.

The system root supplies three literal, pairwise disjoint views:

| Provider argument | Access | Offset | Bytes |
| --- | --- | ---: | ---: |
| pool | read | 40,960 | 12,288 |
| claim | read | 53,312 | 12,288 |
| context | mutable | 0 | 40,960 |

The 64-byte paging header at offset 53,248 remains untouched. All loans end before status publication. The provider returns u64; the caller stores and returns all 64 bits without narrowing or remapping. Counter and provider effects remain visible on refusal. There is no clearing or rollback.

The assembly now passes two roots and retains the full-width refusal guard before stack initialization. Mandatory normal-image verification binds successful loader-alias retirement immediately before the coordinator. Controlled retirement variants retain their separate changed-boundary proof and cannot qualify as a normal image.

## Privilege and dependency custody

The initializer genuinely reaches the privileged anonymous-page publisher. Its effects remain privilege/read/write/trap. An ordinary disjoint import, or the old VM/userview profiles, cannot admit this call.

The separate hepta.hia.program.anoncall.v1 compiler admits the exact original initializer signature. Its metadata is .hia.aabi, magic HIAACW01, contract 5. The caller contains two ABI records and one external relocation. A released compiler report must reproduce the frozen compatibility/hia-anoncall/toolchain-lock.json and all native qualification artifacts; candidate reports are insufficient.

The complete src/disk_init_vm_frame.hepta provider remains contract 3 with .hia.vabi and HIAVMW01. Its three exports, seven imports, ten ABI records and eleven relocations are retained. Caller plus provider therefore are not a closed two-object graph.

The runtime preserves all 85 predecessor objects, including the unchanged 64-object VM dependency layer, and appends one caller. All original ordinary gate groups remain independently verified. Exact signature matching binds contract 5 to contract 3; full caller and provider text, every relocation and both distinct metadata sections are reread in the ELF64 kernel and ELF32 loader container. This observer claims no new ordinary or general mixed-profile native prelink gate.

## Ownership and stack

The physical binder proves the system prefix lies inside the existing 122,880-byte system_context root and observation exactly equals the existing anon_init_state. Neither storage is relocated or duplicated. Both public roots are disjoint and reside in the original writable, non-executable load segment; all four active stack intervals are excluded. The original resident-root inventory and paging/PMM/claim addresses stay unchanged.

The final image must pass the unchanged synchronous stack policy: 65,536 configured bytes, minimum capacity multiple 3, and 4,096 additional reserve bytes. Historical provider-only or controlled C-double measurements cannot qualify the new path. The complete 86-object image must be measured and require at most 65,536 bytes.

## Evidence and limits

Component construction performs two identical native compilations with an empty PATH and rereads the exact source-input set, compiler and outputs. The independent host campaign uses only a controlled C import and receives transport/ordering credit; original privileged-provider host executions remain zero. See native-disk-init-anon-start-host.md.

The runtime-binding campaign has 71 rejection controls for predecessor receipts, source-manifest completeness, signature custody, both encoded argument sequences and guards, complete provider text, distinct metadata sections, import relocations, public-root aliasing, resident extents, permissions and active stacks. It recomputes the complete boot-stack proof and performs zero QEMU boots.

Successful privileged initialization requires the complete guest runtime and existing anonymous-memory/mprotect campaigns. Source review, compilation, controlled host imports and static binary binding cannot substitute for those observations. Construction receipts retain runtime qualification false, guest executions zero and full Linux acceptance HOLD.

This profile adds no hardware terminal and does not migrate the 32-bit bootstrap. Current native payloads still use ELF64 x86-64 code and the 64-bit calling convention. ELF32 conversion is a loader container, not a 32-bit HIA backend. Reset/long-mode setup and further privileged caller migrations need explicit compiler admission and execution evidence.
