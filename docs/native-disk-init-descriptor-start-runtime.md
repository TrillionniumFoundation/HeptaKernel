# Native descriptor-start runtime integration

The fixed disk-init bootstrap delegates descriptor invocation count, ordinary
table construction and status publication to native_disk_init_descriptor_start.
The original native_disk_init_descriptor_tables source, object and complete body
remain unchanged. After exact shape admission, the caller increments the
existing counter with u64 wrapping arithmetic, borrows the original table and
GDT views, calls the provider, ends both loans and publishes its zero-extended
u32 result to the original status word. No phase publication moves.

The layer preserves all 88 predecessor objects and adds one ordinary HIA caller.
Its independent closure has two objects, three ABI records and one rel32 call,
admitted at the original capacity 24. The runtime binds both complete native
texts in the ELF64 image and the ELF32 container and retains all preceding
ordinary gates, compiler profiles and privileged providers.

## Physical roots

| Public root | Exact extent | Existing storage |
| --- | ---: | --- |
| Request, read only | 2,128 bytes | RX descriptor_request |
| Startup, mutable | 184,320 bytes | [gdt, boot_stack), [0x400000,0x42d000) |
| Observation, mutable | 16 bytes | descriptor_state |

The provider receives the unchanged request, 4,200 bytes at startup offset
151,552 for IDT and TSS, and 72 bytes at offset 0 for the GDT. The observation
contains count at offset 0 and status at offset 8. Startup intervals
[72,151552) and [155752,184320) remain untouched by the caller and provider.
All three public roots are disjoint, and the mutable aggregate ends at the
exclusive beginning of the boot stack. The physical proof excludes boot,
fault, syscall and IRQ stacks, verifies the exact existing root inventory and
preserves original PT_LOAD permissions. No resident allocation or relocation
is added.

The original bootstrap GDT is already loaded before this ordinary call. Its
construction provider retains the existing exclusive one-BSP publication
contract; this migration makes no atomic live-update claim.

## Caller transport and privileged activation

The assembly reloads the original boot-stack top, supplies the three bounded
roots, calls the HIA owner and applies a full-RAX refusal guard. The old assembly
increment, zero-extension and status store are removed. Exact adjacency from
the stack reload through the arguments and from the return guard to activation
prevents those removed publications from being silently reintroduced.

Normal-image verification separately requires the full original descriptor
request, including all 256 executable targets and the IRQ32 native entry; the
original 72-byte bootstrap GDT; the IDTR and GDTR pointers; and the original
IDT/TSS activation counts, arguments, native call targets, status stores and
full-width refusal guards. LIDT and LTR remain in their existing qualified HIA
privilege terminals. Those terminals are called only after ordinary descriptor
construction succeeds. Memory admission remains after both activation guards.

The narrow descriptor caller binder is intentionally reusable when an
activation operand or request is changed in an explicitly controlled test.
It does not qualify such a variant as the normal runtime image: the strict
request-and-activation proof remains mandatory in both build and readback
verification, including the existing boot-policy proof.

## Evidence and controls

The runtime preserves its predecessor through an exact SHA-256-bound report
receipt and rereads all component sources, snapshots, objects and loaded text.
Earlier import and paging campaigns select their preserved layer receipts.

The test-disk-init-descriptor-start-binding target has 104 authored rejection
controls covering source inventory and predecessor custody, stack/root
arguments, return width, both whole native texts, request targets, bootstrap
descriptors, IDTR/GDTR bytes, both activation boundaries, root extents,
permissions and active-stack exclusion. It performs no native or guest
execution. Controlled activation and descriptor-data mutations preserve the
narrow transport check while the mandatory normal-image proof refuses them.

The independent test-native-disk-init-descriptor-start host campaign supplies
ordinary original-provider behavior and observed C-import transport evidence.
Full integrated guest acceptance still requires the complete native runtime
matrix. The final stack analysis retains 65,536 bytes, the minimum capacity
multiple of 3 and the additional 4,096-byte reserve; no gate or policy is relaxed.
Any numerical bound or successful boot must be attributed to the exact executed
revision, not this source description.

This layer does not remove the 32-bit bootstrap or claim scheduling, SMP,
general execve or complete Linux-kernel replacement.
