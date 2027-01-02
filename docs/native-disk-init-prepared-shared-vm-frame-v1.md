# Prepared shared VM frame service

The versioned source implements the existing `native_disk_init_vm_frame`
service with the prepared shared VM coordinator inside the same HIA object.
Its public interface remains three mutable roots of 160, 4,096 and 81,920
bytes, six machine words, a `u32` private adapter result, and the original
privilege/read/write/trap effects. Existing callers can keep this service ABI.
The old VM frame source and its gates remain separate and unchanged.

The complete prepared coordinator bodies and the existing renamed raw-frame
adapter bodies are copied byte for byte. Four reversible wrapper edits add
syscall 12 to the existing 9/10/11 selection and direct it to
`native_disk_init_prepared_brk_syscall_v1`. Syscalls 9/10/11 enter
`native_disk_init_prepared_shared_anon_syscall_v1`. The original low-32-bit
syscall-number interpretation remains. Every other number takes the existing
ordinary `native_vfs_frame_bridge` fallback on its original 13,712-byte view.

## Ownership and ordering

The wrapper admits all three root extents before reading them. On a VM route
it retains the original stopped-process check, resets only the existing
16-byte adapter request, and executes the original raw-frame admission and
capture. Selector, address, flags and return-register binding refusals keep
their original private results and prevent coordinator dispatch.

After capture, the wrapper publishes the existing 64-byte request at context
offset 384. It preserves the saved register order and explicitly supplies the
six syscall arguments in `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` order. It selects
the prepared brk or anonymous service before creating any owner loans. Both
branches borrow pool `[40960, 12288]`, claim `[53312, 12288]` and mutable context
`[0, 40960]` from the same system root. All three loans end before result
publication reuses that parent.

The complete coordinator result remains a `u64` through the existing result
adapter and into the saved RAX field. The wrapper's `u32` return continues to
describe frame-adapter acceptance; it does not truncate the Linux/private
result written into RAX.

## Native contract

The object uses the existing VMViews profile and its original exact privileged
imports. It adds no privileged import. It exports the three prepared
coordinator entries and the existing public frame service. Expected metadata
is `.hia.vabi`, `HIAVMW01`, contract 3, with 16 records and 20 external call
relocations. The one additional ordinary import is the original VFS frame
bridge. Its complete provider graph must be composed independently before any
runtime claim.

```sh
python3 -I -S -B tools/author_disk_init_prepared_shared_vm_frame_v1.py --check
python3 -I -S -B tests/test_disk_init_prepared_shared_vm_frame_v1_source.py \
  --output /fresh/prepared-vm-frame-source.json
python3 -I -S -B tests/disk_init_prepared_shared_vm_frame_v1_build_support.py \
  --vm-views-compiler-dir /qualified/vm-views \
  --output /fresh/prepared-vm-frame-native
```

The source campaign executes the actual wrapper and raw-frame adapter while
using explicit VM/VFS service fixtures to inspect routing, captured arguments,
view custody and full-width result publication. It makes no actual coordinator,
privileged or guest calls. Native structural qualification, a complete real
provider link, whole call-stack analysis, final ELF argument binding and guest
execution remain distinct observations.

The current source campaign checks 56 independent cases and a seven-call
history retaining the same backing roots. All four VM syscall numbers retain
their low-32-bit interpretation under nonzero upper bits. The history changes
all six syscall arguments between calls and checks complete roots, full-width
results and ended loans after each continuation. Six source controls are
detected. The separate native object compiles twice to identical bytes, with
16 ABI records and 20 external relocations.

The [prepared boot transport](native-disk-init-prepared-shared-vm-boot-v1.md)
supplies shared configuration and the admitted ELF to the prepared cold caller.
Its final-image binder checks the exact machine arguments and full-width
guards in both ELF representations.

Runtime adoption must compose shared-v2 configuration, the prepared cold
caller, this frame object, both shared usercopy paths, and their common owner
and global epoch. The isolated source does not change the current default
runtime. Full Linux acceptance remains **HOLD**.
