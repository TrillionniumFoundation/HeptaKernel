# Prepared shared VM boot transport

The prepared transport connects the existing accepted ELF allocation and its
admitted length to `native_disk_init_prepared_anon_start_v1`. The preceding
configuration call uses `native_disk_init_shared_config_v2`. Both calls retain
the complete 64-bit zero-success guard before any later initialization runs.

The source is derived from the umask runtime109 transport through two exact,
reversible changes. Its remaining call order, storage, physical addresses and
four fixed stack extents are preserved. The configuration adapter still needs
the original `native_disk_init_anon_config` object as its provider.

## Actual image binding

`tools/disk_init_prepared_shared_vm_boot_binding_v1.py` reads both actual ELF64
and ELF32 images. It verifies their physical layouts, matching symbol addresses
and loaded text bytes. The new calls have these machine arguments:

| Call | Register arguments, in SysV order |
| --- | --- |
| Shared configuration | `system_context`, 65600, `runtime_state+16`, 8, `anon_config_request`, 32 |
| Prepared cold initialization | `elf_file`, **load64(`runtime_state+160`)**, `system_context`, 65600, `anon_init_state`, 16 |

The ELF length is the original file-size observation, read as a 64-bit value.
The HIA cold-admission provider remains responsible for validating that value
against the immutable ELF extent. The binder checks the 65,536-byte backing
allocation, the two other caller roots, their unique physical parents,
pairwise separation and exclusion from every active stack.

The binder also checks loader-alias retirement, the readonly configuration
request, the complete initial 122,880-byte system context and the zero initial
phase, file length and cold counters. Refusals from configuration or cold
initialization must branch to the existing fatal-status path using the entire
RAX value. A narrowed file-length load, changed pointer, wrong extent, changed
call target or truncated status guard is rejected.

```sh
make test-prepared-shared-vm-frame-source
make test-prepared-shared-vm-boot-binding
make build-prepared-shared-vm-frame \
  HEPTA_VM_VIEWS_COMPILER_DIR=/qualified/vm-views \
  PREPARED_SHARED_VM_NATIVE_OUTPUT=/fresh/prepared-frame

python3 -I -S -B tools/disk_init_prepared_shared_vm_boot_binding_v1.py \
  --linked /qualified/runtime/guest.elf \
  --boot /qualified/runtime/guest32.elf \
  --output /fresh/prepared-boot-binding.json
```

The six transport regression methods assemble the actual boot source, link
ELF64 and ELF32 fixtures and reject 54 deliberately changed instruction or
configuration records. Their unresolved native symbols are explicit trapping
link fixtures; the tests execute neither those symbols nor a guest. This
qualifies the binder's machine-argument and image checks.

## Runtime composition

The containing image must bind the prepared frame object, the prepared cold
caller, shared-v2 configuration, shared user-copy planning and transfer, and
one common combined-ownership provider. The frame already contains the three
prepared coordinator exports; a second standalone coordinator would duplicate
them. Public `native_disk_init_usercopy_plan` and the corresponding transfer
must agree on the `HKUCP002` plan and the same owner/epoch state.

`TRANSPORT_BOUND` is an image-transport result. The full native-object graph,
every entry's complete call stack, immutable ELF lifetime and actual guest
campaign must pass before this source can become a production entry. The
current default remains runtime105 and full Linux acceptance remains `HOLD`.
