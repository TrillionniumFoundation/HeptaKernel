# HeptaKernel source composition

This read-only inventory counts physical files in `src/` and `arch/`. It assigns **zero source
qualification credit and zero runtime qualification credit**. No build or guest is executed.
The working tree may include files outside the checked-out Git revision.

Regenerate with `python3 -B tools/source_composition_inventory.py --format markdown`.
The default JSON output includes every file hash, line count and reference location.
The source digest covers sorted relative paths, a NUL separator, lowercase file SHA-256 and LF.
Reference files are scanned separately and excluded from this digest.

Source snapshot SHA-256 `0256c382949870b81e5e65695bd42434420b317e0704b042f3c997597f2e6da9`

The snapshot has 718 files, including 663 HIA inputs and 50 assembly inputs.
Each file occupies one row category. The longest recognized suffix wins.
HIA source, fragment and template suffixes are `.hepta`, `.inc.hepta` and `.hepta.in`.
Assembly fragments use `.inc.S` or `.inc.s`. Plain `.inc` under `arch/` counts as an assembly include.
Other assembly inputs use `.S`, `.s` or `.asm`. Linker files use `.ld` or `.ld.in`.
Physical lines include comments and blanks. File and line counts do not measure Linux coverage.

| Category | src | arch | Files | Lines | Bytes | With references |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| hia_source | 600 | 0 | 600 | 410712 | 19690930 | 589 |
| hia_fragment | 60 | 0 | 60 | 8249 | 357642 | 60 |
| hia_template | 3 | 0 | 3 | 319 | 13737 | 3 |
| assembly | 0 | 13 | 13 | 16102 | 494572 | 13 |
| assembly_fragment | 0 | 27 | 27 | 8714 | 248416 | 27 |
| assembly_include | 0 | 10 | 10 | 2642 | 75856 | 10 |
| linker | 0 | 2 | 2 | 61 | 2279 | 2 |
| linker_template | 0 | 3 | 3 | 88 | 4038 | 3 |
| other | 0 | 0 | 0 | 0 | 0 | 0 |

## Composition references

The columns count distinct target files per category. A file may have several kinds of reference.
The scanner reads `Makefile`, make fragments and Python, JavaScript and shell files in `tools/`
and `tests/`. It skips the inventory generator and its own tests. A basename must be quoted and unique.
Assembly includes come from `#include` and `.include` in the source or reference trees.
The scanner excludes `.incbin` payloads. It never expands a macro or follows a chain of includes.
Test and tool matches can denote outputs, examples or checks. Includes are lexical and may be conditional.
Macros, generated paths and transitive calls can leave real inputs without a literal match.
A missing match leaves usage unknown. The JSON lists every location and unresolved include separately.

| Category | Includes | Make | Tools path | Tools name | Tests path | Tests name | No match |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| hia_source | 0 | 87 | 295 | 3 | 429 | 79 | 11 |
| hia_fragment | 0 | 2 | 52 | 5 | 5 | 0 | 0 |
| hia_template | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| assembly | 0 | 1 | 9 | 1 | 8 | 1 | 0 |
| assembly_fragment | 27 | 0 | 0 | 0 | 24 | 2 | 0 |
| assembly_include | 10 | 4 | 0 | 0 | 8 | 1 | 0 |
| linker | 0 | 1 | 1 | 0 | 2 | 1 | 0 |
| linker_template | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| other | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Non-HIA files

Purpose labels follow the path and file family. One location per row is shown.

| File | Purpose or kind | References | Example location |
| --- | --- | ---: | --- |
| `arch/x86_64/boot.S` | Multiboot entry and guest observer | 259 | `Makefile:67` (make_prerequisite) |
| `arch/x86_64/disk_init_boot.S` | Disk init bootstrap (base) | 14 | `tools/author_disk_init_getcwd_owned_boot.py:48` (tools_path) |
| `arch/x86_64/disk_init_boot.ld` | Disk init linker script (base) | 18 | `tools/author_disk_init_device_prepare_string_v1_runtime.py:23` (tools_path) |
| `arch/x86_64/disk_init_callback_dispatch_boot.S` | Disk init bootstrap (callback dispatch) | 29 | `tools/author_disk_init_callback_dispatch_boot.py:14` (tools_path) |
| `arch/x86_64/disk_init_device_prepare_string_v1_boot.S` | Disk init bootstrap (device prepare string v1) | 1 | `tools/author_disk_init_device_prepare_string_v1_runtime.py:12` (tools_path) |
| `arch/x86_64/disk_init_device_prepare_string_v1_boot.ld.in` | Disk init linker template (device prepare string v1) | 1 | `tools/author_disk_init_device_prepare_string_v1_runtime.py:13` (tools_path) |
| `arch/x86_64/disk_init_fault_controls_candidate_boot.S` | Disk init bootstrap (fault controls candidate) | 7 | `tools/build_disk_init_boot_observe.py:22` (tools_path) |
| `arch/x86_64/disk_init_loader_alias_start_boot.S` | Disk init bootstrap (loader alias start) | 4 | `tools/author_disk_init_callback_dispatch_boot.py:13` (tools_path) |
| `arch/x86_64/disk_init_syscall_start_boot.S` | Disk init bootstrap (syscall start) | 3 | `tools/author_disk_init_syscall_start_boot.py:11` (tools_path) |
| `arch/x86_64/disk_init_timer_activate_boot.S` | Disk init bootstrap (timer activate) | 3 | `tools/author_disk_init_loader_alias_start_boot.py:15` (tools_path) |
| `arch/x86_64/disk_init_usercopy_nonblock_v1_boot.S` | Disk init bootstrap (usercopy nonblock v1) | 1 | `tools/author_disk_init_usercopy_nonblock_v1_runtime.py:17` (tools_path) |
| `arch/x86_64/disk_init_usercopy_nonblock_v1_boot.ld.in` | Disk init linker template (usercopy nonblock v1) | 1 | `tools/author_disk_init_usercopy_nonblock_v1_runtime.py:18` (tools_path) |
| `arch/x86_64/disk_init_wait4_nochild_boot.S` | Disk init bootstrap (wait4 nochild) | 1 | `tools/author_disk_init_wait4_nochild_runtime.py:21` (tools_path) |
| `arch/x86_64/disk_init_wait4_nochild_boot.ld.in` | Disk init linker template (wait4 nochild) | 1 | `tools/author_disk_init_wait4_nochild_runtime.py:22` (tools_path) |
| `arch/x86_64/guest_pit_cpl3.inc` | PIT privilege transition fixture | 20 | `arch/x86_64/boot.S:8498` (include) |
| `arch/x86_64/guest_pit_dispatch.inc` | PIT IRQ to task dispatch fixture | 3 | `arch/x86_64/guest_pit_irq.inc:197` (include) |
| `arch/x86_64/guest_pit_fd.inc` | PIT descriptor syscall fixture | 10 | `arch/x86_64/guest_pit_cpl3.inc:915` (include) |
| `arch/x86_64/guest_pit_irq.inc` | PIT and PIC interrupt fixture | 5 | `arch/x86_64/boot.S:8495` (include) |
| `arch/x86_64/linker.ld` | Multiboot image layout | 451 | `Makefile:237` (make_prerequisite) |
| `arch/x86_64/native_cr3_switch.inc` | Page table switch adapter and observer | 3 | `arch/x86_64/boot.S:8513` (include) |
| `arch/x86_64/native_idt_load.inc` | IDT load adapter and readback | 3 | `arch/x86_64/boot.S:8507` (include) |
| `arch/x86_64/native_pic_eoi.inc` | PIC end-of-interrupt ABI adapter | 2 | `arch/x86_64/boot.S:8501` (include) |
| `arch/x86_64/native_pic_pit.inc` | PIC and PIT adapters and observers | 3 | `arch/x86_64/boot.S:8504` (include) |
| `arch/x86_64/native_syscall_setup.inc` | Syscall setup adapter and MSR readback | 3 | `arch/x86_64/boot.S:8516` (include) |
| `arch/x86_64/native_tss_load.inc` | Task register adapter and readback | 3 | `arch/x86_64/boot.S:8510` (include) |
| `arch/x86_64/net_ipv6_views.S` | IPv6 buffer view adapter | 1 | `tests/net_ipv6_support.py:25` (tests_path) |
| `arch/x86_64/net_tcp6_views.S` | TCPv6 buffer lifetime adapter and observer | 2 | `tests/test_net_tcp6_qemu.py:21` (tests_path) |
| `arch/x86_64/vfs_guest_alias.inc.S` | VFS descriptor alias adapter and observer | 1 | `arch/x86_64/boot.S:3620` (include) |
| `arch/x86_64/vfs_guest_close.inc.S` | VFS descriptor close adapter and observer | 1 | `arch/x86_64/boot.S:3618` (include) |
| `arch/x86_64/vfs_guest_exec_return.inc.S` | VFS exec return observer | 3 | `arch/x86_64/vfs_guest_native_return.inc.S:375` (include) |
| `arch/x86_64/vfs_guest_fcntl.inc.S` | VFS fcntl adapter and observer | 2 | `arch/x86_64/boot.S:3622` (include) |
| `arch/x86_64/vfs_guest_fd_exec.inc.S` | VFS descriptor exec adapter and observer | 2 | `arch/x86_64/boot.S:3624` (include) |
| `arch/x86_64/vfs_guest_fd_exec_user.inc.S` | VFS descriptor exec CPL3 observer | 3 | `arch/x86_64/vfs_guest_fd_exec.inc.S:534` (include) |
| `arch/x86_64/vfs_guest_file_exec.inc.S` | VFS file exec adapter and observer | 13 | `arch/x86_64/vfs_guest_open.inc.S:774` (include) |
| `arch/x86_64/vfs_guest_file_exec_user.inc.S` | VFS file exec CPL3 observer | 6 | `arch/x86_64/vfs_guest_open.inc.S:775` (include) |
| `arch/x86_64/vfs_guest_file_reexec_observer.inc.S` | VFS repeated exec observer | 3 | `arch/x86_64/vfs_guest_file_exec.inc.S:490` (include) |
| `arch/x86_64/vfs_guest_io.inc.S` | VFS read/write adapter and observer | 4 | `arch/x86_64/boot.S:3628` (include) |
| `arch/x86_64/vfs_guest_io_user.inc.S` | VFS read/write CPL3 observer | 4 | `arch/x86_64/vfs_guest_io.inc.S:425` (include) |
| `arch/x86_64/vfs_guest_native_capture.inc.S` | VFS syscall capture adapter and observer | 5 | `arch/x86_64/vfs_guest_open.inc.S:32` (include) |
| `arch/x86_64/vfs_guest_native_return.inc.S` | VFS syscall return adapter and observer | 2 | `arch/x86_64/vfs_guest_open.inc.S:770` (include) |
| `arch/x86_64/vfs_guest_open.inc.S` | VFS open adapter and observer | 28 | `arch/x86_64/boot.S:3626` (include) |
| `arch/x86_64/vfs_guest_open_iov.inc.S` | VFS vectored I/O adapter and observer | 1 | `arch/x86_64/vfs_guest_open.inc.S:565` (include) |
| `arch/x86_64/vfs_guest_open_otrunc.inc.S` | VFS O_TRUNC adapter and observer | 15 | `arch/x86_64/vfs_guest_open.inc.S:562` (include) |
| `arch/x86_64/vfs_guest_open_otrunc_user.inc.S` | VFS O_TRUNC CPL3 observer | 2 | `arch/x86_64/vfs_guest_open.inc.S:779` (include) |
| `arch/x86_64/vfs_guest_open_pio.inc.S` | VFS open and positional I/O adapter and observer | 10 | `arch/x86_64/vfs_guest_open.inc.S:569` (include) |
| `arch/x86_64/vfs_guest_open_pio_user.inc.S` | VFS open and positional I/O CPL3 observer | 8 | `arch/x86_64/vfs_guest_open.inc.S:787` (include) |
| `arch/x86_64/vfs_guest_open_replace.inc.S` | VFS replacement adapter and observer | 3 | `arch/x86_64/vfs_guest_open.inc.S:611` (include) |
| `arch/x86_64/vfs_guest_open_replace_user.inc.S` | VFS replacement CPL3 observer | 3 | `arch/x86_64/vfs_guest_open.inc.S:781` (include) |
| `arch/x86_64/vfs_guest_open_seek_user.inc.S` | VFS seek CPL3 observer | 2 | `arch/x86_64/vfs_guest_open.inc.S:785` (include) |
| `arch/x86_64/vfs_guest_open_truncate.inc.S` | VFS truncate adapter and observer | 7 | `arch/x86_64/vfs_guest_open.inc.S:607` (include) |
| `arch/x86_64/vfs_guest_open_truncate_user.inc.S` | VFS truncate CPL3 observer | 2 | `arch/x86_64/vfs_guest_open.inc.S:783` (include) |
| `arch/x86_64/vfs_guest_open_user.inc.S` | VFS open CPL3 observer | 4 | `arch/x86_64/vfs_guest_open.inc.S:789` (include) |
| `arch/x86_64/vfs_guest_pio.inc.S` | VFS positional I/O adapter and observer | 3 | `arch/x86_64/vfs_guest_io.inc.S:423` (include) |
| `arch/x86_64/vfs_guest_pio_user.inc.S` | VFS positional I/O CPL3 observer | 3 | `arch/x86_64/vfs_guest_io_user.inc.S:100` (include) |
| `arch/x86_64/workspace_activation_test.S` | Workspace activation guest observer | 1 | `tests/test_guest_workspace_activation.py:16` (tests_path) |

## HIA fragments and templates

Purpose labels follow the path and file family. One location per row is shown.

| File | Purpose or kind | References | Example location |
| --- | --- | ---: | --- |
| `src/disk_init_access.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_access.py:15` (tools_path) |
| `src/disk_init_anon_context.inc.hepta` | hia_fragment | 1 | `tools/disk_init_anon_stack.py:19` (tools_path) |
| `src/disk_init_anon_stack.inc.hepta` | hia_fragment | 1 | `tools/disk_init_anon_stack.py:18` (tools_path) |
| `src/disk_init_boot_phase.inc.hepta` | hia_fragment | 1 | `tools/disk_init_boot_resources.py:16` (tools_path) |
| `src/disk_init_boot_resources.inc.hepta` | hia_fragment | 1 | `tools/disk_init_boot_resources.py:15` (tools_path) |
| `src/disk_init_cpu_queries.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_cpu_queries.py:22` (tools_path) |
| `src/disk_init_credential_queries.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_credential_queries.py:15` (tools_path) |
| `src/disk_init_descriptor_activate.inc.hepta` | hia_fragment | 1 | `tools/disk_init_descriptor_activate.py:19` (tools_path) |
| `src/disk_init_device_activate.inc.hepta` | hia_fragment | 1 | `tools/disk_init_device_activate.py:18` (tools_path) |
| `src/disk_init_directories.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_directories.py:15` (tools_path) |
| `src/disk_init_directory_chmod.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_directory_chmod.py:15` (tools_path) |
| `src/disk_init_directory_rename.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_directory_rename.py:15` (tools_path) |
| `src/disk_init_directory_statx.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_directory_statx.py:15` (tools_path) |
| `src/disk_init_exec_result.inc.hepta` | hia_fragment | 1 | `tools/disk_init_exec_result.py:12` (tools_path) |
| `src/disk_init_fallocate.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_fallocate.py:15` (tools_path) |
| `src/disk_init_file_create.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_file_create.py:15` (tools_path) |
| `src/disk_init_file_lifetime.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_file_lifetime.py:15` (tools_path) |
| `src/disk_init_file_modes.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_file_modes.py:15` (tools_path) |
| `src/disk_init_file_ops.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_file_ops_split.py:18` (tools_path) |
| `src/disk_init_file_rename.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_file_rename.py:15` (tools_path) |
| `src/disk_init_flock.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_flock.py:15` (tools_path) |
| `src/disk_init_hardlinks.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_hardlinks.py:16` (tools_path) |
| `src/disk_init_import_block_size.inc.hepta` | hia_fragment | 1 | `tools/disk_init_import_block_size.py:10` (tools_path) |
| `src/disk_init_import_exec.inc.hepta` | hia_fragment | 1 | `tools/disk_init_import_exec.py:12` (tools_path) |
| `src/disk_init_import_request.inc.hepta` | hia_fragment | 1 | `tools/disk_init_import_exec.py:13` (tools_path) |
| `src/disk_init_launch.inc.hepta` | hia_fragment | 1 | `tools/disk_init_launch.py:13` (tools_path) |
| `src/disk_init_linkat.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_linkat.py:16` (tools_path) |
| `src/disk_init_loader_context.inc.hepta` | hia_fragment | 1 | `tools/disk_init_loader_context.py:16` (tools_path) |
| `src/disk_init_loader_views.inc.hepta` | hia_fragment | 1 | `tools/disk_init_loader_context.py:14` (tools_path) |
| `src/disk_init_memfd.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_memfd.py:20` (tools_path) |
| `src/disk_init_metadata_ops.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_metadata_ops.py:17` (tools_path) |
| `src/disk_init_mknod.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_mknod.py:18` (tools_path) |
| `src/disk_init_openat2.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_openat2.py:15` (tools_path) |
| `src/disk_init_poll.inc.hepta` | hia_fragment | 1 | `tools/disk_init_poll.py:6` (tools_path) |
| `src/disk_init_process_queries.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_compat.py:44` (tools_basename) |
| `src/disk_init_resource_snapshot.inc.hepta` | hia_fragment | 1 | `tools/disk_init_resource_snapshot.py:13` (tools_path) |
| `src/disk_init_rlimit.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_rlimit.py:21` (tools_path) |
| `src/disk_init_select.inc.hepta` | hia_fragment | 1 | `tools/disk_init_select.py:7` (tools_path) |
| `src/disk_init_sigmask.inc.hepta` | hia_fragment | 1 | `tools/disk_init_sigmask.py:7` (tools_path) |
| `src/disk_init_signal_wait.inc.hepta` | hia_fragment | 1 | `tools/disk_init_signal_wait.py:7` (tools_path) |
| `src/disk_init_snapshot_import.inc.hepta` | hia_fragment | 1 | `tools/disk_init_snapshot_import.py:17` (tools_path) |
| `src/disk_init_snapshot_views.inc.hepta` | hia_fragment | 1 | `tools/disk_init_snapshot_import.py:14` (tools_path) |
| `src/disk_init_statfs.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_statfs.py:15` (tools_path) |
| `src/disk_init_statx.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_compat.py:50` (tools_basename) |
| `src/disk_init_stop_outcome.inc.hepta` | hia_fragment | 1 | `tools/disk_init_stop_outcome.py:12` (tools_path) |
| `src/disk_init_task_controls.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_task_controls.py:17` (tools_path) |
| `src/disk_init_timer_handoff.inc.hepta` | hia_fragment | 1 | `tools/disk_init_timer_handoff.py:14` (tools_path) |
| `src/disk_init_timer_roots.inc.hepta` | hia_fragment | 1 | `tools/disk_init_timer_handoff.py:15` (tools_path) |
| `src/disk_init_tmpfile.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_tmpfile.py:19` (tools_path) |
| `src/disk_init_transfer_queries.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_transfer_queries.py:20` (tools_basename) |
| `src/disk_init_truncate.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_truncate.py:15` (tools_path) |
| `src/disk_init_uname.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_uname.py:24` (tools_path) |
| `src/disk_init_utimes.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_utimes.py:16` (tools_path) |
| `src/disk_init_xattr.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_xattr.py:16` (tools_path) |
| `src/disk_init_xattrat.inc.hepta` | hia_fragment | 1 | `tools/build_disk_init_xattrat.py:16` (tools_path) |
| `src/x86_owner_irq_dispatch_v1.hepta.in` | hia_template | 1 | `tools/build_x86_owner_irq_dispatch.py:16` (tools_path) |
| `src/x86_owner_irq_gs_v1.hepta.in` | hia_template | 1 | `tools/build_x86_owner_irq_gs.py:13` (tools_path) |
| `src/x86_owner_retained_dispatch_v1.hepta.in` | hia_template | 1 | `tools/build_x86_owner_retained_dispatch.py:14` (tools_path) |
| `src/x86_smp_exchange_v1.inc.hepta` | hia_fragment | 1 | `tests/test_x86_smp_exchange.py:19` (tests_path) |
| `src/x86_smp_ready_v1.inc.hepta` | hia_fragment | 1 | `tests/test_x86_smp_exchange.py:35` (tests_path) |
| `src/x86_smp_workers_v1.inc.hepta` | hia_fragment | 1 | `tests/test_x86_smp_exchange.py:28` (tests_path) |
| `src/x86_vfs_copy_file_range.inc.hepta` | hia_fragment | 3 | `tools/vfs_copy_file_range.mk:4` (make_prerequisite) |
| `src/x86_vfs_sendfile.inc.hepta` | hia_fragment | 4 | `tools/vfs_sendfile.mk:3` (make_prerequisite) |

## Files with no literal reference in the scanned inputs

- `src/native_task_owner_irq_eligibility_v1.hepta`
- `src/native_task_owner_selected_plan_v1.hepta`
- `src/task_aggregate_selected_frame_v1.hepta`
- `src/task_aggregate_selected_request_v1.hepta`
- `src/task_terminal_slot_rearm_v1.hepta`
- `src/vfs_fd_inflight.hepta`
- `src/x86_owner_binding_capture_v1.hepta`
- `src/x86_owner_block_split_v1.hepta`
- `src/x86_owner_leased_mutation_v1.hepta`
- `src/x86_owner_registration_lease_v1.hepta`
- `src/x86_owner_selected_mutation_v1.hepta`
