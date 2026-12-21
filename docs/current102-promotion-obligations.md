# Explicit current102 promotion obligations

This is a source/interface audit of the exact 82 runtime targets requested by
`.github/workflows/native-ext2-vfs-syscall.yml`, not an execution receipt. The
workflow's `make` invocation and `requested_runtime_targets` list are the audit
boundary. Unchanged sources, a component qualification, a complete image proof,
and a guest campaign establish different facts. This document does not change
`Makefile`'s default, coverage, an original oracle, or a historical report.

## Exact scope

| Class | Targets | What the original entry consumes |
| --- | ---: | --- |
| S | 9 | Source/compiler/model inputs, without a selected runtime image. |
| C | 18 | Component receipts selected by the old Make wrapper from `native`. Some targets compile a new host component from those providers. |
| I | 15 | Image/native ancestry bindings, static proofs, or mutation controls. |
| H | 13 | Host native execution whose original wrapper selects inputs through the runtime report. |
| G | 26 | QEMU execution; three targets use a different image as explained below. |
| K | 1 | The original managed-cache lifecycle, whose test forbids an explicit runtime report. |

Thus 54 targets take a runtime report (I + H + G); this does not mean 54 guest
campaigns. Among the 26 QEMU targets, **23 use the selected runtime image**:

- `test-disk-init-arena-entry` builds a separate boundary-test image from the
  real `gs` and `setup` objects and its own `tests/fixtures/disk_init_arena_entry.S`
  and linker. `tests/test_disk_init_arena_entry.py:main` explicitly records
  `default_runtime_execution_claimed=False`.
- `test-disk-init-cr3-refusal` changes declared caller operands, relinks a
  test-only image, and checks that other allocated bytes remain identical.
  Its `build_variant` and `bind_variant` are in
  `tests/test_disk_init_cr3_refusal.py`.
- `test-disk-init-loader-alias-retire-refusal` creates request/replay caller
  variants and separately binds them in
  `tests/test_disk_init_loader_alias_retire_refusal.py`.

Those three campaigns must retain their separate scope; they are not executions
of the unchanged candidate image.

## Existing schema boundary

`tools/disk_init_runtime.mk:disk-init-runtime` calls
`tools/ensure_disk_init_runtime.py`. The old verifier
`tools/build_disk_init_runtime.py:verify_runtime` requires the original
`heptakernel.disk-init-runtime-build.v1` / `BUILT` report and exactly 101 native
objects. `disk_init_component_report` also selects paths from its `native`
member. Replacing `DISK_INIT_RUNTIME_REPORT` with the explicit current102 linked
report cannot satisfy that interface.

The current102 source/image/transport/cache APIs deliberately retain their own
schemas. `tests/disk_init_getcwd_owned_current_runtime_support.py:prerequisites`
fully verifies the explicit image and matching transport, and `observer_view`
provides only the physical/executable view required by unchanged observers. It
records `legacy_runtime_report=False`, the real 102-object inventory, and the
active `native_disk_init_getcwd_owned_frame` bridge. No fabricated `native` or
`BUILT` envelope is needed.

The transport verifier in
`tools/check_disk_init_getcwd_owned_current_transport.py:prove` recomputes all
29 transport bindings, 25 observer call sites, and all four complete stack
proofs on both image formats. Of the binding functions, 26 are unchanged and
three are exact source-derived current adaptations. This positive proof does
not by itself execute each original mutation/control cohort in the 82-target
list. Existing current callback controls and owned-getcwd controls retain
only their recorded scope; this audit does not count them again.

## Minimum interfaces, without rewriting original oracles

1. **Explicit consumer selection.** Each current consumer receives an image
   report and matching transport report, verifies both before and after use,
   then passes the checked observer view directly to the original functions.
   Keep the original default/legacy command separate until promotion gates
   and the CI aggregation schema have been deliberately satisfied.
2. **Component receipts.** Reuse the real retained101 ancestor and preserved
   receipt chain. The C targets do not need a fake current runtime envelope.
   Their provider receipts must be byte-bound to the first 101 inventory
   entries. The seven owned caller targets (69, 71, 73, 75, 77, 79, 81) execute
   the retained `usercopy_frame_report` caller at slot 75. They must not be
   relabelled as executions of the appended active caller at slot 101.
3. **Host input selection.** `test_disk_init_pmm.py:main`,
   `test_disk_init_user_memory_claim.py:main`, and
   `test_disk_init_anon_coordinator.py:main` already accept a real
   `--build-report`, with explicit component-only/`actual_runtime_graph=False`
   scope. `disk_init_exec_prepare_build_support.py:retained_native_providers`
   and `disk_init_memory_start_build_support.py:retained_native_providers`
   already select exact source/object bytes from a real native inventory;
   their CLI wrappers still demand the old runtime envelope. Other H entries
   retain old runtime verification gates. Candidate bindings must be checked
   separately from host execution of these components.
4. **Static controls.** `test_disk_init_boot_stack.py:run_controls` consumes
   only `executable` and `physical_binding` from its JSON input; a separately
   identified, verified current observer view can supply them without changing
   its control bodies. The syscall/fault `run_controls` functions in
   `test_disk_init_syscall_exit_stack.py` and `test_disk_init_fault_stack.py`
   first run the old verifier; syscall controls also select a 100/101 schema.
   They require an explicit current prerequisite boundary and the current
   stack checker, while preserving each mutation, expected refusal and scope.
   The I targets' owner-chain selectors similarly need the real ancestor,
   not a synthetic current `native` field.
5. **Unchanged-image guest profiles.** Keep the original program generators,
   independent `expected` functions, frame dumpers, `run_case`, and `observe`
   functions. Add explicit profile contracts, current image/transport
   preconditions, actual launch/QMP/dump binding, source/tool/artifact closure,
   and saved-state replay under a distinct current schema. Ordinary normal and
   readonly share the existing current consumer; readonly uses its actual
   `--readonly-media` path. Owned-fstat is the first explicit owned-page profile.
   Owned-pio is the next direct reuse of
   `tests/test_disk_init_owned_pio_runtime.py:run_case/observe/predictions` and
   `tests/disk_init_owned_pio_runtime_support.py:user_program/expected/plan`.
   It needs retained slot75 and active slot101 caller contracts and complete
   provider text/rel32 binding in both ELF64 and ELF32, not only provider names.
6. **Variant/fixture campaigns.** The CR3 and alias-retire builders hardcode the
   old boot source and old native linker inventory. They need explicit current
   source/inventory selection and current transport checks while preserving
   `test_only_caller_variant=True` and `standard_caller_binding_claimed=False`.
   Arena-entry can bind its two original component objects to current retained
   inventory while remaining a separate-image component campaign.
7. **Cache and aggregation.** The original cache target rejects explicit input
   and is not a test of `ensure_disk_init_getcwd_owned_current.py`. Use the
   current four-stage build/verify/transport/verify cache and its genuine hit
   validation. The workflow's report schemas, native counts and source/image
   identities must be updated through explicit per-kind inputs; passing an
   old 101 report under a new label would not promote the candidate.

## Complete target inventory

The numeric order below is the workflow order. Each path is the actual CLI
entry from the Make recipe. All targets currently inherit their recipe's
existing prerequisites; the class describes the substantive input, not an
unexecuted success claim.

| # | Target | Class | Original CLI entry |
| ---: | --- | :---: | --- |
| 1 | `test-native-disk-init-callback-observe` | C | `tests/test_disk_init_callback_observe.py` |
| 2 | `test-disk-init-callback-observe-transport` | C | `tests/test_disk_init_callback_observe_transport.py` |
| 3 | `test-disk-init-callback-observe-binding` | I | `tests/test_disk_init_callback_observe_runtime_binding.py` |
| 4 | `test-native-disk-init-exit-publish` | C | `tests/test_disk_init_exit_publish.py` |
| 5 | `test-disk-init-exit-publish-transport` | C | `tests/test_disk_init_exit_publish_transport.py` |
| 6 | `test-disk-init-exit-publish-binding` | I | `tests/test_disk_init_exit_publish_runtime_binding.py` |
| 7 | `test-disk-init-syscall-exit-stack` | I | `tests/test_disk_init_syscall_exit_stack.py` |
| 8 | `test-native-disk-init-fault-publish` | C | `tests/test_disk_init_fault_publish.py` |
| 9 | `test-disk-init-fault-publish-transport` | C | `tests/test_disk_init_fault_publish_transport.py` |
| 10 | `test-disk-init-fault-publish-binding` | I | `tests/test_disk_init_fault_publish_runtime_binding.py` |
| 11 | `test-disk-init-fault-stack` | I | `tests/test_disk_init_fault_stack.py` |
| 12 | `test-disk-init-paging-start-binding` | I | `tests/test_disk_init_paging_start_runtime_binding.py` |
| 13 | `test-native-disk-init-paging-start` | C | `tests/test_disk_init_paging_start.py` |
| 14 | `test-disk-init-anon-start-binding` | I | `tests/test_disk_init_anon_start_runtime_binding.py` |
| 15 | `test-native-disk-init-anon-start` | C | `tests/test_disk_init_anon_start.py` |
| 16 | `test-disk-init-pages-start-binding` | I | `tests/test_disk_init_pages_start_runtime_binding.py` |
| 17 | `test-disk-init-context-start-binding` | I | `tests/test_disk_init_context_start_runtime_binding.py` |
| 18 | `test-disk-init-stack-start-binding` | I | `tests/test_disk_init_stack_start_runtime_binding.py` |
| 19 | `test-disk-init-resource-layout` | I | `tests/test_disk_init_resource_layout.py` |
| 20 | `test-disk-init-arena-entry` | G | `tests/test_disk_init_arena_entry.py` |
| 21 | `test-disk-init-boot-stack` | I | `tests/test_disk_init_boot_stack.py` |
| 22 | `test-native-disk-init-exec-fetch` | H | `tests/test_disk_init_exec_fetch.py` |
| 23 | `test-native-disk-init-exec-prepare` | H | `tests/disk_init_exec_prepare_build_support.py`; `tests/test_disk_init_exec_prepare.py` |
| 24 | `test-native-disk-init-exec-start` | C | `tests/test_disk_init_exec_start.py` |
| 25 | `test-disk-init-exec-start-binding` | I | `tests/test_disk_init_exec_start_runtime_binding.py` |
| 26 | `test-disk-init-exec-fetch-runtime` | G | `tests/test_disk_init_exec_fetch_runtime.py` |
| 27 | `test-native-disk-boot-memory` | S | `tests/test_disk_boot_memory.py` |
| 28 | `test-native-disk-init-user-paging` | H | `tests/test_disk_init_user_paging.py` |
| 29 | `test-native-disk-init-descriptors` | H | `tests/test_disk_init_descriptor_tables.py` |
| 30 | `test-native-disk-init-elf-pages` | H | `tests/test_disk_init_elf_pages.py` |
| 31 | `test-native-disk-init-user-context` | H | `tests/test_disk_init_user_context.py` |
| 32 | `test-native-disk-init-elf-layout` | H | `tests/test_disk_init_elf_layout.py` |
| 33 | `test-native-disk-init-start-stack` | H | `tests/test_disk_init_start_stack.py` |
| 34 | `test-native-vfs-fstat` | S | `tests/test_x86_vfs_fstat.py` |
| 35 | `test-disk-init-runtime-cache` | K | `tests/test_disk_init_build_cache.py` |
| 36 | `test-native-vfs-frame-bridge` | H | `tests/test_vfs_frame_bridge.py` |
| 37 | `test-disk-init-runtime` | G | `tests/test_disk_init_runtime.py` |
| 38 | `test-disk-init-runtime-readonly` | G | `tests/test_disk_init_runtime.py` |
| 39 | `test-disk-init-process` | G | `tests/test_disk_init_process.py` |
| 40 | `test-disk-init-cr3-refusal` | G | `tests/test_disk_init_cr3_refusal.py` |
| 41 | `test-disk-init-stop-paths` | G | `tests/test_disk_init_stop_paths.py` |
| 42 | `test-disk-init-timer` | G | `tests/test_disk_init_timer.py` |
| 43 | `test-native-disk-init-pmm` | H | `tests/test_disk_init_pmm.py` |
| 44 | `test-native-disk-init-memory-admit` | C | `tests/disk_init_memory_admit_build_support.py`; `tests/test_disk_init_memory_admit.py` |
| 45 | `test-disk-init-memory-admit-binding` | I | `tests/test_disk_init_memory_admit_runtime_binding.py` |
| 46 | `test-native-disk-init-memory-start` | H | `tests/disk_init_memory_start_build_support.py`; `tests/test_disk_init_memory_start.py` |
| 47 | `test-disk-init-memory-start-binding` | I | `tests/test_disk_init_memory_start_runtime_binding.py` |
| 48 | `test-native-disk-init-user-memory-claim` | H | `tests/test_disk_init_user_memory_claim.py` |
| 49 | `test-disk-init-pmm-runtime` | G | `tests/test_disk_init_pmm_runtime.py` |
| 50 | `test-disk-init-loader-alias-retire-reference` | S | `tests/test_disk_init_loader_alias_retire_reference.py` |
| 51 | `test-disk-init-loader-alias-retire-refusal` | G | `tests/test_disk_init_loader_alias_retire_refusal.py` |
| 52 | `test-native-disk-init-anon-model` | S | `tests/test_disk_init_anon_model.py` |
| 53 | `test-native-disk-init-anon-ownership` | S | `tests/test_disk_init_anon_ownership.py` |
| 54 | `test-native-disk-init-anon-coordinator` | H | `tests/test_disk_init_anon_coordinator.py` |
| 55 | `test-native-disk-init-anon-zero-readers` | S | `tests/test_disk_init_anon_zero_readers.py` |
| 56 | `test-disk-init-anon-runtime` | G | `tests/test_disk_init_anon_runtime.py` |
| 57 | `test-disk-init-mprotect-runtime` | G | `tests/test_disk_init_mprotect_runtime.py` |
| 58 | `test-disk-init-mprotect-faults` | G | `tests/test_disk_init_mprotect_faults.py` |
| 59 | `test-native-disk-init-usercopy-plan` | S | `tests/test_disk_init_usercopy_plan.py` |
| 60 | `test-native-vfs-path-stat` | S | `tests/test_x86_vfs_path_stat.py` |
| 61 | `test-native-vfs-newfstatat` | S | `tests/test_x86_vfs_newfstatat.py` |
| 62 | `test-disk-init-path-stat-runtime` | G | `tests/test_disk_init_path_stat_runtime.py` |
| 63 | `test-disk-init-newfstatat-runtime` | G | `tests/test_disk_init_newfstatat_runtime.py` |
| 64 | `test-disk-init-usercopy-runtime` | G | `tests/test_disk_init_usercopy_runtime.py` |
| 65 | `test-disk-init-owned-fstat-runtime` | G | `tests/test_disk_init_owned_fstat_runtime.py` |
| 66 | `test-disk-init-owned-pio-runtime` | G | `tests/test_disk_init_owned_pio_runtime.py` |
| 67 | `test-disk-init-owned-stat-runtime` | G | `tests/test_disk_init_owned_stat_runtime.py` |
| 68 | `test-disk-init-owned-stat-metadata` | C | `tests/vfs_path_stat_support.py`; `tests/test_disk_init_owned_stat_metadata.py` |
| 69 | `test-disk-init-owned-path-caller` | C | `tests/test_disk_init_owned_path_frame.py` |
| 70 | `test-disk-init-owned-path-runtime` | G | `tests/test_disk_init_owned_stat_runtime.py` |
| 71 | `test-disk-init-owned-open-caller` | C | `tests/test_disk_init_owned_open_frame.py` |
| 72 | `test-disk-init-owned-open-runtime` | G | `tests/test_disk_init_owned_open_runtime.py` |
| 73 | `test-disk-init-owned-iovec-caller` | C | `tests/test_disk_init_owned_iovec_frame.py` |
| 74 | `test-disk-init-owned-iovec-runtime` | G | `tests/test_disk_init_owned_iovec_runtime.py` |
| 75 | `test-disk-init-owned-piov-caller` | C | `tests/test_disk_init_owned_piov_frame.py` |
| 76 | `test-disk-init-owned-piov-runtime` | G | `tests/test_disk_init_owned_piov_runtime.py` |
| 77 | `test-disk-init-owned-piov2-caller` | C | `tests/test_disk_init_owned_piov2_frame.py` |
| 78 | `test-disk-init-owned-piov2-runtime` | G | `tests/test_disk_init_owned_piov2_runtime.py` |
| 79 | `test-disk-init-owned-fionread-caller` | C | `tests/test_disk_init_owned_fionread_frame.py` |
| 80 | `test-disk-init-owned-fionread-runtime` | G | `tests/test_disk_init_owned_fionread_runtime.py` |
| 81 | `test-disk-init-ioctl-cloexec-caller` | C | `tests/test_disk_init_ioctl_cloexec_frame.py` |
| 82 | `test-disk-init-ioctl-cloexec-runtime` | G | `tests/test_disk_init_ioctl_cloexec_runtime.py` |

## Qualification limits

This audit launches no compiler, native workload, or guest. Already-qualified
identical ELF bytes do not require another owned-getcwd four-case run merely
because the files were copied or freshly rebuilt. New campaign results must
retain their actual source, image, tools and execution receipts. These 82
interface obligations are a bounded current-image promotion audit; they are not
a claim of full Linux compatibility or completion of the larger rewrite.
