# Reproducible anonymous bitmap component build

The independent build entry qualifies the eight real HIA objects used by the
bitmap anonymous coordinator. It restores the original compiler profiles,
compiles each subject object twice with an empty PATH, admits the five ordinary
providers with the native prelink, and checks the final linked text, relocation
bindings and component stack bounds.

## Run one complete build

Use a fresh absolute directory outside the checkout:

```sh
make -j4 -f tools/disk_init_anon_bitmap_component_v2.mk \
  HIA_ANON_BITMAP_ROOT=/tmp/heptakernel-anon-bitmap-component-v2-run1
```

The default target orders four operations through Make prerequisite edges:

1. Check the HIA source and ABI and freeze the complete source dependency set.
2. Restore core, views and disjoint profiles using the existing
   `run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools` entry.
3. Restore the complete original kernel and VM-views profiles with
   `restore_hia_kernel_vmviews_compilers.py --output`.
4. Compile and link the component, validate every original compiler profile,
   run the ordinary prelink and measure both entry stacks.

Both restorers validate their pinned archives and preserve the recorded file
bytes and modes. The kernel/VM-views restorer retains all 3,046 original profile
files. Restoration does not create fresh compiler qualification or subject
execution credit; the component build runs the existing profile validators.

The component follows its actual local module dependencies when collecting
source inputs. Importing a separate guest reader does not change that set.
The regression suite compares the standalone command and imported entry and
checks that an unrelated local module cannot alter the evidence inventory.

Source and component output directories must be fresh. A repeated invocation
with the same source/build paths refuses reuse. Existing restored tools can be
selected with `HIA_ANON_BITMAP_TOOLS` and `HIA_ANON_BITMAP_VM_TOOLS`; every fresh
component build revalidates all five compiler profiles. The source prerequisite
blocks restoration and building if it fails, including `make -j` calls
requesting several public targets together. The root Makefile and its default
runtime selection are unchanged.

The evidence root contains:

| Path | Contents |
| --- | --- |
| `source/report.json` | Source binding, frozen input identities and zero-execution guard result |
| `ordinary-tools/report.json` | Core/views/disjoint restoration and existing qualification readback |
| `kernel-vmviews-tools/restoration-report.json` | Complete original profile restoration receipt |
| `component/report.json` | Fresh compilations, native prelink, complete linked text and stack results |
| `component/component-stack.json` | Separate init and syscall component budgets and measured chains |

## Source-only validation

The source target needs neither restored tools nor external execution:

```sh
make -f tools/disk_init_anon_bitmap_component_v2.mk \
  check-anon-bitmap-component-source \
  HIA_ANON_BITMAP_ROOT=/tmp/heptakernel-anon-bitmap-source-run1
```

An execution guard rejects process creation and native-library loading during
the source-only run. Its report records zero subject compiler calls, zero
prelink compiler calls, zero subject calls, zero privileged calls and zero
guest boots. A native command without all five compiler arguments fails before
creating its output directory. The build-entry regression suite exercises
actual process/native-loader refusal events and Make failure propagation:

```sh
python3 -I -S -B tests/test_disk_init_anon_bitmap_component_v2_build_entry.py
```

## CI and result scope

`.github/workflows/hia-disk-init-anon-bitmap-component-v2.yml` runs the same entry
on Linux, retains source, restoration and build outputs even when a step fails,
and watches the dependency directories plus both compiler capsules. The
workflow needs ordinary compiler/linker tools and does not require QEMU.

The component gate performs 16 subject compiler invocations, one prelink-gate
compilation and two ordinary prelink calls. The original component campaign
measured 55,792 of 65,536 bytes for init and 76,432 of 262,144 bytes for syscall
under the existing stack policy. Each fresh build recomputes those bounds.

No entrypoint of the eight kernel subject objects is executed by this gate.
`actual_subject_calls`, `actual_privileged_executions` and `guest_executions`
remain zero; successful compilation does not establish physical anonymous
memory behavior. Final guest image and entry stack qualification, physical
ownership, default runtime selection and full Linux acceptance remain separate
work. See the [original component evidence](../validation/native-disk-init-anon-bitmap-component-v2-20261227/README.md)
and the [phase handoff contract](native-disk-init-bitmap-anon-handoff-v1.md).
