# Native HIA heap coordinator qualification

The isolated coordinator composes the original initializer, plan/finish,
combined ownership guard, physical allocator, heap shadow, physical zeroing
and heap publisher. HIA implements the coordinator and all seven providers;
the architecture fixture supplies boot, syscall entry, return and observation.

The source checkpoint `23d7cc386a4e68c3764e057e0a5c3f048875eece` completed
four real PC/Q35 guest histories. They observed 94 ring3 raw brk syscalls,
28 physical transactions, 20 cleared pages, 16 released pages and eight real
page faults. Complete ownership, paging and all 32 physical-pool pages were
checked against the input-only reference and independently reread from saved
artifacts. The separate ordinary campaign completed 191 native calls and six
continuous byte histories without entering a privileged terminal.

These results belong to that exact source and its original receipts. The
following entry points add repeatable execution and CI; their source preflight
does not claim another guest campaign. Full Linux acceptance remains HOLD.

## Fresh reproduction

Use the original released compiler profiles and a qualified QEMU executable.
The QEMU argument must be an absolute path to the exact retained wrapper or
the qualified QEMU binary. The direct binary has SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
Both launch modes preserve the original executable identity check.

Run from the repository root with fresh output directories:

~~~sh
make --jobs=2 test-native-brk-coordinator \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/link-disjoint-compiler \
  HEPTA_VM_VIEWS_COMPILER_DIR=/absolute/path/to/vm-views-compiler \
  QEMU=/absolute/path/to/qualified-qemu
~~~

The dependency graph builds one fresh eight-object native graph. The ordinary
and physical campaigns then consume that same saved native report. Their
output directories are separate. The original per-guest 180-second timeout
and stack capacity rules are unchanged.

The output variables are `DISK_INIT_BRK_COORDINATOR_NATIVE_OUTPUT`,
`DISK_INIT_BRK_COORDINATOR_HOST_OUTPUT` and
`DISK_INIT_BRK_COORDINATOR_GUEST_OUTPUT`. Their defaults are
`build/brk-coordinator-native`, `build/brk-coordinator-host` and
`build/brk-coordinator-guest`.

## Saved verification and CI

`make verify-native-brk-coordinator` rereads the complete host and guest
artifacts without compiling, loading native libraries or starting guests.
It has no dependency on the fresh-build target.

The dedicated workflow rebuilds the unchanged Core, kernel, borrowed-view
and VM-view compiler profiles, installs the pinned QEMU packages, runs both
campaigns and records a combined source-bound receipt. The recorder verifies
the exact Git commit and clean tree before and after rereading all evidence,
and requires the native, host and guest reports to identify the same native
graph. Original artifacts are uploaded even if execution fails.

The CI receipt retains the 191 ordinary calls and the actual four-guest
counts. Its own new-native-call and new-guest counts remain zero.
It never modifies the original reports.

## Remaining default-runtime integration

The dedicated component does not install syscall12 in the default disk
runtime. The heap publisher already supports both the 1536-byte heap request and
its legacy 128-byte anonymous-publication path. It uses the same admitted
`native_disk_init_anon_publish` terminal as the existing anonymous publisher.
A combined image must explicitly replace and rebind that target, or use a
separately admitted distinct target. Replacement requires fresh evidence for
the legacy physical path as well as the heap path and changes the whole
runtime image identity. The attach path
also upgrades the context to version2. Every anonymous mapping, permission,
unmap, physical-allocation and user-copy consumer must agree on that combined
ownership state before runtime activation.

Accepted ELF range custody, real version2 user-copy behavior, complete default
call-graph stack bounds and exact-source runtime regressions remain separate
requirements. Same-plan Linux brk observations are retained separately from
this physical component gate. No complete syscall or whole-system gate is
closed by this bounded component.
