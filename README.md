# HeptaKernel

HeptaKernel is a HIA implementation project targeting the complete Linux kernel
interface and platform scope at the pinned Linux 7.3.4 baseline. The repository
started empty on 2026-11-15.

The integrated implementation executes native HIA memory management, page-table
updates and bounded file operations in freestanding x86-64 QEMU guests. Its
two-task PIT fixture switches real CPL3 address spaces and exercises private
descriptor-backed reads. Native descriptor duplication/flags and IPv4/IPv6
protocol components also run against independent host oracles. Full Linux
compatibility and a completely HIA kernel remain unfinished.

## Implemented

- `src/kernel.hepta`: typed HIA Core v8 source, compiled directly to x86-64 by the
  pinned native HIA compiler. It implements initialization, physically aligned
  frame allocation, release, free-count queries, reserved-prefix protection and
  explicit failure results. There is no C allocator or hosted fallback.
- `src/e820_region.hepta`: an independently compiled native HIA validator for
  a proposed page arena against a supplied, canonicalized E820 map. It checks
  each entry, rejects overlapping enabled non-RAM regions, and never modifies
  the map. The QEMU boot bridge invokes it against actual loader-supplied E820
  records, but firmware provenance remains unverified.
- `src/arena_router.hepta`: a separately compiled native HIA component that
  verifies non-overlapping physical arenas and routes exact page ranges to
  their non-reserved region. Its native object runs on QEMU after E820
  admission, but persistent allocation ownership remains unimplemented.
- `arch/x86_64/boot.S`: an explicitly **non-HIA** Multiboot/long-mode bootstrap and
  independent boot-test observer. It parses bounded actual loader memory-map
  entries, calls the native HIA E820 checker before physical-page probes,
  and provides page tables, a stack, exception failure handlers and serial
  output while HIA lacks those target primitives.
- Independent tests: set-model traces, exact bounds and read-only guard pages,
  two QEMU machine configurations, actual physical-page readback, native
  E820 admission, bounded multi-arena routing, and broken-HIA negative controls.
- `src/vfs_fd_fcntl.hepta`: one native operation for `F_DUPFD`, `F_GETFD`,
  `F_SETFD` and `F_DUPFD_CLOEXEC`. Duplicate publication initializes the new
  descriptor's generation-bound flags, including reuse after native close.
  The host comparator issues real Linux raw syscalls and checks shared file
  offsets and independent descriptor flags.
- The integrated guest line includes real PIT-driven A/B/A address-space
  switching, native FD routing, native RAM-file reads and native pre/post
  snapshots. Guest close and descriptor replacement fixtures exercise actual
  CPL3 SYSCALL/SYSRETQ and observe shared backing lifetime and cursor behavior.
- Native networking includes stream checksums, IPv4/IPv6 packet admission,
  ICMPv6 echo and bounded TCP receive/send/ACK state transformations. The
  independent suites cover supplied packet buffers and persistent bounded
  state; device RX/TX and guest socket routing remain implementation work.
- A fixed upstream source/ABI ledger and a full-acceptance command that continues
  to report `HOLD` while any required implementation or evidence is missing.

## Build and verify

Requirements: Linux x86-64 host, the pinned native HIA compiler, GNU binutils,
GNU make, Python 3 for host test orchestration, and QEMU system x86.

```sh
make HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
make test HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
make test-vfs-fd-fcntl HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
make full-acceptance
```

The last command currently exits with status 2 (`HOLD`). It is a separate
whole-project requirement, not the success status of the component tests.
The source-bootstrap recipe and CI are in [docs/build.md](docs/build.md).

## Evidence and boundaries

The initial native campaign passed 9,895 allocator ABI calls, including 32 fixed
random traces, plus a separate guard-page campaign. Later commits add native
E820 and multi-arena routing checks; inspect each exact-commit CI receipt for
current counts, QEMU negative controls and object identities. Two QEMU configurations
passed the boot fixture; an always-success stub and an out-of-bounds HIA program
both entered the explicit guest failure path. Source/object/image hashes and
the exact observed commands are retained in [validation/](validation/).

The current integrated guest fixtures use exclusive ownership and a single CPU.
They exercise bounded user execution and syscall register conventions; general
process lifecycle, Linux ABI coverage, SMP ownership, persistent filesystems,
device networking and the driver/platform matrix remain open. The assembly
bridge remains part of the unfinished HIA work. The complete target and current
integration evidence are summarized in [docs/implementation-status.md](docs/implementation-status.md).

- [Initial audit and full target](docs/initial-audit.md)
- [Allocator ABI and invariants](docs/allocator.md)
- [HIA E820-region admission contract](docs/e820-region.md)
- [Native HIA multi-arena router contract](docs/arena-router.md)
- [Build and test instructions](docs/build.md)
- [Full compatibility ledger](compatibility/coverage.json)
- [Ordered implementation backlog](docs/next-steps.md)
- [Native descriptor flags and duplication](docs/vfs-fd-fcntl.md)

Kernel implementation authored here uses GPL-2.0-only. Reference files under
`third_party/linux/` retain their upstream notices; see [NOTICE](NOTICE).
