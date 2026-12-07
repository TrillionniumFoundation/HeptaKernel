# Native one-call openat: retained execution evidence

Status: **PASS for the bounded native openat increment**. Full Linux acceptance
remains **HOLD**. The production source, host qualifier, both isolated guest
fixtures, final Make invocation and all original observations are retained.
The existing shared arch sources and the original raw-capture/file-exec guard
are unchanged.

## What actually ran

The final invocation ran these three main Make targets concurrently, each in
its own output directory, and exited 0:

- `test-vfs-open-syscalls`
- `test-guest-native-vfs-open-syscalls`
- `test-guest-native-vfs-open-exec`

The host campaign executed 6,045 native differential calls, 64 protected-memory
calls, 138 native openat calls paired with real Linux behavior within 384 raw
syscall operations, and 16 independently compiled semantic controls. Original
path/canonical/install/truncate/exec-gate modules were compiled and used for
the staged comparison; full canonical and user buffers were compared, and
negative returns required an unchanged state. Every compiled control returns
normally and differs in a specific result or canonical byte.

The basic guest campaign ran 12 positive PC/Q35 VMs across six existing VFS
workloads. It observed 918 real raw SYSCALL captures/returns and 150 calls to
the new native owner. It also ran six compiled controls on both machines:
12 detected controls, 398 captures/returns, 112 openat calls, 94 scalar calls
and 68 lifecycle calls. A deliberately omitted O_TRUNC clear is checked
against its independently predicted full bad state and the real guest's state
failure; arbitrary crashes do not qualify.

The raw file-exec campaign ran 20 positive PC/Q35 VMs: normal single exec,
alpha→beta→alpha reexec, and the existing materialization/CAS/CLOEXEC-stage
refusal-and-retry cases. It observed 1,292 raw captures, 1,272 selected returns,
20 terminal exits, 44 successful canonical/page-table publications, 44
independent new-ELF entry snapshots and 694 later startup-snapshot reads.
All 300 native openat calls compare full 9024-byte states, exact register and
namespace packets, whole user pages and unchanged pin bytes. The executable
pin rejects 76 actual write or read-only-truncate opens with ETXTBSY.

Positive and control VM counts are separate. The original raw-exec terminal,
constructor, scalar/F_SETFD and lifecycle entries really participate in these
executions; their results are not inferred from another campaign's report.
Canonical F_DUPFD and the separately developed IO owner are not integrated
into these fixtures.

## Exact identities

| Item | SHA-256 |
| --- | --- |
| Production HIA source | `fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635` |
| Native openat text, 35,050 bytes | `cd84c0c74291546f868fee4380e5fb81aabcb2f685b6c4029cb74d2202aec6c2` |
| Final host report | `61ebee0c47f1416d1d3fc167cc7ba840dd240ce5476345227616f1a614f640bc` |
| Final basic guest report | `aca1a094878ac75ae8ea5b7aa0d16b56282bcf2019c89ff4ee1781bdb5f60f52` |
| Final exec guest report | `42e83c5a8ef9c845de1631ff693afe08b4b084ee8e977efe80f75cdcd45ef50c` |
| Original archive | `194e4d0ed4c13fd186d4227ce8f5038abb47db0e68c8beb05029da16cf9f2e92` |
| Uncompressed artifact manifest | `0d184d2fe20ff6ba6c90dbe983cd237882b2d7fb9bb9a399a84cceeb3031555d` |
| Summary | `f0ce540b468a90d17f9868a855065b76fc1851e8a31de45be678009efee86bd3` |

`summary.json` records all nine new source/helper/fixture/mk/doc hashes, the
final main Makefile and CI hashes, exact toolchain receipts and execution-tool
identities. Host/basic/exec reports freeze 25/139/160 runtime input paths,
respectively. Every input was read again after execution; the main Makefile,
CI, mk and documentation hashes also match their pre-execution values.

## Archive and independent reread

`originals.tar.xz` is 1,540,776 bytes. It contains **2,630 payload files plus
one manifest**; their uncompressed total, including the manifest, is
188,182,137 bytes. Every archived entry was extracted and compared with its
original bytes and manifest length/SHA-256 before this evidence was frozen.

The archive includes:

- Final host objects, shared objects, original compiled comparators, mutant
  sources/objects, readonly-guard results, real Linux trace and running ELF.
- All final guest serial logs, interrupt traces, raw frame/state/user streams,
  process commands/results, ELF64 images, ELF32 Multiboot images, original
  HIA objects, generated fixtures and all runtime source inputs.
- Each literal isolated fixture derivation, its before/after source bytes,
  and the raw-exec-then-open derivation chain. For all six ordinary profiles,
  the new macro disabled preserves normalized preprocessor bytes exactly.
- Kernel and syscall-capture qualification reports and all seven artifacts
  for each toolchain, Core compiler bytes, actual QEMU identity and launcher,
  final Make command/log, integration snapshot and packaging script.
- An additional post-execution source→object→ELF64→Multiboot32 reread for all
  12 basic/control linked builds and all 10 exec builds. Every production
  guest openat text matches the host native text. All 22 host object/shared
  pairs and their corresponding source bytes were separately checked again.
- All four development campaigns, with their exact inputs and raw outputs.
  Development repeats receive no additive qualification credit.

The initial development Linux pin probe received EACCES while trying to open
the executor's executable for writing, before the intended ETXTBSY check.
Its FAIL report, stderr, actual compiled objects and exact earlier observer
source are retained. The corrected worker copies a real ELF into a private
writable executable, launches that exact copy, observes the live executable,
performs the pin checks and terminates the child. Production HIA bytes are
identical across the failed probe, corrected development run and final run.

## Scope retained in the evidence

The ABI is immutable `saved128 + namespace96`, read-only admitted user4096,
and exclusive canonical8992 or canonical9024. Wrong shapes fail before any
payload read; unknown correctly shaped syscall numbers read only word zero.
All bounded admission and publication happens in HIA, including complete
namespace validation, lowest FD/OFD allocation, generation checks, original
pin validity, ETXTBSY and O_TRUNC. There is no state-tail scratch allocation.

The bridge still copies the 224-byte immutable packet, passes three views,
sign-extends EAX and emits independent observations. The outer syscall
switch, loader coordination and observers retain assembly. User-pointer fault
recovery, broad namespaces, scheduling, signals, general TLS and SMP are
outside this increment. The GS selector observation is distinct from real
GS-base MSR and restored-descriptor/kernel-stack evidence.

The host Linux worker records three pathname-first/full-capacity differences
on its host kernel explicitly. Those differences are not counted as matching
results, and bounded generation exhaustion is not claimed as a Linux ABI.
See `docs/native-vfs-open-syscalls.md` and the compressed reports for the
complete error order, compiler bounds and reproduction commands.
