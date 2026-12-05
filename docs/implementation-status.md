# Integrated implementation status

The target remains the complete Linux 7.3.4 source, behavior, ABI, architecture
and platform scope pinned in `compatibility/coverage.json`. All 17 whole-system
gates and 422 x86-64 syscall obligations remain in scope. The gate aggregator
continues to report HOLD until their full requirements are met.

## December 5 execution checkpoint

The current integrated tree adds actual native CPL3 entry, canonical open-file
objects and Linux-compatible bounded memory permissions, plus one native
Ethernet endpoint. The corresponding commits and source-bound evidence are:

| Area | Published change and actual scope | Evidence |
| --- | --- | --- |
| Initial user entry | Native MSR configuration and IRET enter real VFS and anonymous-memory user programs; preserved-register syscall/exception returns still use assembly | `validation/guest-anon-native-entry-20261205/` and `validation/native-vfs-entry-20261205/` |
| Open-file lifetime | `8cd8b35` composes dup2/dup3 replacement, shared OFD reference accounting and final reclamation with real mixed I/O | `validation/native-guest-open-replace-20261205/` |
| Memory protection | `665a1ed` supports initial/changed R, RW, NONE, RX and RWX protections in the bounded anonymous mapping profile; real execution succeeds only after execute permission is granted | `validation/guest-anon-execute-20261205/` |
| Neighbor Discovery | `b0891cb` implements owned-address NS/NA in HIA and typed multicast filtering, including DAD flags and readback rollback | `validation/native-ndp-20261205/` |
| Mixed packet path | `f5f8bcf` runs ARP, UDP, ICMPv6 and NDP through one native entry on one e1000; an adaptive peer learns the MAC from the actual NA before constructing Echo | `validation/native-ndp-endpoint-20261205/` |

The executable-memory checkpoint has 56 native-entry and 40 legacy-entry
PC/Q35 cases, 69 raw Linux syscall comparisons and 17 real host protection
fault probes. Its normal CPL3 program executes 73 syscalls and 17 exact
faults. The mixed network checkpoint has 7,542 accepted and 13,409 refused
host cases, 81 guarded calls and 18 actual device runs; each normal device
stream receives 193 frames and returns 97 byte-exact replies. Four adaptive
peer runs additionally demonstrate address learning followed by Echo.

These are bounded behavioral results. `compatibility/coverage.json` now
links them to the relevant IN_PROGRESS gates, with no whole gate or complete
syscall obligation marked verified. The mechanical closure check still exits
2/HOLD with 17 pending gates, 422 pending syscall obligations, incomplete
inventory and explicit non-HIA target sources. Its exact manifest and source
identities are recorded in `validation/full-closure-native-progress-20261205.json`.

Remote Actions for these newest commits were still queued at inspection;
`validation/ci-queue-20261205.json` records the actual run IDs and status.
Earlier successful CI below applies only to its stated historical candidate.

### Next concrete integration blockers

The pinned compiler exposes a five-scalar initial IRET terminal and a full
kernel-frame restore, but does not expose full preserved-register CPL3 return.
The initial IRET contract also excludes RF-bearing fault frames. Native
syscall/exception return therefore requires a qualified compiler extension
and real register/fault tests; replacing it with a hidden assembly trampoline
would not close HIA purity.

The current file path still needs general executable-file loading, complete
old-image teardown and fallible exec rollback. Network integration still needs
discovered device resources, asynchronous receive/IRQ handling, a neighbor
cache, sockets and routing. Memory ownership, scheduler/process semantics,
persistent storage, security, all baseline architectures/drivers and upstream
workloads remain part of the original full target.

## Integrated implementation

The advanced guest line from #391, raw descriptor duplication from #432,
descriptor flags from #430, cumulative networking from #426 and the
privileged scheduler/kernel profile line from #303 now share one tree. Their source histories are preserved. This resolves the integration gap
between the previously separate guest, FD and network implementation lines.

| Area | Executed implementation | Current evidence |
| --- | --- | --- |
| Memory and boot | Native HIA allocator, COW transitions, physical copy/zero, ELF materialization and page-table changes | Independent model/guard checks and actual PC/Q35 guests |
| Task switching and reads | Real PIT A/B/A CPL3/CR3 transitions; native descriptor routing, file-state update and pre/post publication checks | 11 inherited guest targets, 132 PC/Q35 observations |
| Guest FD lifetime | Native close/borrow/reissue and occupied descriptor replacement under exclusive ownership | 18 close and 6 alias QEMU cases, with Linux host oracles |
| Coordinated descriptor flags | New native `F_DUPFD`, `F_GETFD`, `F_SETFD`, `F_DUPFD_CLOEXEC`; destination row and flags initialized in one call | 43,669 model calls, 24 protected calls, 90 raw Linux comparisons and 9 compiled controls |
| Coordinated descriptor lifecycle | New native close, dup2 and dup3 publish descriptor and flag generations together; occupied replacement and same-fd semantics | 17,280 model calls, 6,144 persistent steps, 172 raw Linux comparisons, 18 protected calls and 10 compiled controls |
| Native CLOEXEC sweep | Full-table preflight closes flagged rows and emits exact OFD release records; late refusals preserve all state | 1,179 model calls, 610 idempotence checks, 20 protected calls; 8 actual Linux exec images verify 64 closes and 64 survivors |
| Guest fcntl composition | 34 actual CPL3 calls exercise native fcntl, shared-cursor reads and close/reuse; all preserved GPRs checked | PC/Q35 positive and six hostile images; complete text of 23 native objects bound to final images |
| Guest descriptor and ELF transition | Actual close/dup2/dup3, native user copy, CLOEXEC sweep and native ELF materialization lead from A into distinct ELF B | 36 CPL3 calls; 26 PC/Q35 runs including 12 controls; 35 Linux raw calls and a real exec; 29 native objects per image |
| Privileged native adoption | Separate reproducible kernel compiler; actual HIA typed PIC EOI in PIT, CPL3 and private-CR3 paths; cumulative native scheduler sources integrated | 202 primitive hardware cases, 32 native EOI guests and 24 legacy guests; separate RF emulator blocker retained |
| Network protocol components | 39 native HIA checksum, IPv4/IPv6, ICMPv6 and bounded TCP components | 38 suites; all 39 sources independently verified and native objects reproduced; 274 mutation controls |

## Native execution added on 2026-12-04

The integrated history was merged to main through #433. Subsequent increments
were published directly after their source-bound validation. The following
completed work extends the earlier integration table; counts belong to their
individual campaigns and should not be added as disjoint system coverage.

| Area | Executed behavior | Retained evidence |
| --- | --- | --- |
| Multi-arena physical allocation | One native bitmap owner across 1–32 disjoint arenas; real frame writes, release and reuse | 7,753 model calls, 314 guarded calls, four compiled controls; 10 PC/Q35 runs in `validation/pmm-multi-arena-*-20261204.json` |
| Firmware-driven initialization | Native two-pass E820 admission and reservation carving; no allocator publication on preflight failure | 2,861 model calls, 362 guarded calls, five mutants and allocator interoperation in `validation/pmm-multi-init-native-20261204.json` |
| Raw loader map to owned frames | HIA parses actual variable-length Multiboot records, then initializes the multi-arena allocator | 2,263 parser calls, 374 guards, four mutants; 18 PC/Q35 runs allocate 985 or 2,008 real frames, preserving seven reserved sentinels; `validation/multiboot-mmap-*-20261204.json` |
| PIC/PIT programming | Typed native port I/O replaces the configuration bridge in the qualified guest variants | 58 PC/Q35 observations, ten profile refusals and 32 original EOI regression cases; `validation/native-pic-pit-20261204/` |
| IDT and TSS activation | Actual LIDT and LTR after native admission; independent SIDT, STR and busy-descriptor checks | 74 IDT and 88 TSS campaign observations, with real omitted-instruction controls; `validation/native-idt-pic-pit-20261204/` and `validation/native-tss-idt-pic-pit-20261204/` |
| Live CR3 switching | Actual native CR3 writes between the two owned task roots, with IF/old-root/physical-width admission | 110 PC/Q35 observations and 24 profile refusals; `validation/native-cr3-switch-20261204/` |
| Sequential user I/O | Actual variable-length CPL3 read/write with staged user-copy and file-state publication | 43 calls, 25 native objects, 28 PC/Q35 cases, six compiled controls and 34 matching Linux calls; `validation/native-guest-io-20261204/` |
| Positional user I/O | Actual pread64/pwrite64 use R10 offsets while preserving shared file cursors | 40 calls, 28 native objects, 30 PC/Q35 cases, six compiled controls and 36 matching Linux calls; `validation/native-guest-pio-20261204/` |
| Device DMA and packet replies | Native e1000 MMIO/descriptor ownership plus native Ethernet echo; an external peer supplies packets after readiness | 4,559 byte-model calls and 24 device cases; both boards return 40 exact replies; `validation/net-e1000-native-20261204/` and `validation/net-e1000-dma-20261204/` |
| Fixed owned Ethernet/ICMPv6 device path | Native Ethernet admission and encapsulation compose the unchanged IPv6 echo body; independent native RX recycle and TX completion handle drops with divergent indices | 4,840 host calls, ten protected-page calls and 50 device scenarios; PC/Q35 each consume 81 fresh frames, return 41 exact replies and prove 40 drops with subsequent valid reply fences; `docs/net-ipv6-native.md` |

Task retirement now rejects duplicate TID ownership before publication. The
build recipes also refuse unresolved native symbols before publishing output
objects. Their exact regression receipts are
`validation/x86-task-lifecycle-identity-20261204.json` and
`validation/build-publication-20261204.json`.

The native per-CPU/lease/page-ownership line includes bounded actual two-CPU
campaigns. Those contracts are retained alongside the predominantly single-CPU
user/file/device fixtures; general SMP composition remains unfinished.

### Exact commit CI and whole-target state

At remote commit `4585af848764e674f536423f1d21197537e02224`, all **108 push
workflows and one dynamic check** completed successfully. This verifies the
main-branch trigger repair and that exact candidate, not subsequent commits.
Run IDs, URLs, events, attempts and conclusions are in
`validation/main-ci-4585af84-20261204.json`.

The subsequent e1000 tree is
`72b95c18d0dd3dd64ca3352faa1edf03b04d5c2b`, published as
`c9d8d6fa29e37f7fdf384e3fd53d8362d5544804`. An isolated Git archive of that
tree was checked without concurrent working-copy changes. It contains **233
HIA sources and 19 non-HIA target files under src/arch**. All **17 whole-system
gates and 422 complete syscall obligations remain pending**. The command exits
2/HOLD, recorded in `validation/full-closure-2e2ecf7-20261204.json`. Auxiliary
assembly fixtures also remain explicit non-HIA execution/observation bridges.

The original RF-frame emulator discrepancy remains recorded. e1000 TIPG
readback and physical wire timing are also unqualified because the tested
QEMU model omits that register; the native programming write remains present.

The original foundation replay used the source tree
`359e7edb10490cbd5c970803290ec56ece7315c4`, published as
`049c19c6240749a2c8f7f1c5c12b9909f3d01f7b`. It passed 10,331 allocator calls,
76 guarded calls and the final 123-case boot matrix, as well as the guest
campaigns above. Boot prerequisite campaigns ran as actual make dependencies.
The networking replay and compiler/artifact identities are recorded separately
in `validation/network-integration-20261203.json`. The new descriptor and
user-mode composition reports are in `validation/native-fd-table-ops-20261203.json`,
`validation/native-fd-exec-close-20261203.json` and
`validation/guest-fcntl-20261203.json`.

The network integration also fixes a test-artifact defect: GNU objcopy section
inspection could rewrite its input before its hash was reported. The checksum
test now uses a separate inspection output and verifies the original native
object/shared library remain unchanged. The native machine text is unchanged.

## Work still required for the full target

1. Continue adopting the integrated privileged HIA backend beyond the executed
   PIC/PIT, IDT, TSS and CR3 paths. Resolve the recorded QEMU RF frame discrepancy
   and replace the remaining syscall-setup, entry and bootstrap bridges.
2. Extend the executed sequential/positional I/O and descriptor/ELF paths to
   dynamic opens, general process-owned FD/OFD lifetime, general exec semantics,
   old-image removal and fallible loader rollback. The existing ELF transition
   uses an explicit private opcode and a pre-admitted second image. Extend
   native physical allocation into general user mmap/munmap ownership.
3. Compose the executed device DMA queues with the native protocol components,
   IRQ delivery and actual guest socket data flow. Qualify dynamic resource
   allocation, IOMMU isolation and physical devices.
4. Complete memory ownership/concurrency, scheduler/process lifecycle, signals,
   security isolation, persistent VFS/storage and all architecture/driver
   requirements in the original ledger.
5. Integrate the complete pinned source/Kconfig/UAPI inventory and run upstream
   tests and unmodified userspace on the same frozen kernel candidate.

Component reports remain scoped to their actual execution. Neither a green
component workflow nor the new integration tree satisfies the full Linux gate
by itself. Experimental compiler profiles must keep their own exact source,
compiler, verifier and image identities until adoption is qualified.
