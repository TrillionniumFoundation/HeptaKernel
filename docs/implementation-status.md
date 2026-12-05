# Integrated implementation status

The target remains the complete Linux 7.3.4 source, behavior, ABI, architecture
and platform scope pinned in `compatibility/coverage.json`. All 17 whole-system
gates and 422 x86-64 syscall obligations remain in scope. Full Linux acceptance
is **HOLD**; no complete gate or syscall obligation has been marked verified.

## December 5 execution checkpoint

The latest implementation checkpoint is `bf164675`, following the native full
integer-register return in `0672e0e`. Published source and original test
reports now establish these bounded paths:

| Area | Published change and actual scope | Evidence |
| --- | --- | --- |
| User return compiler | `ec0457f` adds a separate locked native profile for a 160-byte full integer-register user frame, including RF-bearing fault frames | `validation/user-frame-integration-20261205.json` |
| Actual user return | `0672e0e` composes Core frame preparation and the native terminal for anonymous-memory SYSCALL and page-fault returns; selected observer code contains no IRET or SYSRET | `validation/guest-anon-native-return-20261205/` |
| Canonical files | `25cda91` adds existing-path O_TRUNC with Linux allocation ordering, zeroing and retained OFD cursors, on top of seek/ftruncate and dup2/dup3 reclamation | `validation/native-guest-open-otrunc-20261205/` |
| Memory protection | `665a1ed` covers initial/changed R, RW, NONE, RX and RWX permissions in the bounded anonymous mapping profile, with real execution and protection faults | `validation/guest-anon-execute-20261205/` |
| PCI discovery | `72107d1` traverses bounded firmware-configured PCI bridges and binds the unique discovered e1000 BAR to native initialization and queues | `validation/discovered-e1000-pci-20261205/` |
| Five-protocol endpoint | `bf164675` composes ARP, IPv4 UDP, IPv4 ICMP Echo, IPv6 ICMP Echo and NDP in one native endpoint with an eight-frame RX backlog and actual peer address learning | `validation/five-protocol-endpoint-20261205/` |

The full-return integration passed 62 native-return, 56 prior native-entry and
40 legacy-entry PC/Q35 cases. The new path observed 1,480 syscall transitions,
286 fault frames and 1,766 independently reconstructed prepared return frames.
Those totals include negative controls; they are not a count of successful
returns. The normal guest executes 73 syscalls and 17 exact faults. It is
compared with 69 Linux operations and 17 real host protection-fault probes.
The frame preparation unit additionally passed 1,368 model cases, 2,736 guarded
calls, three inaccessible-input preflights and seven compiled controls.

O_TRUNC qualification includes 4,962 native checks, 368 mixed Linux operations,
six real FD-exhaustion ordering checks and a guest with 89 matching Linux calls,
including 17 truncating opens. Both native-entry and legacy-entry campaigns
have 22 PC/Q35 runs. The admitted profile remains two RAM inodes, eight FDs,
eight OFDs and 4 KiB per file; it is not a general filesystem.

The five-protocol checkpoint passed 88 device executions: 22 fixed-PCI runs,
34 discovered mixed runs, eight IPv6 learning runs, 16 bounded-backlog runs
and eight IPv4 learning runs. Host units recorded 9,559 accepted and 16,973
refused cases, with 23 extra dispatch refusals and 103 guarded calls. A normal
mixed stream consumes 241 frames, returns 121 byte-exact replies and drops
120 invalid frames, wrapping RX 15 times and TX seven times. Every positive
backlog run actually observed eight completed descriptors. The IPv4 peer
constructs Echo from the actual ARP reply and sends immediately, without
waiting for a per-frame completion marker. These remain external-peer learning
and bounded polling results; no kernel neighbor-cache or IRQ claim is made.

`compatibility/coverage.json` now records bounded IN_PROGRESS subsets for
read, write, close, lseek, mmap, mprotect, munmap, pread64, pwrite64, dup, dup2,
fcntl, ftruncate, openat and dup3. Their complete baseline semantics remain
pending, and common-table entries do not imply x32 ABI qualification. The
fresh isolated closure check and exact inspected tree are recorded in
`validation/full-closure-five-protocol-return-20261205.json`; older closure
reports remain snapshots of their own candidates.

The three push workflows observed for `bf164675` were still queued, with no
conclusion. Their exact IDs and URLs are in
`validation/ci-five-protocol-20261205.json`. Earlier successful CI below
applies only to its stated historical candidate.

### Next concrete integration blockers

The compiler gap for full integer-register CPL3 return is closed for the
separately qualified profile, and anonymous-memory callers have adopted it.
Canonical VFS/exec callers still need that adoption. Native syscall/exception
register capture, bootstrap, extended CPU state, general frame ownership and
concurrent lifecycle semantics also remain open. The original five-scalar
initial-entry profile retains its narrower contract.

The file path still needs qualified file-backed execve, old-image teardown and
fallible rollback. The in-progress file-exec branch is not published or counted
as passing: its initial QEMU attempt returned EIO at the first open. Network
integration now has PCI discovery and five protocol bodies, but still needs
IRQ-driven service, general resource allocation, kernel neighbor caching,
sockets, routing and transport integration. Memory ownership,
scheduler/process semantics, persistent storage, security, all baseline
architectures/drivers and upstream workloads remain part of the full target.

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

The original narrower-profile RF-frame discrepancy remains recorded as
historical evidence; the separate full user-frame profile and actual anonymous
page-fault caller above now qualify RF preservation. e1000 TIPG readback and physical wire timing are also unqualified because the tested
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
   PIC/PIT, IDT, TSS, CR3, MSR setup and anonymous user-return paths. Adopt the
   qualified full user-frame return in remaining callers and replace native
   entry/register-capture and bootstrap bridges.
2. Extend the executed sequential/positional I/O and descriptor/ELF paths to
   a general namespace, process-owned FD/OFD lifetime, general exec semantics,
   old-image removal and fallible loader rollback. The existing ELF transition
   uses an explicit private opcode and a pre-admitted second image; the new
   file-backed execve work is not yet qualified. Extend
   native physical allocation into general user mmap/munmap ownership.
3. Extend the composed five-protocol device path with IRQ delivery and actual
   guest socket data flow. Qualify dynamic resource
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
