# Integrated implementation status

The target remains the complete Linux 7.3.4 source, behavior, ABI, architecture
and platform scope pinned in `compatibility/coverage.json`. All 17 whole-system
gates and 422 x86-64 syscall obligations remain in scope. The gate aggregator
continues to report HOLD until their full requirements are met.

## Integration completed in this candidate

The advanced guest line from #391, raw descriptor duplication from #432,
descriptor flags from #430 and cumulative networking from #426 now share one
tree. Their source histories are preserved. This resolves the integration gap
between the previously separate guest, FD and network implementation lines.

| Area | Executed implementation | Current evidence |
| --- | --- | --- |
| Memory and boot | Native HIA allocator, COW transitions, physical copy/zero, ELF materialization and page-table changes | Independent model/guard checks and actual PC/Q35 guests |
| Task switching and reads | Real PIT A/B/A CPL3/CR3 transitions; native descriptor routing, file-state update and pre/post publication checks | 11 inherited guest targets, 132 PC/Q35 observations |
| Guest FD lifetime | Native close/borrow/reissue and occupied descriptor replacement under exclusive ownership | 18 close and 6 alias QEMU cases, with Linux host oracles |
| Coordinated descriptor flags | New native `F_DUPFD`, `F_GETFD`, `F_SETFD`, `F_DUPFD_CLOEXEC`; destination row and flags initialized in one call | 43,669 model calls, 24 protected calls, 90 raw Linux comparisons and 9 compiled controls |
| Network components | 39 native HIA checksum, IPv4/IPv6, ICMPv6 and bounded TCP components | 38 suites; all 39 sources independently verified and native objects reproduced; 274 mutation controls |

The original foundation replay used the source tree
`359e7edb10490cbd5c970803290ec56ece7315c4`, published as
`049c19c6240749a2c8f7f1c5c12b9909f3d01f7b`. It passed 10,331 allocator calls,
76 guarded calls and the final 123-case boot matrix, as well as the guest
campaigns above. Boot prerequisite campaigns ran as actual make dependencies.
The networking replay and compiler/artifact identities are recorded separately
in `validation/network-integration-20261203.json`.

The network integration also fixes a test-artifact defect: GNU objcopy section
inspection could rewrite its input before its hash was reported. The checksum
test now uses a separate inspection output and verifies the original native
object/shared library remain unchanged. The native machine text is unchanged.

## Work still required for the full target

1. Integrate and qualify the existing experimental HIA privileged backend and
   kernel adoption lines against this candidate, then replace each remaining
   non-HIA privileged/bootstrap function with tested native HIA code.
2. Connect the newly coordinated descriptor operations to actual user-mode
   syscall entry, preserve the full register/return contract, and extend
   process identity, descriptor/OFD lifetime and exec semantics.
3. Advance from bounded supplied-buffer networking to real device queue,
   DMA/IRQ and guest socket data flow, with actual independent peers.
4. Complete memory ownership/concurrency, scheduler/process lifecycle, signals,
   security isolation, persistent VFS/storage and all architecture/driver
   requirements in the original ledger.
5. Integrate the complete pinned source/Kconfig/UAPI inventory and run upstream
   tests and unmodified userspace on the same frozen kernel candidate.

Component reports remain scoped to their actual execution. Neither a green
component workflow nor the new integration tree satisfies the full Linux gate
by itself. Experimental compiler profiles must keep their own exact source,
compiler, verifier and image identities until adoption is qualified.
