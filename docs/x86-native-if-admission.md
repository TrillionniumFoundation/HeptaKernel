# Native IF admission before page writer and alternate CR3 (HOLD)

Exact parent: HeptaKernel #281, 8088f87025d5a7ecdc3d73e6f2086baf0800cf12.
Exact experimental compiler: Hepta #994, 565ee9bb13c06e6aaf748611747617379b76c4c2.
Compiler SHA256 b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78; source SHA256 9f4133795f113033bd5fd2ad7ed331989c2aafb7be7ff7fefb0ec53850e3baa6.

The native f11 admission path reads the actual PUSHFQ image through typed x86.rflags.read(), tests IF (bit 9), and combines IF=0 with the original argument and CPU admission. IF=1 returns 6 before live APIC/FS/GS admission, alternate audit CR3 or writer acquisition. All original writer, effect, recheck and release operations are retained. This is an entry check, not implicit CLI, interrupt restoration, an NMI guarantee or a proof against arbitrary writers.

The independent guest observer forces each CPU to be the retiring owner in turn, parks its peer, captures ledger/PTE/lease and old page data, clears the audit huge leaf A bit, enables IF and observes the real bit on both sides of the call. The native check refuses while IF is still set, before audit A can become set, preserving CR3, lease, ledger, PTE and data. A separately compiled mutant ignores only the new IF predicate, retaining the actual flags read: the audit leaf becomes accessed and real revoke and release occur. On both PC and Q35, four IF refusals I/35 and four bypasses N/35. Also six ordinary positives P/33, four actual peer mutation fail-stops T/35, and four race bypass N/35. Two independent local executions each 22/22; all 22 case records and 11 object records agree. Final test pins source/object/text identities of all four native variants. Original guard, owner, raw IRQ entry and callback objects remain unchanged.

Intact source/object/text:
71b69de5eddeb4a6d15c135160548c5359f3f6db8c93bf780f24e69a2fcce439
04e9166f536c68650300602505bcfcb1ab76d6ff5157d1ddd73d850cab88d1d2
4c464b50ebac2f80f38c8b8b4a27e4d83068b063e8fdf8b1ccd4f85900105890

The stack oracle recognizes only the adjacent native PUSHFQ/POP RAX pair, disallows branching into POP and reserves eight extra bytes. Bound 7800 bytes (intact and IF bypass) and 7816 bytes (race variants), below the unchanged 7936 limit on original 8192-byte task stacks. No enlarged stack or relaxed budget.

The new CI runs the inherited cumulative original chain and the exact additional compiler and focused tests. Local evidence does not substitute for independent CI or original ZIP readback. No main or production lock change. Fixed two-CPU boot arena only; arbitrary topology, root lifetime/immutability, all-writer exclusion, NMI/async safety, general reclaim, migration and original post-IRET stale control remain open. All 17 HOLD gates, 422 syscall rows, original 3s/5s/60s budgets and historical failures remain in force.
