# Independent CPL3 release reconciliation

This read-only review checked all 899 preserved native artifact files, all 316 historical execution source snapshots, and all 319 current declared source inputs. Every final loaded project module is declared.

The build helper and runner change only their source_paths functions; all other complete functions and remaining top-level AST nodes match the original. The Make fragment only adds isolated Python flags to its two invocations. The separately reviewed stack helper adds the initial IRET proof and clarifies decoder accounting.

The added flat inputs are src/x86_native_syscall_dispatch.hepta, src/x86_iret_user.hepta, and compatibility/disk-init-syscall-exit-stack-abi.json. Their exact bytes were already bound through original entry or stack receipts. Original reports and snapshots are unchanged.

All 16 recorded internal decoder command/input/output/tool identities in the later source audit were checked, together with eight IRET proof reports (888-byte initial paths). This review executed zero compilers, decoders, gates, native subjects, or guests. It is byte and whole-function reconciliation, not another semantic replay.

Original R2 remains 16 PC/Q35 boots, 326 directly observed native returns, 80 actual captures, 64 user returns and 90,140 sector reads. Its complete producer capsule is an explicit dependency; this compact packet contains review metadata, not duplicate execution payloads.

R3's original zero-total-decoder field is overbroad and retained unchanged. The later audited cohort records 16 internal decoders and zero final-ELF decoders. No exact unrecorded R3 total is inferred.

Default kernel adoption and whole Linux acceptance remain open.
