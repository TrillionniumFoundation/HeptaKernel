# Inactive brk data-limit admission

This source increment adds the existing Linux minimum/RLIMIT_DATA relation before an explicit new call to the retained shared brk provider. It does not change the active runtime, the old exported brk entry, the VM/compiler allowlist, or any old validator. The old entry still bypasses this newly authored prefix. The RLIMIT_DATA runtime blocker is therefore not closed.

## Actual missing path and the new sources

The frozen VM source975bce3a calls bc_receipt_begin then bc_plan after its existing root/configuration/ownership/state/table/phase/number checks. Its64-byte HIABRK01 state supplies an absolute address ceiling. That ceiling is not the process RLIMIT_DATA byte count. There is no use of linux_brk_preflight or the ELF accounting/data-limit payload in the original path.

`src/disk_init_brk_data_admission.hepta` is a closed read-only component. `native_disk_init_brk_data_admission(policy:readbuf[192], context:readbuf[40960]) -> u32` validates the existing192-byte metadata format, confirms the v2 context marker words, normalized phase0/number12, all64 current brk-state bytes, mapping epoch/generations/parity and heap-live projection. It then calls the exact retained six-u64 `native_linux_brk_preflight` body. It neither modifies a root nor calls a provider. Its measured authored source contains9 functions and50 blocks.

`src/disk_init_brk_data_vm_frame.hepta` recovers the complete frozen219748-byte VM source by removing only its appended functions and one export name. All71 original function bodies remain identical. The new `native_disk_init_brk_data_syscall(policy:readbuf[192], system:mutbuf[65600]) -> u64` is an additional inactive entry; the original stable VM/initializer and existing brk exports remain available. It releases the read-only admission loan before borrowing the original pool12288, claim12288 and coordinator40960 ranges and invoking the original local brk provider. Its full-u64 result is returned directly. No provider has been substituted and the original11 imported signatures and19 external call sites remain unchanged.

## Exact early relation

For x86_64 LP64, with M=2^64, the retained operation refuses when `new_brk < min_brk`, or when `soft < M-1` and `((new_brk-start_brk)+(end_data-start_data)) mod M > soft`. Equality permits this check; UINT64_MAX is the infinity shortcut. There is no new overflow rejection, saturating arithmetic, page rounding or conversion of the byte limit into an address ceiling.

The minimum and data limit precede Linux PAGE_ALIGN, same-page handling and the shrink branch in pinned Linux7595a62d `mm/mmap.c` lines132–155. A request within the same page or below the current break still undergoes this raw byte check. If it refuses, the new wrapper returns the saved/current break at system+784 as a full u64, and performs zero stores or provider calls. A request of0 therefore returns the current break through the minimum-refusal path. No scratch receipt is written on this new refusal path.

The existing payload selects `start_data` at16, file-backed `end_data` at24, `start_brk` at32, minimum at72 and soft limit at112. Memory end at40 and the absolute ceiling at88 are different fields. BSS and fixed initial-heap geometry retain their existing accounting contracts. This fixed profile uses min_brk=start_brk; it does not implement CONFIG_COMPAT_BRK or acquire an ASLR choice.

## Status and ownership boundary

Ordinary status0 means only this early numeric check passed;1 means minimum/data-limit refusal. Existing128–133 format statuses are retained. New134 reports a stale brk/mapping projection,135 a v2 marker/geometry mismatch,136 a nonzero normalized phase and137 a non-brk number. The composed wrapper converts128/135/136 to full-u64 -EINVAL,137 to -ENOSYS, and other malformed/stale metadata to -EIO. It does not reinterpret these transport statuses as a Linux data-limit errno.

Readonly roots may overlap in the closed component. The composed wrapper requires policy192 to be disjoint from the entire mutable system65600 and the live stack. Both calls require fully allocated accessible roots. A real caller must keep the same MM, payload, current limits and mutable context stable under a real ownership/lifetime and synchronization mechanism throughout admission and the retained provider call. Matching bytes and generation numbers do not authenticate a current task or grant that authority.

The context projection is not the full old PMM/owner/table validator. Every original provider validation remains unchanged and is reached after a successful prefix. A prefix refusal performs no physical validation or effect. Both successes and refusals of the closed component are read-only.

## Qualification still required

The author only generates sources and parses the closed ordinary program using exact unmodified source-model core17640f77. It does not interpret HIA entries, compile, link, load a library or enter a native provider. Separate future ordinary source-model results must be recorded as model evidence, not native qualification. The composed privileged route is not interpreted with a provider double.

The existing `native_linux_mlock_future_ok` component is not wired here: capability authority, current locked-page accounting and the preceding Linux get_unmapped_area decision are not supplied. Later VMA checks, physical effects, actual boot/callback dispatch, whole caller stack and architectural return remain unqualified. A payload with default_locked=1 is still merely metadata; this early data check cannot establish that a full brk transaction is legal. No active brk entry or callback is changed. Full Linux acceptance remains HOLD.
