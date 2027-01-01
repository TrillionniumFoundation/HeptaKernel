# Initial-task identity on the retained getrusage runtime

The explicit initial-task-identity-on-getrusage109 profile retains the complete runtime108 graph and adds the independently qualified initial_task_identity_v1 object. It preserves all 108 predecessor objects, every original writable address and both dedicated getrusage pages.

Four new PC/Q35 guests have actually passed: 34 system calls, 32 returns, 22 identity queries, 10 retained getrusage calls, two terminal exits and two separate CPL3 protection faults. Their observations also passed a fresh saved-data replay with 17 rejected corruptions and zero new guests, native calls or compiler invocations.

The original 24 workloads also passed on this same 109-object image: 696 actual syscalls, 696 returns and 32 identity queries. Together the two independent campaigns executed 28 new guests, 730 syscalls and 728 returns. Their runtime108 executions are not runtime109 credit. The default profile remains unchanged and full Linux acceptance remains **HOLD**. This slice supplies the identity of one initial task; task creation, scheduling, namespaces, reparenting, SMP and CPU-time production remain outside its scope.

## Boot-owned authority

The former frame bridge already had bounded getpid/gettid/getppid branches returning 1/1/0. Its persistent 32-byte process record described termination. The new image creates a separate identity record and routes those calls through that record.

Initialization occurs after the retained entry-begin call has published phase 11 and entry count 1, and before first user entry. It requires the original HDKINIT1/version1 header, zero syscall count, the active all-zero process record and an entirely zero owner. All fields precede publication of the magic. This is a single-BSP contract; byte stores do not provide atomic SMP publication.

| Offset | Persistent field | Initial value |
| --- | --- | --- |
| 0 | Magic | HIAID001 |
| 8 | Version | 1 |
| 16 | Task ID | 1 |
| 24 | Thread-group ID | 1 |
| 32 | Parent thread-group ID | 0 |
| 40 | Incarnation | 1 |
| 48 | Bounded initial-task kind | 1 |
| 56 | Reserved | 0 |

The 256-byte owner contains this 64-byte record, a 16-byte adapter request, the complete original 128-byte saved register packet and 48 reserved zero bytes. Syscall 39 reads the thread-group ID, 110 the parent ID and 186 the task ID. Arbitrary user argument registers never choose the current identity.

The full original frame adapter and its capture/publication helpers remain bound. The selector normalizes the syscall number to its low 32 bits. Successful publication changes only raw RAX at offset 112. The assembly selector accepts complete 64-bit values 0 and 1 only, and frame success requires an exact 64-bit zero before the retained callback classifier. The original getrusage route and its full-width guards remain present.

The component author binds complete Linux kernel/sys.c at commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. See [the component contract](native-initial-task-identity-v1.md) and [the component author](../tools/author_initial_task_identity_v1.py) for that source binding and its bounded interpretation.

## Physical custody and complete construction

| Resource | Physical address or extent |
| --- | --- |
| Retained system context | 0x401000, 122880 bytes |
| Retained process lifecycle | system context + 79280, 32 bytes |
| Retained PML4 | 0x41f000 |
| Retained boot stack base | 0x42d000 |
| Original startup borrow | [0x400050, 0x42d000), 184240 bytes |
| Retained getrusage reservation | [0x4d2000, 0x4d4000), two pages |
| New identity owner | [0x4d4000, 0x4d4100), 256 bytes |
| New identity reservation | [0x4d4000, 0x4d5000), one page |
| Permanent allocator exclusion | [0, 0xc01000) |

The identity page follows the complete retained BSS. It does not extend the system context or move existing page tables, stacks, owned-copy roots or getrusage scratch. Its remaining 3840 bytes stay reserved and zero.

The formal builder and strict reader bind all object text, ABI records, metadata, exports and relocations; both ELF formats; all old writable symbols; the original 31 assembly callsites plus identity boot, selector and frame calls; and the separate physical reservation. The complete current accessor export is linked but is not invoked by this guest route. The frame service reads the persistent record directly.

The formal build binds 710 source inputs and performs zero new HIA compiler invocations and zero new native calls, using the already qualified objects. The ordinary component matrix remains 823 calls, including 20 actual protected-page refusal children, plus nine saved corruption controls. Repeating that matrix in the original container does not expand its coverage.

The original three-times-plus-4096 stack policy remains unchanged:

| Stack | Required bytes | Reserved bytes |
| --- | ---: | ---: |
| Boot | 64912 | 65536 |
| Fault | 16048 | 16384 |
| Syscall | 172672 | 262144 |
| Callback | 172672 | 262144 |

Actual guest page-table walks cover both ends of all three dedicated pages through low and high aliases, and check allocator exclusion and disjoint user allocations. Effective U/S permission is the conjunction of all levels. The retained parent entries permit user access, while the kernel huge-page leaf is supervisor-only; the observer does not incorrectly require every parent U/S bit to be zero.

## Four new actual guests

Fresh normal disk programs are generated after image and execution-clock freeze. Each normal program performs 17 calls: identity queries including high-number bits and opaque fake identity/pointer arguments; retained CHILDREN queries with valid and noncanonical destinations; unchanged unsupported SELF/THREAD calls; repeated identity queries; and terminal exit or exit_group. Both full-width exit arguments and the retained low-byte exit status are checked. Exactly 16 calls return.

The independent oracle checks all 24 KiB of code, stack and data, intermediate return records and guards, the complete runtime diagnostics, terminal raw frame, process record and 13712-byte VFS frame context. It separately models the kernel raw-register order and user-capture order, whose RBP/RSI slots differ. The new programs do not install a GS selector; the retained programs that install GS=0x3b keep that original requirement.

Two independent zero-syscall programs perform real CPL3 reads of the identity page. PC and Q35 each produce the required page fault. The observer checks vector 14, error 5, CR2, faulting instruction, complete trap record and unchanged user memory.

| Actual observation | Count |
| --- | ---: |
| Guest executions | 4 |
| System calls / completed returns | 34 / 32 |
| Identity queries / getrusage calls | 22 / 10 |
| Terminal exits / protection faults | 2 / 2 |
| Complete identity-page bytes compared | 16384 |
| Complete user code/stack/data bytes compared | 98304 |
| Intermediate output/guard bytes compared | 10752 |

The complete 8192-byte nochild reservation is saved in every raw dump. Normal-path semantic comparison covers its public 272-byte output and 2848-byte reserved tail; private scratch is retained as original evidence, not claimed as fully predicted. The zero-syscall probes require all 8192 bytes untouched.

Saved replay denies subprocess creation, exec, fork and library loading. It rebinds both original provider views and the execution clock, repeats the full byte oracle, and rejects seven changed declarations and ten changed copies of actual dump bytes. A fresh process repeats that replay with the original guest/build/clock evidence mounted read-only.

The first remote launch request had unknown historical outcome. Official retirement fenced future execution. A new request followed exact-fence validation and observed absence of the original unit, container and all task outputs. Both reconciliation attempts and the fence remain evidence; unknown history is not relabeled as a successful or nonexistent guest.

## Retained 24-workload regression

The new retained runner executed all original 24-case runtime, anonymous-memory, mprotect and owned-usercopy workloads. All 696 calls completed and returned. The 32 actual getpid queries comprise 18 anonymous-memory, 12 mprotect and two high-bit usercopy queries.

Complete original source inverses bind the generators, models, early refusals and returned-user-state checks. Explicit new observers change only legacy saved-frame/adapter expectations to the most recent call that actually took the legacy route. Final raw frames and user results still come from the actual final call. No original function or module global is replaced.

Every case also compares the full 8192-byte getrusage reservation and 4096-byte identity page. Pre-entry refusal requires the identity page to remain zero. Successful entry requires the complete boot record, final identity scratch, reserved bytes and supervisor mappings. These cases keep their existing GS=0x3b checks.

The separate runtime109 retained campaign passed its complete provider readback both before and after execution, then replayed every captured case under subprocess/loader/fork/exec audit denial. This replay made zero new guest executions, native subject calls or compiler invocations. Its actual 665-file consumer snapshot remains frozen.

| Retained actual observation | Count |
| --- | ---: |
| Original guest executions | 24 |
| System calls / completed returns | 696 / 696 |
| Identity queries | 32 |
| Initialized records / pre-entry zero identity pages | 16 / 8 |
| Complete identity-page bytes compared | 98304 |
| Complete retained getrusage-page bytes compared | 196608 |
| Actual supervisor page-table walks | 192 |

The original runtime, anonymous-memory, mprotect and usercopy suite call counts remain 308, 132, 140 and 116 respectively. The runtime108 campaign is not reused as execution evidence.

A separate fresh process then replayed all 24 observations from read-only original mounts through [the independent saved reader](../tools/verify_disk_init_initial_task_identity_retained_v1.py), with zero new guests, native calls or compiler invocations. Three altered transformation declarations and four deleted, added, replaced or SHA-altered retained-source declarations were refused. The original 25 execution sources remain unchanged.

The first independent attempt exposed 14 source-transformation tuples serialized as JSON lists. The frozen runner's direct Python comparison refuses that saved representation; the dedicated saved reader compares the complete declaration in strict JSON form, preserving every scalar, item and key. It binds the exact original 644-path new-guest source set by SHA256 and checks its recorded original/saved bytes and modes, independently of modules imported by the saved reader. It separately binds all 665 retained-source paths by count and SHA256 and requires the actual inputs directory to contain precisely those ordinary files. Retained-source receipts originally record path, bytes and SHA256, without mode; archived filesystem modes are separate observations. The earlier successful reader lacked this retained-set gate. Both failed attempts, the intermediate successful replay and all three reader versions remain in the capsule. The dedicated reader is the supported independent saved-data entry point; no original module global or function is replaced.


## Original evidence and reproduction

The formal report runtime-r1/report.json has SHA256 da327b661440dd1323da7ae143e3ca599431e2fc8b7819f5ee4e818cf9d75b2e. The four-guest report guest-campaign-r1/report.json has SHA256 fd7b8ce6fe0b3e98b45e292502801a2dc111961015886cd986e9e38745e440c1.

The retained report retained-campaign-r1/report.json has SHA256 3e2b408098abb5f1df4b4d0c062d8ff28a625ee548cf94b93936ba17e24e94bb.

| Original evidence capsule | Files | Payload bytes | Compressed bytes |
| --- | ---: | ---: | ---: |
| [Formal construction and ordinary-object provenance](../validation/runtime109-initial-task-identity-static-20270101/) | 3171 | 118048829 | 4449168 |
| [Four new identity/getrusage/protection guests](../validation/runtime109-initial-task-identity-guests-20270101/) | 1319 | 149914799 | 2709844 |
| [Twenty-four retained regression guests and independent saved reader](../validation/runtime109-initial-task-identity-retained-20270101/) | 4957 | 522579359 | 7489096 |

Portable readers stream every member and verify path, size, SHA256 and mode without extraction or subject execution. The complete raw evidence is preserved even where semantic comparison deliberately covers a narrower public contract.

Captured commands use image sha256:1acd5999cb033719ea0e953e78b71e455c5c7329a4e5a7d026ad2729d469c970 and canonical source root /__w/HeptaKernel/HeptaKernel. Baseline105/108 dependencies retain their original recorded mounts. An earlier relocated-root development attempt correctly failed the unchanged predecessor reader and remains in the static capsule; no old pins or report paths were relaxed.

Explicit entry points are tools/build_disk_init_initial_task_identity_runtime_v1.py, tools/disk_init_initial_task_identity_runtime_provider_v1.py, tools/run_disk_init_initial_task_identity_runtime_v1.py and tools/run_disk_init_initial_task_identity_retained_v1.py. A new environment must perform its own strict construction/readback and call provider.freeze_execution_bindings to issue a local clock before executing guests; a saved clock does not authorize a new execution. The captured original commands, mounts and closure inventories accompany the qualification.

The formal source graph is the retained 617-source runtime105 plus 70 runtime108 composition inputs plus 23 additional identities/dependencies, for 710. Actual new-four and retained-24 consumer snapshots contain 644 and 665 files respectively. These consumer closures also bind the existing runtime105 provider, which is not part of the 617-source construction closure or the earlier 82-file runtime108 overlay. Reproduction must stage the complete consumer closure while leaving all original construction source bytes and pins intact.

## Accounting producer boundary

A future CPU producer can call native_initial_task_identity_current_v1 after successful boot initialization with the actual protected owner and process roots. It must obtain identity before original exit changes the process record to terminal state. The current export and post-exit calls have not been executed by this guest campaign.

PIT interrupt counts cannot supply SELF/THREAD CPU time: they omit kernel and interrupt-disabled intervals. A continuous hardware clock and explicit user/kernel transition sampling remain necessary.

The ordinary identity-current stack requirement is 17344 bytes; the CPU-interval update requirement is 25888 bytes. Each exceeds the retained 16384-byte fault stack. Fault-path integration requires a separate stack/layout change and complete re-binding. The identity page's reserved tail is not a free accounting allocation.
