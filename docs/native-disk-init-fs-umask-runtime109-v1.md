# Protected singleton fs context and runtime109 umask

This candidate connects the existing ordinary HIA umask owner and frame adapter
to the sole boot-owned init task. It is a separately versioned 109-object image:
all 105 original runtime objects remain intact, followed by the new User-view
route, ordinary initializer, existing ordinary frame, and existing owner.
Linking and source/model checks grant no guest or default-adoption credit.
Full Linux acceptance remains **HOLD**.

## First initialization and ownership

The original 32-byte process state is a lifecycle guard, not a PID-to-fs
registry. Identity `1`, incarnation `1` identify one distinct protected boot fs
allocation for the one selected init lifetime. They do not implement a general
authenticated `current->fs` lookup.

| Region in the 122880-byte system context | Offset | Bytes |
| --- | ---: | ---: |
| Last original declared region ends | 119032 | — |
| Preserved alignment gap | 119032 | 8 |
| Fs owner | 119040 | 64 |
| Frame adapter | 119104 | 112 |
| Remaining unused allocation | 119216 | 3664 |

`native_disk_init_fs_umask_boot_v1(mutbuf64, mutbuf112) -> u64` consumes four
machine words in the ordinary Disjoint ABI. It admits exact full-width lengths
before reading payloads, then checks all 176 initial bytes before writing.
Nonzero allocation bytes refuse with `-EBUSY`; wrong shapes refuse with
`-EINVAL`. Refusal preserves both complete roots.

Success publishes version/identity/incarnation/revision `1/1/1/1`, mask `0022`,
and the matching adapter header. Owner magic is written last. Opaque owner
bytes and adapter scratch remain zero. A second call refuses; there is no reset
or reuse entry.

The new entry binder checks the actual argument instructions, initializer CALL,
complete-u64 guard and timer-to-initializer-to-user-entry adjacency. It reads
the initial zero bytes from both final ELF images. The fs allocation is wholly
inside one kernel RW load and outside the runtime root and all four live stacks.

## Real syscall route

The new full dispatcher is inverse-derived from the original User-view source.
Its six-word ABI remains `(mutbuf160 raw, mutbuf4096 user, mutbuf122880 context)
-> u32`. Original bodies and routes are retained except for the explicit new
low-32-bit syscall-95 selection edge and export name. One ordinary frame import
is appended: the complete route has 21 metadata records and 36 external calls.

The new branch requires all original process-state words to be zero, checks the
fixed owner and adapter identity, and requires a nonzero revision and stored
mask at most `0777`. It uses the original raw-frame admission and register
snapshot helpers. The protected live owner revision is captured just before
the ordinary frame call; cached adapter revision is not independent authority.

The existing ordinary frame/owner exchange normalizes `RDI & 0777` and writes
the previous mask to raw RAX. Revisions advance only when the mask changes.
The route compares the entire private u64 status with zero before returning
bridge status zero or one. It does not narrow a private error into success or
manufacture a Linux errno on private refusal.

This capture relies on the existing serialized single-active-entry path.
It claims no atomic exchange, nested-entry or SMP qualification. The author
audits all original writers and mutable subviews for exclusion of the new
region; actual preservation is a separate guest obligation.

## Complete-image evidence boundary

The initializer runs in its genuine one-object ordinary graph. The complete
route retains privileged providers and must execute in the real guest. No
host-callable substitute graph is used.

The composer takes exact `baseline`, `route`, `initializer`, `frame_build`, and
`frame_execution` reports. Its new schema is
`heptakernel.disk-init-umask-runtime109-build.v1`. The old runtime retains its
original 105 schema and inventory. Source identities and report paths are not
rewritten. Component readers require original absolute paths, so fresh
component qualification and composition use the same complete source root.
Older capsules remain intact.

All original object bytes, metadata, imports and relocations are rebound into
both final images. New callback/initializer transport, cold path, return path,
observer allocation and stack proofs bind actual final addresses. Stack
policies remain boot 65536, fault 16384, syscall 262144 and callback 262144 bytes.

## Independent guest campaign

The original 24-case runner body passes a complete inverse check. Original
runtime, anonymous-memory, mprotect and usercopy oracle bodies remain unchanged.
A separate fs oracle checks all 176 bytes in every retained guest: successful
initial entry leaves the initializer result intact; pre-entry refusals leave
the entire allocation zero.

| Planned fresh cohort | Boots | Purpose |
| --- | ---: | --- |
| Retained matrix on actual runtime109 | 24 | Original behavior and fs-tail preservation |
| Full sequences, pc/q35 × a/b | 4 | Default mask, normalization, repeats, high bits, legacy interleaving |
| Fresh variant-a prefixes 1–15 on pc | 15 | Direct protected-state observation after each transition |
| Original runtime105 on pc and q35 | 2 | Genuine unconnected controls |

The complete matrix is **45 boots**. The 19 new positive boots contain 184
syscalls, including 104 syscall-95 calls. Controls contain 32 syscalls and must
return `-ENOSYS` on all 18 syscall-95 calls with a zero fs allocation. These
remain planned counts until actual execution and saved replay pass.

Each new case compares complete returned 160-byte register records, all six
initial user pages, final raw frame, lifecycle state, complete VFS context,
retained private snapshot, and owner/adapter bytes including request/reply
scratch. Expectations come from authored stimuli and an independent mask and
revision model. Dumps also check allocation guards and exclusion of independently
predicted user physical pages.

Every prefix starts from a genuine fresh boot and executes the entire prefix.
Its final owner/adapter state is directly observed. Adjacent prefix results
check changes, repeat revisions and interleaved getpid/open/close/unsupported
syscall preservation. These are separate executions, not a claimed single
live timeline. The monitor reads and stops/resumes/quits; it never writes guest
memory or registers.

The runner freezes source/tool/image identities before fixture creation,
verifies the qualified QEMU restoration and exact launch commands, and retains
failures. All semantic observations are replayed without new subject execution.
An incomplete smoke cannot become complete qualification through aggregation.

## Checks completed before guest execution

Complete retained-runner and three original observer inverses pass. The provider
clock functions pass their complete pinned107-to109 inverse. Two independent
plans and 32 prefix-model checks pass. Thirty-two actual userspace programs were
assembled and linked; maximum code size is 1480 bytes. Sixty-four connected and
control model sequences pass with synthetic authored file payloads. These
checks execute zero HIA subjects and zero guests.

The local preparation host lacks mke2fs/debugfs/e2fsck. Its failed disk-fixture
attempt is retained separately. Actual ext2 fixture preparation remains part
of the qualified execution host campaign; no disk credit comes from the local
synthetic payload check.

## Remaining scope

There is no implemented fork/clone/unshare fs lifetime, task recycling,
authenticated general current-fs selection, refcounting or fs override. Future
shared-fs tasks must use the same owner; distinct fork fs contexts must copy the
mask into distinct identities. Exec must preserve the mask. None is qualified
by these singleton tests.

This candidate does not apply umask to file creation, close the process or
filesystem subsystem, or establish full Linux compatibility. Adoption requires
the actual complete image, all 45 boots and independent saved replay.
