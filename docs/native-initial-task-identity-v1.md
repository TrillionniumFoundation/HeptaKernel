# Boot-owned initial-task identity v1

This additive component prepares a persistent identity record for the sole initial
single-thread process. The existing default frame bridge has actual HIA branches
for getpid39, getppid110 and gettid186, but returns literal 1, 0 and 1. Its existing
32-byte process record describes termination, not identity.

The component does not change that retained frame bridge, the default profile, a
compiler, an admission gate or an old physical address. Its whole-image caller
must supply a new protected allocation and execute initialization before the first
user entry. The ordinary host campaign alone does not authenticate a real current
task or claim privileged execution.

## Interfaces

| Export suffix | Roots, in order | Result |
| --- | --- | --- |
| boot_v1 | runtime read512, process read32, owner mut256 | full u64 status |
| current_v1 | owner read256, process read32, output mut32 | full u64 status |
| select_v1 | raw read160 | legacy 0, identity 1, or full refusal |
| frame_v1 | raw mut160, process read32, owner mut256 | full u64 status |

Each export begins with `native_initial_task_identity_`. Every root length is
checked before any payload access. The caller must provide disjoint, exact
kernel-owned roots; ordinary buffer contents cannot establish physical custody.

The 256-byte owner contains the persistent 64-byte record, a 16-byte adapter
request, the complete original 128-byte saved frame, and 48 reserved zero bytes.
Its record contains magic, version, tid, tgid, parent tgid, incarnation, bounded
initial-task kind and reserved zero. Boot creates tid1, tgid1, parent0 and
incarnation1. No user PID or caller-provided identity is accepted.

Boot requires the original HDKINIT1/version1 runtime, phase11, first-entry count1,
zero syscall count, an entirely zero active process32, and an entirely zero
owner256 before writing any byte. It publishes all fields before the magic.
Every boot refusal preserves every root. There is no reset, recycling or
concurrent publication operation. Bytewise stores do not provide an atomic
SMP publication mechanism.

Current returns tid, tgid, parent tgid and incarnation by reading the persistent
record. It never changes that record or the process root. Frame dispatch likewise
reads the record; arbitrary raw user argument registers have no role in choosing
the current identity. The original process32 must remain entirely active/zero,
so a terminated or malformed process cannot obtain a successful query.

## Retained frame contract

The entire original `src/x86_vfs_syscall_frame.hepta` body is retained with only
the private entry definition renamed from f0 to iid_adapter. Both capture and
publication use that unchanged body and its complete helpers. CS/SS, lower-user
RIP/RSP geometry, allowed/required RFLAGS, RCX/RIP and R11/RFLAGS checks remain.

The selector normalizes the syscall number to its low32 bits. The frame entry
captures all original 128 saved bytes, reads tgid for39, parent tgid for110 and
tid for186, and asks the retained adapter to change only raw RAX at offset112.
A successful frame call leaves all other 152 raw bytes, process32, identity64 and
reserved48 unchanged. Adapter refusals may retain the private request scratch;
early shape, lifecycle or identity refusal has no writes. Every nonzero frame
status must fail-stop as a full u64 before the original low32 callback classifier.

## Source and qualification boundaries

The author binds the complete retained adapter, the exact original entry and
callback phase producers, and the repository's complete pinned Linux kernel/sys.c
at commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. That source defines getpid through
current tgid, gettid through current pid, and getppid through the real parent's
tgid. This bounded initial-task record does not implement namespaces, threads,
reparenting, task allocation or scheduling.

The ordinary builder compiles the complete new object twice with an empty PATH,
requires identical bytes, and admits its four complete ABI records at the unchanged
24-object gate. It binds all object text and metadata to the shared library and
measures all four exports under the unchanged65536-byte, three-times-plus4096
stack policy. The independent byte model and host driver retain full input/output
roots and guards, continuous owner lifetimes, loaded text before/after, and
PROT_NONE shape refusals. Saved replay rebinds those bytes without loading a
subject library or executing a target entry.

Real kernel authority requires the separately verified composed image: retain the
complete runtime108 getrusage graph and its two pages, append a distinct identity
page, bind the once-only boot call and callback routing, prove permanent physical
reservation and effective supervisor-only page permissions, preserve all old
writable addresses and complete stack bounds, then execute the guest matrix.
No default adoption or complete Linux syscall claim follows from this component.
CPU-time sampling remains a separate producer obligation.
