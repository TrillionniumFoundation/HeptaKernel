# Native construction of the init user context

`src/disk_init_user_context.hepta` constructs the shared SYSCALL/IRQ GS descriptor and
the complete initial 160-byte user frame for the default fixed init process.
The locked borrowed-view compiler emits the native object directly from HIA.
The owner has one export, `native_disk_init_user_context`, and no imports.
It performs ordinary memory operations; the existing privileged GS setup,
syscall setup and user-entry owners remain responsible for CPU activation.
The [default runtime](disk-init-runtime.md) also uses separate
[native IDTR/TR activation](native-disk-init-activation.md).

The operation follows complete ELF admission, fixed placement, page filling
and initial stack construction. It compares the original published metadata
from those owners before constructing the context. It does not independently
parse the ELF file or re-execute stack construction. There is no assembly
choice of user selectors, flags or frame contents inside this operation.

The current [PMM user-memory claim](native-disk-init-user-memory-claim.md)
supplies six independent physical frames to paging v3 and the unchanged
stack/ELF initialization owners.
This context owner still consumes the original 88-byte startup record and
publishes user RSP `0x40002f40`. Its syscall/IRQ descriptor, kernel stacks and
192-byte context remain resident image roots. The held six-page claim
is not a new context field or a scheduling contract.

This remains one BSP and one fixed initial process. It is not a general task
context, a scheduler transition or Linux process creation. Whole-Linux
acceptance remains **HOLD**.

## Three-root contract

All roots must be resident, stable and mutually disjoint. The first two are
read-only for the complete call.

| Root | Bytes | Meaning |
| --- | --- | --- |
| `request:readbuf` | 80 | Linked image, both callbacks and physical allocation policy |
| `startup:readbuf` | 88 | Original ELF metadata, stack request and stack receipt |
| `context:mutbuf` | 192 | 32-byte GS descriptor followed immediately by the 160-byte user frame |

The version-2 request contains ten little-endian `u64` words:

| Offset | Field | Admission |
| --- | --- | --- |
| 0 | Version | Exactly 2 |
| 8 | Kernel image start | Exactly `0x100000` |
| 16 | Exclusive image end | Page aligned, above start, at most `0x3ff000` |
| 24 | Syscall callback | Inside the image, outside the context, syscall stack and IRQ state |
| 32 | Syscall stack base | Sixteen-byte aligned and inside the image |
| 40 | Syscall stack top | Sixteen-byte aligned; exactly 262,144 bytes above base; at most image end |
| 48 | Context physical base | Sixteen-byte aligned; the entire 192-byte extent is inside the image and disjoint from the syscall stack and IRQ state |
| 56 | Reserved | Exactly zero |
| 64 | IRQ callback | Inside the image, outside the context, syscall stack and IRQ state |
| 72 | IRQ-state physical base | Sixteen-byte aligned; the entire 256-byte extent is inside the image and disjoint from the context and syscall stack |

The IRQ-state extent is checked numerically but is not dereferenced by this
constructor. The [timer owner](native-disk-init-timer.md) initializes that
separate root. The dedicated IRQ stack is supplied through the descriptor
constructor's version-2 request and is bound independently by the caller.

These checks constrain numerical geometry. A number read from a buffer does
not establish the physical identity of the borrowed root or show that a
callback address contains executable instructions. The architecture caller
binds request values to actual linked allocations and both callbacks' text
symbols. The build and guest observations must retain that separate evidence.

## Original startup records

The startup root contains three adjacent existing records. Their public
labels and individual native interfaces can remain unchanged:

| Offset | Bytes | Record | Required values |
| --- | --- | --- | --- |
| 0 | 32 | `load_reply` | Entry in `[0x40000000, 0x40001000)`, file PHDR offset 64, entry size 56, count 2 |
| 32 | 40 | `stack_request` | Base `0x40002000`, same entry, `AT_PHDR = 0x40000040`, entry size 56, count 2 |
| 72 | 16 | `stack_receipt` | RSP `0x40002f40`, published bytes 192 |

The two copies of the entry must agree. The receipt must identify the exact
stack layout implemented by the native `/bin/init` stack owner. All 88 bytes
are interpreted and remain unchanged. Merely supplying mutually consistent
records does not prove that the ELF or stack was admitted: actual boot order
and stable ownership of these original records remain caller obligations.

The output must initially contain 192 zero bytes. This precondition prevents
reusing a published context as a fresh output. Shape, request, startup records
and all output bytes are inspected before the first output store.

## Published bytes

The owner clears the complete output and then publishes these nine words:

| Context offset | Value | Purpose |
| --- | --- | --- |
| 0 | Validated callback | GS descriptor word 0 |
| 8 | Validated syscall stack top | GS descriptor word 1 |
| 16 | Validated IRQ callback | GS descriptor word 2 |
| 24 | Validated IRQ-state base | GS descriptor word 3 |
| 152 | Validated ELF entry | User frame RIP at frame offset 120 |
| 160 | `0x43` | User frame CS |
| 168 | `0x202` | User frame RFLAGS |
| 176 | Validated RSP | User frame RSP |
| 184 | `0x3b` | User frame SS |

The frame begins at context offset 32. Its first 120 bytes, covering all
fifteen general-register slots in the existing entry ABI, are zero. The
frame's remaining forty bytes contain RIP, CS, RFLAGS, RSP and SS. The GS
descriptor is exactly 32 bytes. Its first sixteen bytes preserve the existing
SYSCALL callback/stack ABI; no pointer or selector is inferred from the content
of an uninitialized output region.

The caller can pass `context` to native GS setup and `context + 32` to native
user entry. This operation does not write any MSR, load a selector, change
privilege level or enter user mode. Publication is bytewise at an exclusive
boot boundary. No concurrent reader may use a partially written context.

## Results and refusal order

| Status | Meaning |
| --- | --- |
| 0 | Complete GS descriptor and initial frame published |
| 1 | A root length differs from 80, 88 or 192 |
| 2 | Request version, image geometry, either callback, stack, context or IRQ-state extent is invalid |
| 3 | Startup records disagree or differ from the admitted fixed layout |
| 4 | Any output byte was already nonzero |

The checks occur in that order. Every refusal preserves all three roots,
including malformed output content. A repeat call with the successful output
returns 4. There is no partial publication on an ordinary admission refusal.
Hardware faults, concurrent mutation, asynchronous cancellation and atomic
live context replacement are outside the contract.

## Host qualification

The independent oracle uses integer interval relations and packs the
architectural frame layout directly. It compares every byte of both input
roots and every output byte after each native call. The campaign includes
multiple physical arrangements, random valid arrangements, code-entry
boundaries, each mutated request/startup byte, each nonzero output byte,
64-bit extrema, overlapping extents, exact lengths, refusal precedence and
replay. Separate `mmap` cases protect input roots read-only, put root ends
against inaccessible guard pages and make refusal outputs read-only.

The version-2 development campaign passes 1,241 ordinary native calls:
281 publications and 960 refusals, comparing 446,371 complete root bytes.
Seven protected-memory calls also pass. Six separately compiled controls
alter CS, omit startup binding, publish the wrong IRQ callback, retain the old
frame offset, omit IRQ/context separation or omit the complete IRQ-state
extent check. The independent comparison rejects all six. All recorded
before/after bytes, source identities and complete loaded native text are
reread. This campaign uses a separately compiled constructor, not the actual
runtime graph, and does not establish privileged CPU entry. The
[timer integration receipt](../validation/native-disk-init-timer-20261212.json)
retains its exact report identity separately from guest evidence.

To exercise the actual admitted runtime boot graph:

```sh
make test-native-disk-init-user-context
```

That target first builds or revalidates the selected runtime and passes its
report to the host campaign. `DISK_INIT_USER_CONTEXT_TEST_OUTPUT` selects a
fresh output directory. For an explicit already-built runtime report:

```sh
python3 -B tests/test_disk_init_user_context.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-user-context-host
```

For a separately identified development object:

```sh
python3 -B tests/test_disk_init_user_context.py \
  --compiler-dir .toolchain/link-views-compiler \
  --output build/disk-init-user-context-development
```

Both direct modes require a fresh output directory. Runtime mode validates the
source-bound runtime report and executes the owner from its actual boot
graph. The default PC/Q35 runtime and process campaigns separately inspect
the real context, original startup records, GS setup and observed CPL3 entry.

## Current integration and retained historical evidence

The retained 53-object timer checkpoint uses this version-2 constructor in its
eight-object boot graph. Its PC/Q35 runtime, process and timer observers
compare the original 80-byte request, 88-byte startup root, complete 192-byte
context and 16-byte invocation state. The dedicated timer campaign checks the
same 32-byte descriptor during 1,447 actual CPL3 IRQs and 308 syscall/return
pairs, including its unchanged SYSCALL prefix. See the
[historical timer evidence](native-disk-init-timer.md#executed-evidence). These
guest results remain distinct from the standalone constructor host campaign.
The [current runtime composition](disk-init-runtime.md#build-and-executable-identity)
retains the version-2 context. The historical metadata-only PMM
[integration evidence](native-disk-init-pmm.md#executed-evidence) identifies
its 56-object image separately. The later
[single-stack image](native-disk-init-stack-claim.md#executed-evidence) and the
[six-page image](native-disk-init-user-memory-claim.md#executed-evidence)
each retain distinct historical 57-object execution receipts. The current
[58-object retirement image](native-disk-init-loader-alias-retire.md#executed-evidence)
records 40 boots across PMM, ordinary, process, stop-path, CR3 and retirement
API campaigns. Its five temporary loader leaves are absent before stack and
context initialization; all six frame owners and the version-2 context
contract are retained. These guest totals are separate from the host
constructor campaign.

The earlier version-1 eight-object boot graph repeated the complete 1,031-call campaign
with the same five protected-memory cases and two compiled controls. The
47-object image with SHA-256
`4ea3eac6e2ee920a8a78c08978fb5be941c6ca993d1659fbdd619fdc52da8101`
passed thirty fresh PC/Q35 boots, including read-only media and process exit.
Fourteen loaded programs publish one context; sixteen early refusals leave
the complete context and invocation state zero. Every boot compares all
64/88/176/16 bytes of request, startup, context and invocation state against
the actual ELF entry and linked kernel symbols. The campaigns observe 766
syscalls, 760 returns and 54 fstat calls. The
[complete retained evidence](../validation/native-disk-init-activation-context-20261211/README.md)
also preserves the initial external-observer failures without counting them
as successful runtime qualification. Its 64/88/176-byte contract and results
belong to that historical image and do not qualify the current version-2
constructor or timer integration.
