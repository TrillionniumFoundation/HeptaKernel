# Native default init argument and initial stack

The standalone disk-init runtime gives its first process one argument:
`argc = 1` and `argv[0] = "/bin/init"`. Environment pointers remain empty.
The existing native ELF-layout owner still constructs the same 40-byte
metadata request. The selected stack provider turns that request into
a fully initialized stack page, the argument vector, existing auxiliary vector
and a terminated pathname.

The implementation is `src/disk_init_start_stack.hepta`, with its source-bound
contract in `compatibility/disk-init-start-stack-abi.json`. It uses the
unchanged pinned `hepta.hia.program.link-views.v1` compiler and preserves the
public `native_disk_exec_stack` signature.

The current runtime obtains this owner's output page from a separate
[native PMM six-page claim](native-disk-init-user-memory-claim.md). Its first
page is the stack; the other five belong to native ELF initialization. The initialization
algorithm and its 40/4096/16-byte interface remain unchanged. Its page buffer
is the physical address in the actual held claim receipt; the request still
names virtual base `0x40002000`. Paging v3 consumes the same original
256-byte receipt. No static stack backing remains in the linked image.
Physical contents are opaque until this owner clears and initializes the
whole page, and the allocation remains occupied for the entire boot.
The current caller first completes all five ELF fills and
[retires their temporary loader aliases](native-disk-init-loader-alias-retire.md).
Only a successful retirement guard reaches phase 9 and this initializer.
Retirement refusals retain the stack allocation without assigning meaning to
its uninitialized bytes. The stack owner, its interface and user RSP are unchanged.

## Admission and source preservation

The original `src/elf64_start_stack.hepta` remains unchanged for its existing
fixtures. The default-only owner retains that source's complete admission
blocks and both private byte-access helpers, changing the public name and
stack publication body. The build binds the original source, retained
admission prefix, retained helper bytes and new publication bytes.

The request, output page and receipt have exact sizes 40, 4,096 and 16 bytes.
The request contains five little-endian words: page base, entry, virtual
program-header address, program-header size and count. Existing checks
continue to require a page-aligned canonical user stack, canonical entry
and header addresses, 56-byte program headers, a count between 1 and 128,
and exclusion of the entry and complete header table from the stack page.

The borrowed-view contract requires valid external buffers, with mutable
outputs disjoint from all other live arguments. This component does not
discover physical memory or implement faultable user copying. Every
refusal preserves all three buffers. Request-size, output-size and value
refusals retain statuses 1, 2 and 3 respectively.

## Published stack

The layout follows the independently tested one-short-argument/no-environment
case in `tests/test_vfs_exec_vectors_native.py:stack_model`.

| Region within the 4 KiB page | Bytes | Content |
| --- | ---: | --- |
| 0 through 3903 | 3,904 | Cleared to zero by the native owner |
| 3904 through 4031 | 128 | Argument pointers and auxiliary vector |
| 4032 through 4095 | 64 | `/bin/init`, NUL terminator and zero padding |

The stack pointer is `page_base + 3904`, aligned to 16 bytes. The argument
pointer is `page_base + 4032`. For the default runtime these are
`0x40002f40` and `0x40002fc0`.

| Offset from initial RSP | Word |
| --- | --- |
| 0 | `argc = 1` |
| 8 | Pointer to `/bin/init\0` |
| 16 | `argv[1] = NULL` |
| 24 | `envp[0] = NULL` |
| 32, 40 | `AT_PHDR`, admitted virtual header address |
| 48, 56 | `AT_PHENT`, 56 |
| 64, 72 | `AT_PHNUM`, admitted header count |
| 80, 88 | `AT_PAGESZ`, 4,096 |
| 96, 104 | `AT_ENTRY`, admitted entry |
| 112, 120 | `AT_NULL`, zero |

The pathname occupies ten bytes including its terminator; its remaining
54 bytes are zero. After every request and geometry check has succeeded,
HIA clears the complete 4,096-byte page and publishes the 192-byte argument
and auxiliary-vector payload in its tail. Only then does it write the receipt
`(initial_rsp, 192)`. The receipt length describes that payload; the owner
initializes all 4,096 page bytes. No caller-side clear is required. It performs
no allocation or privileged operation.

The source-bound ABI is version 2 because successful requests now initialize
the former caller-owned prefix. All refusal paths still preserve the complete
page and receipt, including when they contain nonzero data.

## Default graph integration

`tests/disk_init_memory_build_support.py` first retains and validates the
original 32-object disk graph and its frame-bridge replacement. It then
compiles the new stack owner twice with the pinned views compiler, replaces
only the old stack provider at graph index 31, and admits the resulting
32-object graph with the unchanged prelink gate.

The intermediate frame/stack replacement graph retains 68 ABI records and
41 external call relocations. The later ELF-page coordinator produces the
final ordinary graph with 70 ABI records and 46 relocations; its capacity
remains 32 objects. At the retained 53-object timer checkpoint, that graph
combined with eight boot objects and thirteen privileged objects, with
21 external native calls. The [current runtime composition](disk-init-runtime.md#build-and-executable-identity)
also contains the later separate PMM graph, now with its one-page stack
consumer. The stack-content owner itself adds no object, call site or
compiler profile; the claim owner is a distinct addition to the PMM graph.

The assembly adapter now supplies the three views and checks the native
result. Its old `rep stosq` page-clear sequence has been removed. The runtime
builder binds the exact phase, call-count update, three argument views and
status guard in both executable images, so a caller-side clear cannot be
silently inserted at this boundary. The native export and 40-byte ELF-layout
request retain their existing calling convention. The current adapter loads
the physical page word from the actual adjacent claim receipt instead of
using a static kernel-image stack backing. The final-image binder checks that
load and the preceding claim result guard.

## Verification

Build the runtime first, then run the source-bound host campaign:

```sh
python3 -B tests/test_disk_init_start_stack.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-start-stack-host
```

The output directory must be fresh. The campaign calls the linked native
owner 58 times: 24 accepted requests, 23 value refusals and 11 shape
refusals. It compares all request, page and receipt bytes, checks guarded
allocation boundaries, and starts the output page with nonzero bytes so
complete page initialization and zero padding are observable. Refused
requests must preserve every original dirty page and receipt byte. Cases include lower
and upper address boundaries, header counts, page alignment, overlaps,
buffer lengths and refusal precedence. The accepted legacy request is also
checked against the existing independent vector-stack layout model with an
independently zeroed initial page.

Six separately compiled, well-typed controls omit page initialization, leave
one stale prefix byte, initialize with nonzero bytes, or alter the argument
count, pathname pointer and NUL terminator. Each must still compile and
return success; the independent byte oracle must detect its wrong publication. The campaign
also binds compiler and source identities, checks loaded native text, and
rereads inputs after execution.

The PC and Q35 guest campaigns exercise the actual default stack in user
mode. User startup reads `argc`, follows `argv[0]`, and records the complete
ten-byte pathname, including its terminator. Ordinary and process-exit
observers compare those observations, the full stack image, the metadata
request and the 192-byte receipt. Guest acceptance requires successful
execution of those campaigns on the exact integrated revision.

## Scope

This owner supplies the fixed initial argument for the standalone
`/bin/init` runtime. It does not add arbitrary argument or environment
vectors, command-line parsing, `execve`, dynamic linking or process
creation. The retained vector fixtures are unchanged. These stack and
guest checks do not establish full Linux equivalence; that acceptance
remains `HOLD`.
