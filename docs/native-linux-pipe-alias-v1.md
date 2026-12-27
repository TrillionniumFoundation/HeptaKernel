# Native HIA FIFO descriptor alias adapter, v1

This adapter exercises the FIFO page owner through an actual native
generation-bound descriptor/OFD table. It does not replace the default
VFS table or the running user entry. The [source lock](../compatibility/native-linux-pipe-alias-v1-source-lock.json)
binds the complete pinned Linux 7.3.4 `fs/file.c` and the unchanged
existing generic FD lifecycle/dup sources, as well as the exact earlier
HIA owner and readiness objects' source files.

## State and admission

The [ABI](../compatibility/native-linux-pipe-alias-v1-abi.json) is a 25,416-byte
exclusive context. Eight 32-byte descriptor rows have the existing
`generation, object, mode, reserved` layout; their object tokens identify
one of eight independently owned FIFO open file descriptions. Eight
explicit OFD reference counts must equal the number of descriptor
aliases. The complete previous native owner is embedded unchanged,
with private request and reply scratch views for native calls. The
scratch is checked zero on entry and cleared on every completed linked
operation, including refusals. Its bytes never escape to callers.

All entry points require exact disjoint and stable views. The native
adapter checks the complete embedded owner's admitted shape (using the
byte-identical previously qualified checker and byte primitives, with
local helper symbol renames only), both the FD row and OFD mode mirror,
references recomputed from every row, epoch and generation identities,
and private scratch emptiness before mutation. This is a serialized
exclusive root, not a concurrent observer contract.

An open uses an explicit selected descriptor slot and the lowest free
private OFD. Ordinary `dup` selects the lowest free descriptor row;
`dup2` checks the exact target generation and allows replacement of an
occupied row. Valid same-FD dup2 leaves all state unchanged. Replacing
another descriptor already on the same OFD preserves the reference
count. Replacing a distinct OFD decrements its references; only the
last reference invokes the original native owner close. Before that
linked close, the adapter validates all target, source and epoch gates.
If it refuses, the full original context and caller reply survive
byte-for-byte. There is no intermediate visible row publication:
the caller is the isolated exclusive owner. Descriptor aliases share
the same original page ring, mode, and file-specific writer-generation
snapshot; closing an alias does not decrement the pipe's reader/writer
count unless the alias is the last reference to that open file.

Read and write resolve the alias to the original owner file slot and
actually call the prior native full-page step; caller page data is
copied through bounded private scratch and read data returned only after
accepted native work. Poll calls the original owner, which itself calls
the unchanged readiness object. The private adapter/owner generations
are not part of the Linux UAPI.

## Qualification

The [actual Dot receipt](../validation/native-linux-pipe-alias-v1-20261224/receipt.json)
records 737 native adapter steps (470 accepted, 267 refused), 598
poll calls including 470 accepted cross-object polls; 270 guarded
refusals, one protected-view successful alias operation, and five
separately compiled semantic mutants. A separate independent Python
model compares every byte of the complete adapter context and reply
after every operation, including private scratch, owner data pages and
descriptor transitions. Faults include stale source/target/epoch,
invalid shapes and mirror inconsistencies, owner generation exhaustion
at the last-target-close gate, same-FD/self-OFD replacement, and
terminal adapter generation.

Five complete original Linux source bodies (`do_dup2`, `ksys_dup3`,
`dup2`, `dup`, `close_fd`) are compiled at GCC -O0 and -O2. The shim
models ref acquisition/release, table allocation, and serialized
eight-slot bounds with explicit no-op lock/RCU machinery, not a live
Linux kernel. The exact table tokens, OFD reference counts and
last-release behavior are compared independently.

The real Dot host is Linux 6.18.64, separately from the pinned 7.3.4
source-level comparisons. Its actual nonblocking FIFO operations
exercise `os.dup`, `os.dup2`, close, full-page reads and writes,
and poll: 256 live events including 80 poll checks and 24 successful
page transfers with payload equality, covering last reader/writer
aliases, vacant and occupied dup2 targets, same-FD and same-OFD cases,
and payload/HUP coexistence. The saved transcript replay reconstructs
all alias/refcount, generation and payload-digest transitions without
claiming a new host or native execution.

The two cold alias objects are byte-identical and the linked original
owner text has exact equality outside its one admitted PLT32 operand;
that operand is checked to actually target the unchanged readiness
object, whose text remains identical. Three ordinary alias exports
and three imports are admitted with exact ABI records. The initial
complete STEP stack analysis failed the fixed 65,536-byte policy:
67,504 bytes required. Separating the validated pre-admission frame
from the active transaction call stack resolved the actual bound
without changing the policy or removing checks. The final standalone
requirements are 13,600 (INIT), 63,424 (STEP), and 31,696 (POLL) bytes.
This does not prove the full resident/default kernel stack.

Run the actual entry with an already qualified compiler:

```sh
make -f tools/linux_pipe_alias_v1.mk test-native-linux-pipe-alias \
  PIPE_ALIAS_COMPILER=/path/to/qualified/disjoint/compiler-rebuilt-2 \
  PIPE_ALIAS_OUTPUT=build/native-linux-pipe-alias-v1
```

The dedicated hosted workflow retains complete generated native objects,
original C source extracts, controls and live trace. Whole-system
acceptance remains HOLD.

## Still open

Descriptor flags including CLOEXEC are excluded. There is no blocked
in-flight FD reservation or concurrent table replacement, signal
delivery, general user memory capture or copying, partial-byte I/O,
poll registration, blocking scheduling or default guest syscall
entry. Actual owner/alias destruction is verified under this isolated
contract, not the default VFS/IPC owner graph. The next default-route
work must bind private typed pipe identity, file references and
generation to the current native task/FD/OFD graph and preserve its
existing error and user-copy publication gates. This component does
not change main boot or default routes.
