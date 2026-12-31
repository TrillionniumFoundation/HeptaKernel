# Caller117 assembly and synchronous stack evidence

The independent caller117 candidate has passed the narrow assembly wiring and
synchronous native stack gate. Its status is
`ASSEMBLY_NATIVE_STACK_PASS`. The separate full-image binding gate remains
`HOLD`: a completed binding of all 120 input objects, their allocated bytes,
relocations, ordinary ABI and HIA metadata was not delivered. This document
does not promote that missing gate to PASS.

The checked ELF has 2,871,552 bytes and SHA-256
`b3c31e5bd8438a1b53ac8dea0100430bfc1d22e0b53b6c5fbe152b77c0f12eb7`.
The original independently linked inventory comprises 117 native objects plus
the observer, callback stub and workspace object. The new callback is a
prepare-only candidate. No instruction from that candidate was executed by
this gate. There was no guest execution, live image commit or default runtime
adoption.

## Actual inputs and boundaries

`tools/check_disk_init_exec_caller117_assembly_v1.py` reads the actual linked
ELF and four retained original objects. It reconstructs the original observer's
entire `.text.boot`, applying its real ELF relocations at the candidate's
symbol addresses. The only substituted undefined target is the single
`native_disk_init_usercopy_frame` PLT32 relocation at section offset `0x4d9`,
with addend -4. That target becomes `exec_prepare_callback_entry_v1`.

The retained observer contains 32-bit boot-prefix absolute relocations as well
as PC32 and PLT32 relocations. Each is computed with its actual type and range
check. The first assembly attempt rejected the absolute relocation type; its
source, inputs, failed report and raw streams remain in the evidence. The
subsequent change adds the observed `R_X86_64_32` calculation `S+A`; it does not
change the linked image or relax complete-byte equality.

The checker also binds the complete retained `.text` of
`native_syscall_capture`, `native_disk_init_callback_observe` and
`native_disk_init_syscall_start`. The input identities are fixed:

| Retained object | SHA-256 |
| --- | --- |
| Original observer | `18182c5f1b5be58e90c714922a3a37f0b8a3207867c993678cebe8e96774fb9b` |
| Capture | `79a8bdf9ed2ee76920870baf416007cd8b74766a41e9e44bc9ba00d90d99a73c` |
| Callback observe | `e95d31d3e2b4c0dc0474e3c1ad1c6ec2d87f56384110a8b204c7593e743ed2c8` |
| Syscall start | `567fb94051c415a506363689e82707ef5430a6895f89b17b854454d2004455d3` |

The 93-byte v2 stub is checked in full. Only its five PC-relative fields are
recomputed from the actual linked symbols; every other byte, including all
branches, moves, stack operations and held loops, must match the reviewed
stub. Its entry symbol occupies 85 bytes and the two held labels occupy four
bytes each. The initial `user_context_request` is independently bound to the
candidate callback and its actual syscall-stack start and top.

## Parameter and return routing

The original callback first calls the retained observe provider and rejects
its nonzero return before loading the captured frame slot. The six machine
words passed at the original bridge site are:

| Register | Original bridge | Prepare call in v2 stub |
| --- | --- | --- |
| RDI | Captured raw frame | Same raw frame |
| RSI | 160 | 160 |
| RDX | `0x600000` | Original R8, `system_context` |
| RCX | 4096 | Original R9, 122880 |
| R8 | `system_context` | `exec_prepare_workspace` |
| R9 | 122880 | 522800 |

The stub tests the low 32 bits of raw RAX at offset 112. Non-59 calls tail-jump
to the retained usercopy provider without changing the six words or adding a
stack frame. For syscall 59 it saves R12, retains raw in R12, moves the original
context pair from R8/R9 into RDX/RCX, and only then installs the workspace pair.
The earlier unassembled v1 draft omitted those context moves; the actually
linked and checked candidate uses v2.

After prepare returns, continuation receives RDI=status, RSI=saved raw,
RDX=160, RCX=workspace, R8=522800. Its action zero returns to the original
callback-dispatch path; this is the continuation's errno handling, not a
successful exec commit. Action 32 goes directly to the distinct READY held
loop. Any other continuation result goes to the distinct protocol-failure
held loop. Both held loops use CLI/HLT and never enter the old dispatcher.

The original dispatcher action 16 enters exit-publish; action zero restores
the original callback frame; other results enter fatal-status. Observe and
exit-publish errors also enter fatal-status. The checker includes the fatal
stop call, its R12/RSP restoration and terminal loop, as well as the normal
callback epilogue and successful-exit terminal loop.

## Stack composition

Let T be the 16-byte-aligned syscall-stack top. Capture's 20 pushes put the
160-byte raw frame at T-160. Its temporary PUSHF reaches T-168. The indirect
callback call also enters at T-168; six callback saves and an eight-byte local
adjustment place its ordinary call sites at T-224.

An ordinary native call, or the old provider reached by the stub's tail jump,
enters at T-232. The syscall-59 stub additionally saves R12, placing its body
at T-240, so prepare and continuation each enter at T-248. They run
sequentially: their transitive stack bounds are compared, not added.

Fatal-status starts at T-224, pushes R12 to T-232, aligns to T-240 and calls
stop-start at T-248. Omitting this rejection path would leave the callback
composition incomplete even though it is not the maximum path.

The original Analyzer was run separately on this exact ELF. Its root report
has 1,809,804 bytes and SHA-256
`6d06a438d6a04a7a5fffba9d42c221f3d10e5caa825ecb4298d363525325305c`.
It reports `NATIVE_ROOT_STACK_BOUNDS_PASS` and excludes the external caller's
return slot from each native root bound. The assembly consumer checks the
report's schema, ELF identity, root addresses, return-slot convention,
unmodified Analyzer identity, zero unknown stack operations and the sum of
every recorded longest chain.

| Native root | Native bytes, excluding outer CALL8 | Entry debt from T | Complete bytes |
| --- | ---: | ---: | ---: |
| Callback observe | 2248 | 232 | 2480 |
| Original usercopy frame | 55960 | 232 | **56192** |
| Exec path prepare | 31976 | 248 | 32224 |
| Prepare continuation | 2712 | 248 | 2960 |
| Callback dispatch | 3352 | 232 | 3584 |
| Exit publish | 2104 | 232 | 2336 |
| Stop start | 3784 | 248 | 4032 |

The worst synchronous callback path therefore uses 56,192 bytes. The retained
policy requires three times that bound plus 4096 bytes: 172,672 bytes. The
actual 262,144-byte stack leaves 89,472 bytes above that requirement. This
uses the original non-59 usercopy path as the maximum; the old standalone
18-object prepare bound is not substituted for the complete callback graph.

IRQ, NMI, synchronous faults, nested entry and reentrancy retain separate
contracts. The capture's current-IF-clear guard and the assembly's lack of an
interrupt-enable instruction are bound here; this does not prove the separate
fault-stack or interrupt lifecycle contracts.

## Reproduction and recorded attempts

Run the checker with the exact linked ELF, original observer, the three
retained objects and the separately generated native-root report:

```text
python3 -I -S -B tools/check_disk_init_exec_caller117_assembly_v1.py \
  --elf /absolute/path/caller117.elf \
  --observer-object /absolute/path/original-runtime.o \
  --capture-object /absolute/path/original-capture.o \
  --observe-object /absolute/path/original-observe.o \
  --syscall-start-object /absolute/path/original-syscall-start.o \
  --native-report /absolute/path/native-roots-report.json \
  --output /absolute/path/fresh-output
```

The output directory must be fresh. The program rejects Python optimization
before creating output. It reads back all input identities after checking and
writes `report.json` with scope, limitations and the still-open full-image
binding gate. Exit zero means only `ASSEMBLY_NATIVE_STACK_PASS`.

The formal combined run was ai395 durable job
`1a2cbd34d4a-13a23-3e42`, with exit zero. It performed no compilation, decoder
invocation or generated-code execution. It reused the already completed
native-root report from job `1a2cbce488e-13a23-3d8a`, which performed one
original objdump decode and no compilation or subject/guest execution.

The first assembly attempt, the successful second assembly-only attempt, the
formal combined attempt, their source snapshots, commands and streams are
retained. The complete native-root work directory retains its earlier failed
attempts and final successful report. The original observer audit is also
preserved. A direct host-user read of root-owned Docker evidence returned
EACCES; the subsequent read used the same pinned Docker image and a read-only
mount, without changing the source directory's ownership or permissions.
The first evidence-copy driver also stopped at a Python syntax error before
copying any inputs. Its failed source and streams are retained; the corrected
copy driver does not repeat compilation, decoding or the completed gate.

The evidence archive and its mode-preserving index are published beside this
document. The original fixed candidate and used inputs are retained. No
incomplete full-image binding attempt is retried or represented as success.
Physical ownership/lifetime, shadow page-table allocation, replacement-page
materialization, commit freshness, canonical context publication and actual
guest execution remain outside this narrow result.
