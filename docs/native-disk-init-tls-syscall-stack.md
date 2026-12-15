# TLS callback: complete linked syscall-stack proof

Status: source checkpoint, not executed by its author. This document does
not transfer the successful standalone caller or SET qualifications to the
102-object callback image.

## Exact entry and retained paths

`tools/check_disk_init_tls_syscall_stack.py` is a separate observer for the
reviewed `hia-tls-singleton-callback-v1` assembly fragment. The original
runtime98 syscall checker and released canonical boot checker remain exact
source inputs. The new observer explicitly imports the already qualified
kernel-TLS stack analyzer; it does not replace or monkeypatch another module.

The checker accepts only the current HIA observer, NONBLOCK bracket, exit
publisher and callback finisher. It reuses their original physical, capture,
setup, terminal and completion binders. It additionally invokes the TLS
callback's exact byte binder and `physical_views`; source-only matching is
not sufficient. The original capture's actual instruction sequence derives
160 bytes of captured frame and 168 bytes at callback entry. The six original
callee-saved pushes and eight-byte alignment adjustment add 56 bytes. The
resulting 224-byte debt remains sixteen-byte aligned before every direct
native call.

The new assembly preserves the original u32 bridge result in EBX across TLS
completion. A TLS return of zero authorizes continuation only; it is not the
original bridge status. Complete full-RAX guards precede NONBLOCK end and
normal completion. After the original HIA finisher succeeds, the original
captured-frame pointer must be reloaded into RAX before the old register
restores and RET. None of these checks qualifies the subsequent privileged
architectural return.

## Full graph and stack accounting

Every linked object is reread. Both ELF images must retain all 98 original
objects in order plus the caller, snapshot, SET and two-export arch-prctl
object. Their complete original text and metadata remain bound; only the
declared original rel32 call fields may acquire their resolved values.

The three new native entries are analyzed from their actual linked export
addresses through every reachable function. Their union must stay inside
and reach the exact seven-object closure selected by
`mixed_gate_inventory`: caller, snapshot, SET, arch-prctl planner/validator,
original usercopy planner, original anonymous ownership and original raw
usercopy transfer. The raw leaf has no fabricated typed record. Its exact
identity and reference remain selected from the reverified runtime98 object
inventory.

| Path | Bound counted from the original syscall-stack top |
| --- | --- |
| Capture and callback prefix | Derived actual entry debt |
| Original observer, NONBLOCK begin/end and bridge | 224 + 8 + actual transitive callee bound |
| TLS owner entry, dispatch and completion | 224 + 8 + actual transitive callee bound for that entry |
| Original terminal publisher and normal finisher | 224 + 8 + actual transitive callee bound |
| Same-stack fail-stop | 224 + actual original fatal envelope and transitive stop bound |

The paths execute sequentially, so the checker takes their maximum. It
requires `3 * maximum + 4096 <= 262144`. No stack reservation, capacity
multiple or reserve changes. Standalone component bounds are never reused
as full-image values, and unresolved imports never receive an assumed zero
cost. Actual direct targets, call alignment, frame allocation, returns and
all supported instructions still use the complete original analyzer rules.
Recursion, indirect native calls, unknown stack mutations, inconsistent
merges and unmodeled stack handoffs remain refusals.

The separate fault stack does not supply initial debt to this same-stack
fatal branch. This branch keeps its original CLI, aligned stop call and
terminal halt bytes. The original reporter must remain transitively
reachable. Synchronous trap instructions remain an explicit excluded
further-exception condition; their presence is not a nested-fault proof.

## Physical and hardware limits

The TLS owner occupies context bytes [119200,120224), immediately after the
unchanged 160-byte NONBLOCK sidecar. It must be zero in both original images.
The full context, user-copy backing, GS context and captured pointer are
separate writable non-executable physical roots and exclude all four active
stacks. The raw frame intentionally occupies the already owned top 160
bytes of the syscall stack, above callback saves, return addresses and
native allocations.

The original setup and capture byte contracts bind the descriptor and
SWAPGS path. Interval checks alone do not establish current-task or GS
authority. Successful original paging and usercopy ownership, a single
exclusive BSP, stable protected state, kernel-GS-active entry and exclusion
of NMI, migration, nested entry and asynchronous observers remain necessary
external conditions. The narrow owner does not introduce a task registry or
successful exec incarnation transition.

## Input and output contract

The low-level interface is:

```python
prove(executable, physical_binding, native_build,
      expected_tls_kind="hia-tls-singleton-callback-v1")
```

It requires the complete new native report and rederives the executable
binding before analysis. The CLI takes separate `--native-report`,
`--link-report`, `--physical-report` and `--output` files. It reads and
decodes the original artifacts; it does not compile, boot or load them.

The report schema is
`heptakernel.disk-init-tls-syscall-stack-proof.v1`. A static PASS reports the
three actual transitive requirements, every component peak, all raw-object
and image bindings, source/tool readbacks, original capture/setup/finish
bindings and complete TLS physical roots. Guest, privileged-host and
changed-image execution counts remain zero. Runtime, current-task and
default158 qualification remain false.

The top-level integration must additionally run the real native mixed gate
on the sealed seven-object input and retain its actual receipt. It must
also rerun the original boot, fault and IRQ proofs, physical mapping and
return gates, and every retained runtime regression target. A stack PASS
does not replace those gates. Unknown arch-prctl options remain a declared
compatibility HOLD.
