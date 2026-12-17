# Native TLS SET coordination

The HIA TLS-call coordinator in `src/disk_init_tls_set.hepta` connects the
original hardware snapshot, original FS/GS request planner, ordinary TLS owner
and original selector-clearing hardware SET terminal. The mixed graph contains
five complete native objects: the coordinator, owner, original planner,
original snapshot and original SET terminal. The native TLS prelink gate admits
their separate contracts 9, 1, 7 and 8; no privileged metadata is relabeled as
ordinary ABI metadata.

This is an exclusive-owner CPL0 component. The integration caller supplies an
authenticated task/incarnation/CPU/epoch binding, active kernel GS and the full
exclusion conditions required by the original terminals. The component does
not implement default syscall 158, GET copyout, process scheduling, interrupt
or NMI entry, fault recovery, or automatic recovery of a failed owner.

## Two exports and one owned root

`native_disk_init_tls_set_initialize(root:mutbuf) -> u64` requires privilege,
read, write and trap effects. `native_disk_init_tls_set(root:mutbuf) -> u64`
additionally declares atomic effects inherited from the original SET terminal.
Each receives exactly 1,024 accessible bytes through one pointer/length pair.
Incorrect size returns the full representation of `-22` without changing the
root or calling a provider. Root memory must be resident and disjoint from code,
active stacks and every other live object throughout the call.

| Root interval | Content |
| --- | --- |
| `[0,64)` | Current task/CPU/epoch/generation binding |
| `[64,80)` | Raw full-width option and desired base |
| `[80,112)` | Original hardware snapshot output |
| `[112,272)` | Original immutable 160-byte canonical plan |
| `[272,592)` | Exclusive 320-byte TLS owner |
| `[592,720)` | Original 128-byte SET receipt |
| `[720,784)` | Current completion binding copy |
| `[784,912)` | Current complete receipt copy |
| `[912,920)` | Full current SET provider return |
| `[920,928)` | Full final component status |
| `[928,1024)` | Preserved ordinary tail |

The input request and binding identity words are preserved. A successful begin
updates binding generation at offset 40 to the new generation read directly
from the pending owner at offset 320. The full original material is frozen by
the owner; the coordinator does not edit the canonical plan's pending words.

Initialization first calls the original hardware snapshot into `[80,112)`, then
passes binding, that snapshot and the owner to `native_disk_init_tls_initialize`.
The ordinary owner must be entirely zero, and the binding generation must be
zero. The returned status is stored at offset 920 and returned at full width.
A failed initialization does not reset or overwrite an existing owner. Scratch
snapshot and status bytes can change before an initialization refusal.

## SET path

The entry performs these operations in source-bound order:

1. Obtain a fresh complete snapshot through `native_x86_tls_snapshot`.
2. Build the original canonical plan from request and fresh snapshot.
3. Begin the ordinary owner transaction, binding the complete request, snapshot,
   plan, current identity and expected generation. The fresh hardware snapshot
   must equal the previously authoritative cached snapshot.
4. Copy the actual pending generation from the owner to binding, then call the
   original ordinary owner validator on the frozen transaction.
5. Pass the unchanged expected snapshot, exclusive receipt buffer, normalized
   low-32 option and complete 64-bit desired base to
   `native_x86_tls_set_commit`.
6. Copy the current binding and all 128 receipt bytes into completion evidence,
   and store the actual full-width terminal return at offset 912.
7. Complete the ordinary owner transaction, then store and return its full
   completion status.

A refusal before the terminal prevents the terminal call. Such a refusal can
leave the already-computed workspace snapshot or plan, but cannot authorize a
hardware application. A successful begin has already reserved the generation;
any subsequent validation refusal leaves that generation pending and blocks a
new begin. The enclosing runtime must resolve it before returning to userspace.

After a terminal call, completion cannot convert a nonzero current return into
success by observing an earlier APPLIED receipt. The owner verifies every
receipt word on a zero return and publishes the cache and COMPLETE phase only
when the current binding, material and terminal observation agree. FAILED
owners remain blocked. The coordinator never clears, reinitializes or retries
a failed owner automatically.

The fixed four-level SET base limit and original planner behavior remain
unchanged. A valid GET plan returns the owner's `-95` disposition before the
SET terminal; an unhandled planner option retains the planner's internal status.
These component dispositions are not a complete Linux syscall dispatcher.

## Build and evidence

`tests/disk_init_tls_set_build_support.py` verifies the retained owner, snapshot
and SET build reports, validates the released TLS-call producer, compiles the
coordinator twice with an empty PATH, and invokes the native mixed prelink gate
on sealed original objects. The linked image binds all complete object text and
all metadata sections. Only declared `rel32` call fields are changed by linking.
The ordinary owner now also exports its authenticated-caller snapshot-acceptance
transition. This coordinator does not invoke that new transition: its complete
HIA source, original eight calls and original SET ordering remain unchanged.
The enclosing runtime must accept legitimate user selector changes before
calling this coordinator, while preserving PENDING/FAILED fail-stop. The former
18-record qualification remains historical evidence for its exact owner source;
the current extended owner is checked with a strict 19-record inventory.

The expected graph is five objects, 19 ABI records and eight external call
relocations, including the owner's existing call to the original validator.

The original privileged stack analyzer measures both complete coordinator call
graphs, preserving the `3 × (export bound + 8) + 4096 <= 65536` standalone policy.
The build never loads or executes a privileged object in the host. Real hardware
execution, if observed by a separate guest campaign, is attributed to that
campaign and its exact original-provider image. Ordinary host doubles, if used,
cannot receive hardware or privileged-provider execution credit.

The original terminal assumptions still apply, including CPL0, active kernel GS,
clear IF/DF, resident roots and exclusion or a separately proved protocol for
NMI/debug/SMI/migration and the transient GS selector-clear window. The observed
identity words do not establish those conditions by themselves. Full Linux and
production runtime acceptance remain HOLD.
