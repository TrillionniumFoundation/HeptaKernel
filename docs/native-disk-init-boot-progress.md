# Native HIA boot progress owner

One ordinary HIA object owns the four remaining nonfatal boot phase transitions
and their associated counters. It is intended for four concrete call sites in
`arch/x86_64/disk_init_boot.S`; it adds no provider, compiler profile, privileged
instruction, terminal operation or device I/O.

## Event contract

`native_disk_init_boot_progress(runtime: mutbuf, event: u64) -> u64` has three
native register words: the original runtime pointer, its length, and the event.
The root must have exactly 512 bytes. Both the length and event are checked at
full native width before any payload access.

| Event | Actual boot boundary | Ordered changes | Result |
| --- | --- | --- | --- |
| 2 | Successful memory admission, before memory-start arguments | phase at 16 becomes 2 | 0 |
| 4 | Successful snapshot, before original import arguments | phase at 16 becomes 4, then counter at 56 increments with u64 wrap | 0 |
| 11 | Successful timer-start guard, before the original user-entry arguments | phase at 16 becomes 11, then counter at 104 increments with u64 wrap | 0 |
| 14 | The original user-entry call unexpectedly returns | phase at 16 becomes 14 | 1 |

Event 14 deliberately produces the original constant diagnostic one. It does not
propagate the old RAX value from the user-entry provider. Its host invocation
returns normally with one; that observation is not an architectural user return
or terminal execution.

An unknown event or wrong root shape returns unsigned -22 and preserves the
complete allocated root. Values such as 4 + 2^32 and 14 + 2^63 are unknown events,
even though their low bits resemble valid events. Only the selected event's
counter changes; events 2 and 14 change no counter.

Events 2 and 14 preserve 504 runtime bytes: intervals (offset, length) (0, 16) and
(24, 488). Event 4 preserves 496 bytes: (0, 16), (24, 32), (64, 448). Event 11
preserves 496 bytes: (0, 16), (24, 80), (112, 400). Phase publication precedes the
selected counter's load and wrapped update in the HIA source.

## Actual transport and stack obligations

The caller supplies the original exclusive, nonreentrant `exec_fetch_context`
root beginning at `runtime_state`. Its physical identity, 512-byte extent,
writable non-executable load and separation from active stacks require runtime
binding. This is the existing one-BSP boot path with interrupts disabled.

All four calls target the same export and object. The first three use a full-u64
zero-status guard to the unchanged `fatal_status` path. The event-14 result goes
directly to that original unconditional fatal jump. Original provider calls,
status guards and arguments remain bound; the progress owner calls no imported
provider. In particular, the phase-2 binding must replace the previous ten-byte
assembly phase store between the memory-admission guard and memory-start
arguments with a continuously checked HIA call and guard.

The complete boot CFG must account for all four direct calls and every internal
helper of this object, with the existing 65536-byte budget, three-times capacity
multiplier and 4096-byte reserve. Standalone stack measurement does not qualify
the complete boot, fault or syscall path. The fatal-status and stop-report owner
is separate; this component does not change fatal diagnostic publication,
interrupt disabling, stack realignment, report-provider status handling or halt.

## Native qualification and independent oracle

The native builder uses the locked released disjoint compiler, compiles the
unchanged source twice with an empty PATH, checks identical bytes, validates the
single exported ABI, and admits one object with one ABI record and zero external
relocations through the original native gate. Complete linked text, metadata,
source closure, compiler qualification and transitive stack measurement are
retained. No compatibility result is manufactured by a host implementation.

The byte oracle takes an independent initial runtime root and event. It computes
a full expected output array, preserving all unselected bytes. The ordinary
campaign has 1167 cases:

- 256 combinations of event, counter boundaries and prior phase.
- 768 single-bit phase/import-counter/entry-counter cases across all events.
- 64 seeded random cases and 12 whole-root patterns.
- 24 repeated transitions on the same allocation, including both counter wraps.
- 23 unknown or full-width high-bit events.
- 20 wrong-shape cases across the four valid events.

Each declared ordinary buffer extent is fully allocated. The campaign compares
all payload bytes and both 64-byte guards, and preserves complete before/after
roots in its trace. Event-14 result one is tested alongside zero results and
refusals without classifying it as a guest return.

Thirty-six separately compiled, normally returning source variants test shape
and event admission, low-u32 event aliasing, omitted/wrong phase updates, wrong
phase offsets and results, omitted/wrong/truncated counter updates, counter
corruption on phase-only events, word-helper mistakes and preserved-region
writes. Each has an unchanged original witness with the same inputs. Every
variant must differ from the independent oracle, while keeping its ABI and
ordinary native execution path. This yields 1203 unmodified ordinary entries,
including 1155 admitted events and 48 refusals, plus 36 variant entries: 1239
ordinary native returns. The unmodified refusals are 22 shape refusals and 26
unknown-event refusals.

Separate raw-ABI instrumentation reserves every declared virtual extent and
makes the entire payload inaccessible with PROT_NONE. Twenty-four probes test
wrong lengths (including four lengths of 512 + 2^32), and 23 test unknown events
with exact 512-byte shape. All 47 must return -22 before reading or writing any
payload. These deliberately inaccessible mappings are not ordinary writable
mutbuf entries. One separately compiled early-payload-read variant must fault in
an isolated process on a valid-shape, high-word unknown event, proving that the
protection assay detects an early load.

The combined test therefore has 1287 native function entries: 1239 ordinary
returns, 47 protected refusals, and one isolated expected fault. Thirty-six
semantic variants and the one early-read variant remain distinct in the reports.
No native machine bytes are patched, and no provider stub, privileged operation,
architectural return or guest is executed.

## Reproduction and evidence

```sh
python3 -B tests/disk_init_boot_progress_build_support.py \
  --core-compiler /path/to/native-compiler \
  --disjoint-compiler-dir /path/to/link-disjoint-compiler \
  --output build/disk-init-boot-progress-native

python3 -B tests/test_disk_init_boot_progress.py \
  --native-report build/disk-init-boot-progress-native/report.json \
  --output build/disk-init-boot-progress-host
```

Retain both complete output directories. They contain source snapshots, compiler
qualification and outputs, original and variant objects, gate input/output,
linked libraries, loaded-text bindings, seed, exact case inventory, complete
guarded trace, attempt/return journal, protected child mappings and outcomes,
command output, stack receipts and per-file identities. Trace readback compares
every retained entry with the seeded inventory and byte oracle without adding
native calls.

Source-only publication and a standalone PASS do not qualify the four integrated
boot boundaries. Runtime binding and the unchanged full acceptance gates remain
required; full Linux acceptance remains HOLD.
