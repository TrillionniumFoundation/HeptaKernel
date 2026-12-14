# Normal TLS base-commit fixture

## Checkpoint and entry contract

This checkpoint authors a normal CPL0 GNU assembly fixture and an independent
observation/replay driver. It has not booted this new fixture. The root's
earlier compile-only run of source 45f63c produced two identical native
objects: 10,568 bytes, SHA-256
`271e8cb8132d2d8c64965b6da8f6bac456d155c36a1e843bb27c217fe3536cab`.
That run measured exported bound 5,048 bytes and standalone requirement
19,264/65,536, with zero subject calls. This fixture pins those actual object
bytes; it does not treat compilation as hardware qualification.

The subject remains
`native_x86_tls_base_commit(readbuf32, mutbuf128, u32, u64) -> u64`,
one effect-30 contract-7 object with no imports. It is linked intact.
There is no second kernel-buffer metadata document, ordinary prelink-gate
claim, rewritten subject text or modified privileged control.

The fixed environment is one BSP, long mode, CPL0, IF=DF=0 and caller-established
kernel GS active. All actual nonzero base values belong to allocated
identity-mapped 4 KiB arenas. FS/GS selectors loaded by fixture setup are
only zero or the valid data selector 0x10. Source code, MSR operations and
buffers are not changed to provoke exceptions. NMI, nested entry, production
task ownership and default syscall 158 remain outside the qualification.

## Intended ordinary campaign

Each PC and Q35 boot has eight configurations: four SET_FS and four SET_GS.
Every success has the selected selector zero. Half of the configurations
have the unselected selector at the valid nonzero value 0x10, which must
remain unchanged. FS, inactive user GS and active kernel GS have distinct
allocated roles; user and active kernel GS differ in every recorded state.

Each configuration uses the following sixteen-step sequence on the same
two allocations:

| Steps | Operation |
| --- | --- |
| 0–1 | Apply desired A, then apply A again |
| 2 | Unsupported option GET_FS: normal -95 |
| 3–6 | Independently stale each expected word: normal -116 |
| 7 | Desired equals the exclusive bounded limit: normal -1 |
| 8–9 | Expected lengths 31 and 33: normal -22 |
| 10–11 | Receipt lengths 127 and 129: normal -22 |
| 12 | Valid selected data selector 0x10: normal -95 |
| 13–14 | Restore the valid zero-selector baseline, apply desired B twice |
| 15 | Both declared lengths zero: normal -22 |

All declared lengths fit the complete allocated backing. Stale expected
words change ordinary input data only; they are never loaded as hardware
selectors. The range-refused desired scalar is not written to an MSR.
Case 12 uses a valid selector; its nonzero refusal is not completed SET.
All source IF/DF guards remain present, but this fixture does not execute
the IF/DF refusal or the postwrite mismatch path.

The designed total is 256 subject entries across two boots, with 64 applied
observations and 192 precommit refusals. The latter include 80 shape, 64
stale-expected, 16 range, 16 option and 16 selected-nonzero refusals. These
are planned inventory counts until an actual driver receipt records them;
the implementation derives counts from all replayed observation rows.

The four success steps include same-allocation repeats. Every subsequent
refusal preserves an old APPLIED receipt. The oracle requires the nonzero
current return and rejects authorization from that surviving phase. It does
not clear receipt before a refusal or silently replace its previous bytes.
This directly exercises receipt reuse, while real task-level authorization
still requires future trusted integration.

## Full roots, hardware and register observation

Expected uses 32 guard bytes, 64 backing bytes and 32 trailing guard bytes,
a 128-byte allocation. Receipt uses 32 guard, 160 backing and 32 guard bytes,
a 224-byte allocation. The successful subject owns only the first 32 and
128 backing bytes respectively. Extra backing and every guard are compared
before and after every call. Both allocations are independently seeded at
the start of a configuration and then reused.

The fixture independently reads FS_BASE, inactive GS, active GS, the two
visible selectors, RFLAGS and CS before and after each call. The caller
samples RSP outside the observation helper's own frame. All six SysV
callee-saved registers are recorded on both sides. The oracle checks
CPL0, IF/DF clear, the expected caller stack location, fixed sentinel and
complete register preservation. Other arithmetic RFLAGS bits may differ.

Expected input is assembled from independent GNU register reads, not from
the HIA snapshot object. The Python oracle carries an independent hardware
and full-allocation model across calls. It computes the selected MSR, desired
poststate and all sixteen receipt words; it compares every actual root and
guard byte with that result. For refusals, both MSR domains, active GS,
selectors and complete receipt must remain unchanged.

Before/after differences directly show selected-base changes where values
differ. Successful unchanged-value writes remain separate observations.
`source_admitted_wrmsr_paths` is derived from the admitted original source
and returns, **not a directly traced hardware-instruction count**. Likewise,
the no-WRMSR refusal boundary combines exact source guards with unchanged
hardware observations. No trace-based WRMSR execution counter is claimed.

## Complete stream and object custody

The stream has a 104-byte header, 128 records of 1,040 bytes per board,
and two complete copies of the loaded HIA text. Its fixed record layout is:

| Byte interval | Content |
| --- | --- |
| 0–63 | Ordinal, configuration, step, two lengths, option, desired, full return |
| 64–103 | Five baseline hardware configuration words |
| 104–111 | Expected-word mutation offset or all-ones sentinel |
| 112–175 | Eight before hardware/flags/CS/RSP words |
| 176–239 | Eight after hardware/flags/CS/RSP words |
| 240–287 | Six callee-saved registers before |
| 288–335 | Six callee-saved registers after |
| 336–463 | Complete expected allocation before |
| 464–687 | Complete receipt allocation before |
| 688–815 | Complete expected allocation after |
| 816–1039 | Complete receipt allocation after |

The driver checks exact length, every row, and both full loaded-text copies.
It retains original binary streams and replays all comparisons without
another subject call. Successful complete execution would compare 114,688
backing bytes and 65,536 guard bytes across the two boots; final receipts
calculate those totals from actual rows.

The complete original HIA object is copied without alteration, linked to
the assembly observer and converted to the boot ELF32 container. The
observer checks identical PT_LOAD bytes, complete allocated sections,
symbols and contract metadata in ELF64 and ELF32. The sole subject call,
all thirty argument-transport bytes, the full-RAX result store, main call
and initial stack reset are bound in both images. Static BSS extents are
disjoint; root buffers, arenas, output records and the fixed stack belong
to their recorded load segments. This is not a general hardware page
permission or unrelated physical-owner proof.

`TLS_SUBJECT_BYTES` is passed to GNU as from the original measured text
length. Both subject copies and the stream header use that value. No source
estimate or edited object substitutes for the complete original text.

## Fixed stack proof

The unchanged isolated analyzer covers run_cases, hardware configuration,
independent reads, output, and every reachable HIA helper. The caller frame
is 40 bytes, the subject call return is 8, and the main return is another 8:

```text
maximum = 8 + 40 + 8 + measured_subject_bound
required = 3 * maximum + 4096
required <= 65536
```

The driver independently recomputes the native bound and requires agreement
with the original component receipt. Given its measured 5,048-byte bound,
this layout would require 19,408 bytes; that arithmetic is a design
expectation until the complete linked image passes the actual analyzer.
The stack, multiplier and reserve never change. This is a synchronous
normal path, not an exception or nested-entry proof.

## Running and evidence boundary

```sh
python3 -B tests/test_x86_tls_base_commit_normal.py \
  --native-report /absolute/path/to/component/report.json \
  --qemu /absolute/path/to/qemu-wrapper \
  --qemu-binary /absolute/path/to/qemu-system-x86_64 \
  --output /absolute/new/output
```

The pinned QEMU ELF is version 10.0.13, SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`,
with PC/Q35, qemu64, one BSP, 64 MiB and TCG. No host subject library is
loaded. The driver performs no extra native compilation; it verifies the
original compile receipt and uses the original object. A fresh compiler
build is required if its immutable source-path custody no longer matches
the current checkout.

All source inputs, original command outputs, tools, both images, full
streams and the exact artifact set are retained and reread. `verify`
recomputes structure, stack and ordinary data comparisons without another
boot. A future PASS covers only this caller-established normal subset.
It does not establish task/epoch authority, cached thread publication,
plan-pending lifecycle, selector clearing, atomicity, rollback, GET copyout,
or default syscall 158. Full Linux acceptance remains HOLD.
