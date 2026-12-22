# Fixed two-root default-frame PIT guest evidence

The frozen R4 PC/Q35 campaign **passes**: ten positive boots complete 84
actual task transfers through 94 hardware PIT IRQs. Four additional boots
exercise wrong-CR3 and wrong-return-frame controls; the independent positive
observer rejects both, with ten control IRQs recorded separately. This is an
explicit single-BSP, fixed two-root qualification. Default runtime adoption
remains false and full Linux acceptance remains `HOLD`.

The HIA task owner, actual architectural collector and compiler-emitted
selected-frame IRQ return execute in the guest. Assembly supplies the declared
multiboot setup, fixed callback transport and observations. Source, contracts,
reproduction and the remaining integration blockers are documented in
[`docs/native-default-task-pit-guest.md`](../../docs/native-default-task-pit-guest.md).

## Exact successful evidence domains

| Domain in the archive | Frozen source inputs | Actual compiler invocations | Result |
| --- | ---: | ---: | --- |
| `build/default-task-authority-pit-v2-637657-r2/` | 188 | 6 | Three ordinary native objects, original providers retained, all 13 export stack checks pass. |
| `build/default-task-irq-observe-637657-r2/` | 9 | 2 | Identical collector objects, complete privileged-read mnemonic review, standalone stack requirement 11,392 / 65,536 bytes. |
| `build/default-task-pit-guest-637657-r4/` | 215 | 12 | Six support terminals double-compiled, seven images, fourteen actual PC/Q35 executions. |

The twenty compiler invocations belong to those three original reports. The
IRQ-switch compiler bootstrap, prior first-batch host campaign, historical
guest attempts and saved readbacks retain separate accounting. The source
manifest preserves each original closure instead of replacing it with a
combined later closure.

Each guest image binds all 137,019 native text bytes from ten complete objects
in both ELF forms, permitting only four declared external relocations. The
actual boot bound is 11,968 bytes, requiring 40,000 / 65,536 bytes under the
existing policy. The IRQ bound is 12,752 bytes, requiring 42,352 / 262,144 bytes.
The syscall and fault paths are not executed in this fixture; this is not a
complete default-image four-stack qualification.

## Execution and independent observation

| R4 observation | Count |
| --- | ---: |
| Positive boots | 10 |
| Actual selected-task transfers / HIA PIT-owner entries | 84 / 84 |
| Actual positive hardware IRQs / witness-collector calls | 94 / 94 |
| Negative transport-control boots / actual IRQs | 4 / 10 |
| Positive raw-frame / selected-frame bytes | 15,040 / 15,040 |
| Positive complete authority bytes | 146,432 |
| Positive user-probe bytes | 13,536 |
| Positive complete private user-data / stack bytes | 81,920 / 81,920 |
| Positive complete page-table entries | 46,080 |
| Positive complete TSS bytes / guard words | 1,040 / 80 |
| All fourteen complete binary snapshots | 994,144 bytes |

The positive cases are roundtrip, repeated transfers, direction flags,
arithmetic flags and a user-stack boundary, each on PC and Q35. Hardware CPU
traces independently establish the interrupted CPL3 register state, both
distinct live CR3 roots and actual loaded TSS cache. Complete page-table
comparison admits only the specified Accessed/Dirty changes in present entries.
The last observation IRQ in each positive case has no additional PIT-owner
transition.

The wrong-root control is refused with full-u64 `-5` on the next capture, with
all 1,408 authority bytes preserved. The wrong-return-frame control switches
roots but resumes task A's GPRs when task B was selected. Both controls are
actual executions; neither receives positive task-switch qualification credit.

Independent full-matrix review is retained as
`build/default-task-pit-v2-independent-full-matrix-review-637657.json` inside
the archive. It rereads all 215 source inputs, all ten object bindings across
seven images and both ELF forms, and all fourteen complete snapshots/traces.
Its replay adds zero native subject calls and zero guest boots.

## Preserved history

All files from the earlier output directories are retained without deletion:

| Attempt | Original result | Treatment |
| --- | --- | --- |
| Guest R1 | Input-qualification assertion; no completed execution | Original failure report retained. |
| Guest R2 | `KeyError: 'records'` during ELF binding, before guest launch | Complete outputs and frozen input copies retained. |
| Guest R3 | First successful PC roundtrip | One boot, two transfers and three IRQs; excluded from formal R4 totals. |

The independent R3 review records the CR4 PCIDE/LA57 observer-mask correction
and 24 altered saved-record/trace refusals. It executes no new guest. The
earlier component review and all its stdout/stderr files are also retained;
its referenced authority R1 artifacts belong to the separately published
[first-batch archive](../default-task-authority-pit-v2-20261222/README.md).

## Archive and readback

[`native-guest-raw.tar.xz`](native-guest-raw.tar.xz) contains **1,226 regular
files and 22,001,097 original uncompressed bytes**, including complete native
R2, collector R2, guest R4, historical R1–R3, all three independent reviews,
delivery check logs, frozen source copies and the two delivery source files.
The original compiler releases and QEMU runtime remain explicit external
prerequisites with identities bound by the reports; their entire distributions
are not duplicated in this archive.

- Archive size: **576,524 bytes**.
- Archive SHA-256: `73b41da662d4dd865da1d780b623c81c8e7bf537254db4e60d3339b63d24b071`.
- [`archive-members.json`](archive-members.json) records every member's original
  path, complete byte length and SHA-256.
- [`archive-readback.json`](archive-readback.json) records reopening the archive
  and comparing every member byte-for-byte with the original file. There are
  no duplicate or unsafe member names and no nonregular archive members.
- [`source-manifest.json`](source-manifest.json) preserves the three original
  source domains, plus the separate later Make/documentation identities.
- [`summary.json`](summary.json) contains exact counts, original report
  identities, historical status, stack bounds and review identities.

Original absolute report paths and source identities are unchanged. Delivery
documentation, Make targets and archive generation do not relabel the earlier
native builds or guest executions. Strict saved verification needs the original
path layout and retained qualified compiler/QEMU dependencies; fresh
reproduction elsewhere uses new output directories.

## Reproduced delivery checks

The archive retains command JSON plus complete stdout/stderr for:

```sh
make -f tools/default_task_pit_guest.mk check-default-task-pit-guest-source

make -f tools/default_task_pit_guest.mk verify-default-task-pit-guest-saved \
  PIT_GUEST_NATIVE_REPORT=build/default-task-authority-pit-v2-637657-r2/report.json \
  PIT_GUEST_OBSERVE_REPORT=build/default-task-irq-observe-637657-r2/report.json \
  PIT_GUEST_REPORT=build/default-task-pit-guest-637657-r4/report.json
```

Both exit zero. The source stage passes 19 authority tests and eight IRQ-switch
source-contract tests. The saved stage uses the original authority and
collector verifiers, then rechecks all fourteen guest executions. It adds zero
compiler invocations, zero native subject calls and zero guest boots. A
separate `make -n -j4` check confirms the explicit arguments and serial stage
ordering without executing the campaign again.

Physical task leases, the complete default syscall/wait/exit coordinator,
nonzero TLS continuity, actual reclamation and complete default-image
qualification remain the next integration boundaries.
