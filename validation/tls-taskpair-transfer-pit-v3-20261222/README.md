# Ordinary IRQ-aware TLS pair-transfer evidence

The native PIT v3 transfer component and ordinary host campaign **pass**. The
actual host executes 2,202 native calls: all 1,858 original v2 cases plus 344
additional IRQ-aware cases. It compares 14,445,120 complete backing bytes and
1,409,280 guard bytes. Privileged-provider calls, real task switches and guest
boots remain zero. Default runtime adoption is false and full Linux acceptance
remains `HOLD`.

The [component contract and reproduction instructions](../../docs/native-tls-taskpair-transfer-pit-v3.md)
describe the exact version-2 IRQ witness, the preserved source and APIs, the
ordinary state machine, and the remaining hardware integration requirements.

## Actual artifacts and source domains

| Domain | Complete frozen inputs | Recorded result |
| --- | ---: | --- |
| Native R2 | 249 | Two identical subject-object compilations; one admitted object, nine ABI records, zero external calls. |
| Host R1 | 177 | 2,202 actual ordinary native calls; full roots, guards, retained-allocation continuity and saved replay pass. |
| Independent review | Twelve explicitly identified source files plus the two complete reports | Original source inverse reconstruction, exact builder/host preservation checks and direct saved IRQ-transition checks pass. |

The native object is 69,944 bytes, SHA-256
`6e540a9fa8992f80df0ad9a8406213d09de3ee71e1f124b92f2ac0d0a33f7a36`.
All 65,815 native text bytes and the complete ABI metadata are bound into the
host library. The loaded text is checked before and after execution. The
original admission gate retains its 24-object and 1,024-record capacities.

All nine export stack paths pass the unchanged standalone policy. The maximum
measured export bound is 10,712 bytes; including its call-return debt and the
existing margin requires 36,256 / 65,536 bytes. This standalone result is not
a combined guest or default-runtime stack qualification.

## Behavior and independent review

| Actual ordinary host observation | Count |
| --- | ---: |
| Accepted / refused data controls | 251 / 1,951 |
| Calls retaining the same root allocations | 192 |
| New IRQ observe / activate calls | 55 / 219 |
| Continuous synthetic pair activations | 32: sixteen original syscall-path and sixteen new IRQ-path activations |
| Failed-state reentry refusals | 90 |
| Complete saved call records | 2,202 |
| Privileged-provider calls / real task switches | 0 / 0 |

The review confirms all seven original exports and all 22 original HIA
function bodies are byte-for-byte preserved. Removing the three appended
bodies and reversing the export-list extension reconstructs the entire
original source. The new hardware predicate contains only four declared
version/geometry substitutions. The two new public bodies change only their
names and the hardware predicate they call.

The original builder and host routines are retained apart from the explicit
expanded source set, nine-record ABI shape, new output names and declared
activation count. Using the actual host seed, the reviewer confirms the entire
1,858-case original prefix is unchanged.

Direct independent checks of saved results cover all 274 new IRQ export calls:
twenty successful observations, seventeen successful activations, 182 exact
FAILED/partial-write publications and 55 prewrite refusals. Sixteen successful
IRQ activations are continuous pair transfers; the seventeenth is a valid
flags-control activation. These ordinary records are not evidence that real
TLS hardware changed.

The review receipt is retained inside the archive at
`build/tls-taskpair-transfer-pit-v3-independent-review-637657.json`. The complete
review script and its original author/native/host readback logs are retained
as well. Review and saved replay add zero compiler invocations, zero native
subject calls and zero guest executions.

## Historical failure

The original native R1 attempt stopped with
`FileNotFoundError(2, 'No such file or directory')`. Its complete 420-byte report
is preserved separately and remains FAIL. Native R2 is the successful build;
the old report has not been relabeled or replaced.

## Complete archive

[`native-host-raw.tar.xz`](native-host-raw.tar.xz) retains **480 regular files
and 10,573,036 uncompressed original bytes**. It includes the complete native
R2 and host R1 directories, historical R1 failure, original frozen input copies,
independent review, delivery checks and separate later Make/documentation
copies. No original trace or native artifact was deleted or reduced.

- Compressed archive size: **940,820 bytes**.
- SHA-256: `65bbd940fde7c8e39d908f249a09d5f2871fd695e1d1405d4e87fd0507342889`.
- [`archive-members.json`](archive-members.json) lists each member's complete
  length, digest and original absolute path.
- [`archive-readback.json`](archive-readback.json) records reopening the archive
  and comparing every member byte-for-byte with its original file. All members
  are regular files with distinct safe relative names.
- [`source-manifest.json`](source-manifest.json) keeps the native and host source
  closures separate from the later delivery metadata.
- [`summary.json`](summary.json) records original report identities, exact
  observations, stack bounds, the review and the preserved failure.

Original absolute report paths are retained. The qualified compiler releases
and their original admission dependencies remain external prerequisites; their
distributions are not duplicated in the archive. Strict saved verification
needs those original paths and identities. A new checkout or output location
should perform a fresh build and campaign rather than rewrite an old report.

## Delivery verification

The retained delivery commands both exit zero:

```sh
make -f tools/tls_taskpair_transfer_pit_v3.mk check-tls-taskpair-transfer-pit-v3-source

make -f tools/tls_taskpair_transfer_pit_v3.mk verify-tls-taskpair-transfer-pit-v3-saved \
  TLS_PIT_V3_NATIVE_REPORT=/tmp/heptakernel-tls-transfer-pit-v3-637657-r2/report.json \
  TLS_PIT_V3_HOST_REPORT=/tmp/heptakernel-tls-transfer-pit-v3-host-637657-r1/report.json
```

The source guard checks exact authoring and model-prefix preservation. The
saved target uses the original strict native and host verifiers and rereads
all 2,202 call records. A separate `make -n -j4` check confirms serial stage
ordering and explicit qualified compiler arguments without rerunning the host.

Actual nonzero-TLS IRQ restoration, protected destination activation,
selected-frame return, physical task leases and default-runtime integration
remain separate qualification work.
