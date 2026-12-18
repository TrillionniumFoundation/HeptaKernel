# Dispatch receipt five-object build295: actual compile and preserved-report verification

The four dispatch-receipt HIA entries introduced in source294 were compiled with their unchanged supplied-interval, owned-group, leaf and group providers. This package records the unique actual build and a separate verification of its unchanged original report.

## Actual result

| Measurement | Actual result |
| --- | ---: |
| Objects | 5 |
| ABI records | 20 |
| Exported entries | 13 |
| External rel32 relocations | 12 |
| ABI metadata bytes | 6560 |
| Completed component source pairs / compiles | 5 / 10 |
| Maximum policy stack requirement | 61840 bytes |
| Fixed stack capacity | 65536 bytes |
| Receipt/provider subject calls in this build | 0 |

Object order is receipt, caller, coordinator, leaf, group. ABI record counts are 6, 4, 6, 3, 1. All object text and all thirteen linked exports were checked; only the twelve declared rel32 sites may change. The linked library is 204880 bytes, SHA256 ef48271e95791b0c89a5e27123508f7e8e7d4269c752beb9e4755da12982ed2e.

The maximum is the capture entry. Per-new-entry requirements are init 55696, capture 61840, observe 30832 and account 61648 bytes. Each is computed with the unchanged rule 3 * (measured export bound + 8) + 4096. This is a standalone graph measurement; full runtime interrupt/capture-point stack qualification remains separate.

## Original execution

Root launch dfb37b, terminal 790b71, exit 0; controller elapsed 11.22247673899983 seconds. The build phase completed in 4.8391659570042975 seconds and original-report verification in 1.9476565299992217 seconds. Both stderr streams were empty. Both process groups were terminal without cleanup signals, and no output-budget violation was observed.

The native admission tool executed in its existing scope. No new receipt/provider subject entry, real scheduler, EOI, clock, task-lifetime or syscall operation executed. Ten component compilations are recorded separately from prelink-tool compilation; total compiler invocation count remains null rather than an inferred total.

The original native report is 495292 bytes with SHA256 ef86c4cc06a4402b1324d1a9658b972b461c5ca29977dc6932dee5029953ff41. Its original bytes occur as report.json in each full native archive. native-summary.json is explicitly a projection and does not replace it.

## Exact inputs and retained outputs

All 95 current source files and saved source copies matched in full bytes; seven critical ASTs were recomputed. Eight original compiler artifacts, seven host tools including Python, the prior compiler report's 27 input digests and all frozen review/data inputs were rebound. The resource gates stayed at 32 MiB workspace, 250 MiB tmp and 65536 stack bytes.

- Each native archive contains all 135 original files, totaling 4010513 raw bytes, including objects, linked code, complete source copies, metadata and the full report.
- The after-build and after-verify archives are byte-identical: verification preserved all original outputs.
- Command archives contain three files after build and six after verification. Their full stdout, stderr and exit records are preserved.
- The complete preparation archive contains 141 members totaling 2568374 raw bytes: the 95-source snapshot, deterministic preparation inputs, prior validator revision, all source/controller/input reviews and retained root tool replies.

All *.tar.xz.base64 transports contain complete base64 plus one LF; decode them to recover the binary identities in manifest.json. Build from the exact archived source snapshot when reproducing this evidence. Current repository documentation may later gain qualification banners; no historical archived input is rewritten.

## Scope

Source294's frozen ABI and source-freeze qualification fields remain their historical source-stage record. This package adds actual compile/link/text/metadata/stack evidence. Ordinary native functional execution and composed reference-model evidence are separate stages. Full Linux acceptance remains HOLD and full_rewrite_complete remains false.

Independent passive execution review also passed. It independently parsed the ELF records, compared the complete text and metadata, rebound all inputs and original archives, and checked all thirteen recorded stack arithmetic rows. It performed no compiler, decoder, model, DSO or subject execution. Its complete 45-member archive and original tool replies are included.
