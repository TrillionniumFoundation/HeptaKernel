# HeptaKernel continuation recovery, 2026-12-30

This directory preserves prepared source and recovery dependencies while the cloud executor and desktop tunnel are unavailable. It is a recovery snapshot, not a new native qualification or an implementation of the pending production entry changes.

Parent: `b5fa18873059fb44446aeb230518854bebb76ae1`.
The snapshot changes only this validation directory. The active default remains **102 runtime objects**; README has **22 native component rows**, and coverage has **288 checkpoints**. Full Linux rewrite and inventory completion remain false.

## Published work

| Work | Commit | Actual status |
| --- | --- | --- |
| CRC8 qualification | `c16926fb93222da049e3ab84e036541d2ef9a05b` | Published; exact CI run 52841929520 completed successfully |
| CRC8 Make entry | `31e2615d5e3f8dba0e331f1a9261ee9af015a355` | Installed and first saved replay passed |
| CRC16 qualification | `b5fa18873059fb44446aeb230518854bebb76ae1` | Published; exact CI run 52846205625 completed successfully |
| Original runtime 103/104 qualification | `66bda445c72f88aca316edae6619a82989ab9dec` | Original 48 boots preserved; default 104 adoption remains unstarted |

CRC8's first Make entry bound 714 source instances and replayed saved evidence in 18.77793408901198 seconds, with 30 static decoder processes and zero new compiler, target, library-load or guest calls.

CRC16's published original campaign binds 108 inputs / 1,197,439 bytes, 10 modules, 30 successful HIA compiler attempts, 4,915 HIA calls, 4,534 original-C calls and 18,898 attempt/return events. All 77 negative controls were rejected. Its actual C ABI returns unsigned 16-bit values; deliberately wrong wide HIA results were compared without masking. These facts concern the existing published qualification, not an execution of the pending Make entry.

The two files under `ci/` record reads of exact existing runs. No workflow was manually dispatched or rerun to produce these observations.

## CRC16 entry source

`crc16-entry/` contains five exact candidate files plus the two exact published CRC8 templates required by the installer. This is sufficient to recover entry implementation source against the complete parent repository. **Installation count and first Make entry count are both zero.**

It is not a complete replay environment. Before the first entry execution, restore the original qualified native/build/C/saved-observation reports, their referenced files, original tools and locked decoders with their bound paths and modes. The runner expects:

- Repository: `/tmp/heptakernel-0095-review`.
- Evidence root: `/tmp/heptakernel-0095-native-work-5`.
- Original report: `crc16-v1-native-r1/report.json`.

The seven published component inventories and source files must reproduce **822 binding instances**, which are not 822 distinct files. The planned entry performs one new CRC16 saved replay with 30 static decoders, zero new compiler/HIA/C/library/guest calls, and no rerun of CRC8 or the original native qualification.

Not all old preparation evidence is present here. The original preparation JSON, independent entry review report and full execution records retain their known identities in the preservation metadata but are not recovered by these seven files. A later recovery review must be labelled as a new review. No installation report or entry execution report exists yet.

The component commit stays `b5fa1887...`; the installer's expected parent must be the actual future main head, including this snapshot and any subsequent commits. Confirm that the intended installation and execution directories are fresh before first execution.

## Default 104 entry

`default104/` preserves both controller versions, their exact diff, the current Makefile/README candidates, source reviews and the unchanged original 605-input mode report.

Root's whole-file inverse checks show that the candidate Makefile makes exactly the two intended entry changes and preserves the CRC include. Reversing the README frontier replacement restores the exact parent and preserves all 22 component rows. Controller v2 explicitly imports the reviewed parent into ACTIVE and binds all 605 native input paths, byte counts, digests and modes to the original qualification.

These are source reviews. No controller AST process, candidate installation, fresh Make adoption or new guest has run. The other seven previously reviewed candidate files must still be recovered exactly from the existing checkpoint. The complete nine-file manifest and patch must bind the final parent after the CRC16 entry and any later main changes.

The original ACTIVE tree and original 48-boot qualification must be preserved. Future adoption selects the already qualified images and verifies their identities; it does not repeat the original native campaign.

## CCITT / ITU-T source preparation

`ccitt-prepared/` contains an author, strict text VM and source tests for four intended exports: CCITT bulk/byte and ITU-T bulk/byte. `ccitt-originals/` preserves four exact upstream files from Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

The independent source review in `ccitt-review/` is **STATIC_REVIEW_CLEAR_UNEXECUTED**. Its JavaScript reader checked text and content hashes without interpreting the candidate Python. No author, source VM campaign, C compiler, HIA compiler or target has run for these candidates. No generated HIA/ABI/LICENSE outputs are present.

The former 12,296-byte initial lock (SHA256 `473e608a9687b1ee0aa0ca5adcbc0f0014f9855a765ef497dd4ad1d3887240a7`) is inaccessible. The saved 14,530-byte lock is a **distinct reconstructed candidate**, SHA256 `c2b1bfa072a196fc33656edd4c3319a32a5956d9d963a93f56a49a8428631313`. It is not the old lock and inherits none of its validation. Its recovery script is also unexecuted.

Before a first campaign, review the candidate lock against the exact originals and all source dependencies. The original-C type closure, actual compiled tables, real ABI and HIA native execution still require separate qualification.

## Recovery and publication boundaries

The last successful local Git readback was the parent CRC16 qualification. The attempted later cloud recovery archive was not created; the proposed new desktop setup was aborted before dispatch. No new desktop adoption job exists.

Do not execute scripts directly from this backup hierarchy. Restore their expected dependency layout, use complete evidence, and update explicit parent bindings. Preserve successful original campaigns and retain any future failed first attempts as evidence.

This snapshot does not restart the stopped exec-publication, owned-uname, privileged terminal, mutable RB-tree or Base64 streams. The manifest lists every payload with its Git blob, byte count, mode and purpose. GitHub API publication/readback can be completed while host execution remains unavailable; it does not establish a new local Git checkout or execution result.
