# Independent saved artifact audit — ordinary regular seek R2

This capsule preserves the single independent saved-only audit of the ordinary six-object graph published at commit 7f05ac436c0196d3485c4c747e39775b6375d0df, under `validation/native-ext2-regular-fd-seek-owner-v1-20261222/objects-r2/`.

The authoritative audit job `1a2a0c248b2-d253-e903` completed with exit 0. The unchanged saved graph verifier read all 336 declared project sources, all 389 frozen graph files and all 16 directly consumed qualification files. The audit also read all 43 complete tool-closure files before and after. Source, graph and tool bytes/modes remained equal, and all ten complete export stack proofs passed the existing policy `3 * (complete_body_bound + 8) + 4096 <= 65536`.

## New execution and exact raw streams

This audit ran exactly one read-only objdump process. Its full 314,885-byte input, empty inherited stdin, exact argv/tool identity, 4,236,672-byte raw stdout, empty raw stderr and exit 0 are retained. It ran zero HIA compilers, native gates, subject library loads, subject calls, privileged operations, child Python readers or guests. Packaging ran none of those operations and did not repeat the successful audit.

The original fresh graph recorded 13 HIA compilations, one ordinary gate and two decoder launch events. Its decoder raw streams were not originally retained. The new audit streams belong only to this independent audit and do not replace or reconstruct those historical streams.

## Preserved reader and phase-specific coverage

The audit driver is derived from the published B6 audit at commit 1407295140e61d0642a09075b3bd5710eb2987bf through twelve exact path, identity, count and schema replacements. Full reverse transformation recovers the complete original driver. All eleven function/class bodies and the graph's seven complete verifier functions remain byte-identical. The copied original driver and exact transformation list are included.

The original graph preflight counted 167 project modules; this saved audit counted 166. Both actual values and the exact module-set comparison are retained in `module-count-comparison.json`. The normal-import preflight retains the builder's canonical module name; the saved CLI uses `runpy.run_path(run_name='__main__')` and restores the auditor's main module before collecting the module inventory. The builder source is still among all 336 actual project reads. Later unreferenced host-runner additions are not reclassified as old graph inputs.

## Complete evidence and dependency

The capsule contains every original new audit file, its complete decoder streams, the original preparation/audit durable job files, exact source derivation, module inventories, the decoder binary, full source/artifact/tool dependency mappings and the published graph manifest. All 913 members of the external graph capsule were read in full before each relevant original path was bound by bytes and mode. Every member of this new archive is decompressed and compared with its original bytes, mode and inventory.

Restore the published external graph capsule using its recorded exact original paths and verified manifest before examining these saved records. These are immutable audit outputs; a future replay requires a new output revision. No default runtime, privileged guest or full Linux acceptance is qualified here.
