# Independent saved artifact audit — ordinary regular read R1

This capsule preserves the single independent saved-only audit of the seven-object graph published at commit fcf297f8b41c73b3e71e278e692b2b76d3477942, under `validation/native-ext2-regular-read-owner-v1-20261222/objects-r1/`.

The authoritative audit job `1a2a0e9953a-d253-ee69` completed with exit 0. The unchanged saved graph verifier read all 345 declared project sources, all 404 frozen graph files and all 16 directly consumed qualification files. The audit also read all 43 complete tool-closure files before and after. Source, graph and tool bytes/modes remained equal, and all eleven complete export stack proofs passed the existing policy `3 * (complete_body_bound + 8) + 4096 <= 65536`. The maximum required bound remains 65,200 bytes, leaving 336 bytes under that policy.

## New execution and exact raw streams

This audit ran exactly one read-only objdump process. Its full 377,912-byte input, empty inherited stdin, exact argv/tool identity, 5,092,009-byte raw stdout, empty raw stderr and exit 0 are retained. It ran zero HIA compilers, native gates, subject library loads, subject calls, privileged operations, child Python readers or guests. Packaging ran none of those operations and did not repeat the successful audit.

The original fresh graph recorded 15 HIA compilations, one ordinary gate and two decoder launch events. Its decoder raw streams were not originally retained. The new audit streams belong only to this independent audit and do not replace or reconstruct those historical streams.

The audit imports the standard-library ctypes prerequisite before project auditing. After that point it rejects CDLL/PyDLL constructors, dlopen/dlsym, subject calls and all subprocesses except the one original saved stack decoder. This is the original audit's explicit observation boundary.

## Preserved reader and phase-specific coverage

The audit driver is derived from the published B7 audit at commit 3f76ee1fbed339f8dececcdceea1d7b1cac02af0 through fifteen exact path, identity, count and schema replacements. Full position-bound reverse transformation recovers the complete original driver. All eleven function/class bodies and the graph's seven complete verifier functions remain byte-identical. The copied original driver and exact transformation list are included.

The original graph preflight reported 168 distinct project source paths in loaded modules. This saved audit retained 168 actual sys.modules entries. Those are separate measures; `module-count-comparison.json` retains the exact relative-file sets, differences and any duplicate aliases. No count is normalized. The unchanged saved CLI uses runpy.run_path with run_name='__main__'. Every declared source remains among the 345 actual project reads.

Four later host-runner/adapter additions are explicitly recorded and excluded from the original graph's qualification. This audit neither executes them nor adopts them as old graph inputs.

## Complete evidence and dependency

The capsule contains every original new audit file, its complete decoder streams, the original preparation/audit durable job files, exact source derivation, module inventories, the decoder binary, full source/artifact/tool dependency mappings and the published graph manifest. All 2,085 members of the external graph capsule were read in full before each relevant original path was bound by bytes and mode. Every member of this new archive is decompressed and compared with its original bytes, mode and inventory.

Restore the published external graph capsule using its recorded exact original paths and verified manifest before examining these saved records. These are immutable audit outputs; a future replay requires a new output revision. No default runtime, privileged guest or full Linux acceptance is qualified here.
