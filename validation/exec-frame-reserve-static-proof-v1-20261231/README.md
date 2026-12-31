# Complete six-frame static evidence

This capsule preserves the actual closed two-object build, independent reserve/abort/handoff stack analyses, and all data-only validation controls. See [the detailed proof and ownership review](../../docs/exec-frame-reserve-static-proof-v1.md).

## Actual result and scope

The final owner source is 65,227 bytes, SHA-256 d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80. Its original PMM provider body is preserved. The actual four compiles produce two objects, five ordinary ABI records and one external rel32 call. Complete ordinary metadata and all linked text are verified.

The independent invocation bounds, including each external return address, are 18,416 bytes for reserve, 18,640 for abort and 18,448 for handoff. The unchanged three-times-plus-4,096 policy requires at most 60,016 bytes. Both 65,536 and 262,144 standalone candidates pass. All 38 native functions and 11,583 native instructions are covered by the four export analyses; the two exact padding instructions are separately verified.

All eleven controls pass: relocated intact evidence, calculated capacity rejection, and nine malformed evidence variants. No generated object or library, physical-frame routine, native admission gate or guest was executed. Runtime qualification/default adoption remain false. These entry proofs do not establish a complete live caller, fault-handler stack, terminal ownership implementation or global invalidation of copied lease bytes.

## Complete archive and input inventory

The eighteen archive parts concatenate to **1,050,652 bytes**, SHA-256:

bff770e40adaff42c14e4b6e555b9f8b613e329a3cb8d391acde1b268d62477e

The archive contains **4,045 regular files totaling 98,760,728 bytes**. Every file was read back against its original bytes and mode. The complete 778,616-byte member index is retained as a 34,568-byte XZ file. The summary, compressed index, decompressed index, every archive part and every restored member are pinned and checked by the restorer.

Contents include:

- attempt-03: the original metadata-reader KeyError, complete four-compile/link outputs, frozen inputs and independent read-only diagnosis. Its FAIL report is unchanged. The diagnostic-only Git-header typo has an explicit correction.
- attempt-04-setup: confirmed cancellation of a stalled Git fetch before another compile/build started.
- attempt-05: successful repeated two-object build, 274 frozen source inputs, 290 build artifacts, complete streams/commands, both stack results, full objdump output and complete function/longest-path reports.
- controls-01: all eleven independent copies, every mutated byte, adjusted manifest, original command and process streams, complete checker outputs and final control report.
- sources: exact builder, stack checker, control program, original Analyzer and unchanged stack policy.
- selected-compilers: the full five admitted compiler payloads and original qualification receipt. The actual build uses disjoint/views; host Python/binutils identities are retained in their original reports.
- provenance: complete remote Git readback of the original refusal capsule and the two published static tools.

The earlier original-owner compiler exit-2 refusal is retained separately in [its complete capsule](../exec-frame-reserve-compile-refusal-v1-20261231/README.md), recovery 11ded9bd2784e0b5128c9caec17ddc2911080792. It is not transformed into a successful result.

## Restore and replay

Restore only inert files into a fresh canonical directory outside this capsule:

    python3 -I -S -B validation/exec-frame-reserve-static-proof-v1-20261231/restore.py --output /absolute/fresh/frame-static

Restoration success proves complete byte/mode recovery. It does not rerun numerical analysis or execute any archived binary. An actual successful restoration receipt is included.

With the repository's current pinned checker, repeat either read-only proof against the relocated build:

    python3 -I -S -B tools/check_disk_init_exec_frame_reserve_stack_v1.py --evidence-root /absolute/fresh/frame-static/attempt-05/build --output /absolute/fresh/frame-proof-65536 --candidate-bytes 65536
    python3 -I -S -B tools/check_disk_init_exec_frame_reserve_stack_v1.py --evidence-root /absolute/fresh/frame-static/attempt-05/build --output /absolute/fresh/frame-proof-262144 --candidate-bytes 262144

Outputs must be fresh and outside the checkout and evidence root. Original host absolute paths are not required; the relocated-positive control actually exercises this property. Recompilation uses the existing full selected-five toolchain restoration protocol. The compiler payload copies here preserve provenance and are not themselves a replacement for that admission protocol.

Neither this capsule nor its restorer changes any kernel stack capacity or default runtime route.
