# Independent ordinary retirement graph review

This packet records a read-only review of the original R1 eight-object, 327-page ordinary retirement graph. It does not replace the producer's original report or its later corrected R3 build.

The review fully reread the declared source and object inputs, independently reconstructed every linked object and all eight external rel32 calls, checked the 22 ABI records and 15 exported entries, and applied the unchanged original stack analyzer to a new complete disassembly. All 220,163 linked text bytes and 34,429 decoded instructions were covered. The greatest policy bound was 63,808 bytes for retirement prepare/validate under the original 65,536-byte policy; this is a new measurement, with no credit inherited from the older 65,200-byte result.

R1's source inventory omitted three direct inputs of its retained author: the original workspace claim HIA, the original claim ABI, and the original activation HIA. Their bytes matched the author's pins in this later review, but that later read does not repair R1's original provenance inventory. The producer has separately corrected the inventory and built a fresh graph. This packet makes no claim about executions of that later graph.

## Files

- `review-driver.py`: the exact successful independent read-only driver.
- `raw-evidence.tar.xz`: the complete lossless review archive.
- `manifest.json`: every archived payload's exact original source path, byte length, SHA-256 and file mode.
- `readback.json`: the original full archive readback result.
- `../../docs/native-directory-workspace327-retirement-independent-review.md`: detailed source, relocation, caller precondition, stack and limitation analysis.

The archive contains 565 members, including its embedded manifest, with 564 original payload files totaling 16,565,451 bytes. It includes the actual complete disassembly, original input copies, exact successful and failed review drivers, process responses and the complete successful report. The three earlier review-driver failures remain separate; they are not counted as successful reviews. The temporary review overview written into the original graph output was moved out, and a final path inventory confirmed no new file remained there. Original graph report, sources, objects and tools were not modified.

The successful independent review job was `1a29eb0cd59-d253-bac6`; the full archive/readback job was `1a29ebb5654-d253-bba9`. This work performed zero HIA compilations, zero native gate calls, zero subject calls and zero guest boots. It invoked objdump once for the read-only review. The archive/readback itself performed no additional decoding or execution.

The archive SHA-256 is `1564ac862f733ec79b0fcbfa7c2df6c93aee66b541f1408dbb77095f34028e08`; its Git blob is `d5119ddd1dae764bb1cb7c9a01b86e837e931416`.
