# Real CPL3 count-budget directory copyout evidence

R2 contains 16 actual PC/Q35 boots, 326 observed normal native returns, 80 real Capture entries, 64 user returns, 16 initial Kernel IRET entries, 90,140 sectors, and 204 records. All source, command streams, objects, ELFs, guest traces, disk images, failures, and reports are preserved.

The original entry/graph preparation made 34 HIA compilations. R1 made one Core gate compilation and one gate call, then failed a read-only stack predicate before any boot. R2 made another Core gate compilation and gate call. Saved replay and six observer refusal controls add no native/guest executions.

R3 strengthens only the static verifier to include the initial 355-byte/87-instruction IRET path and its 888-byte peak. It reads the same eight R2 ELFs and original final-ELF decoders. The retained syscall-start validator internally runs objdump; the historical zero counter covers only the direct final-ELF decoder. R4 labels that scope. The final read-only audit records each nested decoder and expands the flat source census from 316 to 319 using original entry and stack-proof receipts. Only dependency sets, counter metadata, documentation, and isolated Make flags change. All old sources and reports remain unchanged.

The manifest lists every regular archive member's original absolute path, bytes, mode, and SHA256. Readback compares every uncompressed byte, mode, and inventory entry. Exact Core/Kernel/Views/Disjoint/QEMU dependencies are 222 original members of the published 5221dd884bb907741b63c73abfa0c52c34668330 capsule, with complete old-to-current private path bindings. Capture and User-view tool directories are included in this archive.

Restore the base dependency and this archive at their original paths before replay. Restore all 316 R2 files from its inputs snapshots for the original historical saved command. Use strengthen-iret-proof-r3.py for the additive file-only proof. No receipt rewriting is authorized. These results do not select the default runtime or establish full Linux compatibility.

The 43,910,104-byte archive is published as six exact byte parts. Concatenate part-00 through part-05 in the order recorded in parts.json, then verify archive SHA256 24f6b7a0ed51ce46b65a60b0d16263655244dde311102c0e3f0ed654cb21c973. The parts are not recompressed or separately extractable.
