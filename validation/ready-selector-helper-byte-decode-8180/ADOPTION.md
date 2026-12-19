# Reviewed fixed-data decoder adopted

`tools/decode_ready_helper_x86_data.py` is adopted unchanged after complete source review and an independent reconstruction of all 328 instruction records and 328 listing records in the fixed 1,998-byte f38/f39 interval. The first decoder terminal `558e52` exited 0 with empty stderr. Its complete report and original streams are retained here.

The independent peer is recorded in `../ready-selector-helper-decoder-independent-review-8180/READY.json`; the author READY's earlier pending status is preserved as history. The peer's original metadata-parser failure and its one-line correction are retained. No decoder, target object, compiler or guest was rerun for adoption.

The production tool is a restricted raw-byte decoder and fixed-data consistency checker. It rejects unsupported encodings and records register widths, flags, memory accesses and control transfers. This adoption does not establish HIA-to-machine semantic refinement, runtime stack or memory validity, caller concurrency, or whole-kernel compatibility. Those qualifications remain separate.

The original JSON report contains four integers above JavaScript's safe Number range. Keep its complete raw bytes, or parse those tokens with exact integers. `root-adoption.json` records their exact decimal tokens and byte offsets; no rounded view is republished.
