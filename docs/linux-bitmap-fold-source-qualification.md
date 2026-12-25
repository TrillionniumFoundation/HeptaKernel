# bitmap_fold source qualification

The [HIA subject](../src/linux_bitmap_fold_v1.hepta) passes all twenty [source controls](../tests/test_linux_bitmap_fold_v1.py): 37 parses, 3,846 calls, 3,840 normal returns and six deliberate fuel/checked-shift nonreturns. All 69 tested inputs remain byte-identical.

See the [qualification and replay guide](../validation/native-linux-bitmap-fold-v1-20261223/source-r1/README.md) for actual records, counters, semantic/cost proofs and the corrected log-mode reader. The [candidate design note](native-linux-bitmap-fold-v1.md) is preserved as an exact tested input; its earlier wording describes the frozen snapshot. This page and the actual SOURCE report record the completed source campaign.

The full bounded domain and 65,536/8,192 limits remain unchanged. The [independently verified archive](../validation/linux-bitmap-source-raw-archives-v1/fold69-r1/README.md) now preserves all six original observation streams: 46,319,143 bytes and 3,978 LF rows, restored from 4,463,069 gzip bytes with complete original-page and binary-object checks. Native/default-kernel integration remains open.
