# Bitmap word-fill provider integration — retained native evidence

Status: **PASS** for the ordinary two-object HIA integration. The selected fresh
campaign is `/tmp/hk333-bitmap-word-native-r2/report.json`. The frozen original
bitmap owner and qualified word-fill provider sources are unchanged.

## Selected execution

| Evidence | Count / result |
| --- | ---: |
| Original catalog | 3006 cases, each at all 8 byte alignments |
| Actual candidate HIA calls | 24048 |
| Actual frozen-owner HIA calls | 24048 |
| Actual pinned Linux C oracle calls | 9616 |
| Protected mappings, each HIA implementation | 420 cases |
| Pointer/zero-count admission, each HIA implementation | 102 cases |
| Actual incorrect two-object graph calls | 4 |
| Total selected subject HIA calls | 49144 |
| Saved-replay tests | 27 PASS |
| Normal graph | 2 objects, 11 ABI records, 4 cross-object calls |
| Native prelink order | `[1, 0]`, provider before caller |
| Largest required whole-graph stack | 13936 / 65536 bytes |
| Guest executions | 0 |
| Default runtime integration | false |
| Full Linux acceptance | HOLD |

The four incorrect graphs were each compiled, admitted, linked and executed.
Their exact incorrect return values and complete output allocations are retained
and independently reconstructed during replay. Compiler and library-loading
entry points were blocked throughout the replay tests. Positive relocated build
copies were verified before the tests changed their ELF text or gate output, and
those tests checked the specific resulting rejection reason.

## Files and integrity

- `native-report.json` is an exact copy of the selected campaign report.
- `receipt.json` records selected counts, source identities, all stack bounds,
  replay outputs and the archive identity.
- `manifest.json` records every archive member's size, SHA-256 and mode.
- `evidence.tar.xz` retains **271 files**, representing **29110780 original
  bytes**. It includes both compiled objects, both native compiler outputs per
  object, the frozen owner's separate build, native gate inputs/outputs,
  complete ordinary/protected byte observations, the C oracle, four incorrect
  graphs, final replay logs, source snapshots and the qualified native compiler
  material needed by the recorded validation.
- `verify_capsule.py` checks every retained member without extraction or subject
  compilation, loading or execution.

Archive size: **4376624 bytes**.

Archive SHA-256:

```text
707a614d220dfa49e2087b1de5bd14c49aba199fcf27d908b555cc622a106d16
```

```sh
python3 -I -S -B \
  validation/native-linux-bitmap-bulk-word-fill-v1-20261228/verify_capsule.py
```

Members use `fs/` followed by their original absolute pathname with the leading
slash removed. Reports retain the original execution paths. The capsule checker
validates those exact retained bytes; fresh native runs and their saved replay
use the Make targets documented in
`docs/native-linux-bitmap-bulk-word-fill-v1.md`.

The selected evidence excludes preliminary build probes and the earlier r1
campaign. Interim local checkpoints were replaced by this verified complete
capsule. The ordinary integration remains distinct from kernel boot/default
selection and full-kernel acceptance.
