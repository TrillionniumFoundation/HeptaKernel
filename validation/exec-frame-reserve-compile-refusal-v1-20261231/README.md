# Original six-frame compiler refusal

This capsule preserves the complete first actual native **compiler** refusal for the proposed ordinary six-frame reservation owner. It contains no generated-owner execution or successful stack result.

## Observed result

The exact owner source from `13f535de77b4e22ebb565691bea2321ac11f0df8` is 65,727 bytes with SHA-256 `b5a003f435f28cd14598bcb34ad044ce8d45efd9f67c1662b5bb988665e33cbb`. The already selected disjoint compiler is 853,923 bytes with SHA-256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.

The exact stdin command returned exit code **2**. Its retained stdout and stderr are both **zero bytes**. The build report is `FAIL`, with one compiler launch, no owner object, no linked image, and no stack analysis. The execution guard recorded no blocked operation. Native subject executions, generated-library loads, physical-frame operations and guest executions are all zero.

The full build snapshot contains 274 source inputs and 277 artifacts. The preceding setup attempt, which lacked the two compiler catalog files and launched no compiler, is preserved separately as `attempt-01`. The actual compiler refusal is `attempt-02`. Their reports and complete Python command stdout/stderr are separate.

The later diagnosis removed six unreachable error blocks while retaining the actual reachable program, original fourteen helper bodies, dynamic ranges and compiler profile. That corrected source is a different snapshot, fixed in [ee0821ca57f002cb78237666c0f2d8c3563b0420](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ee0821ca57f002cb78237666c0f2d8c3563b0420). Its successful compilation, link and stack results must be reported in their own evidence. Nothing in this capsule changes the original refusal into a pass.

## Complete archive

The eleven parts concatenate in index order to 639,092 bytes:

`8cd1ea23740efc0ca0ad2858db73aff5dbcf3fd4d018e868cefad48f80789950`.

All 289 regular members, totaling 6,061,840 bytes, were read back byte-for-byte and mode-for-mode against the original files. The index is complete and is pinned by the restoration script. It includes both attempts, the exact frozen build inputs, all retained process streams, the original build and stack checker source checkpoints, and the unchanged original Analyzer and margin policy.

Restore as inert files into a fresh directory:

```bash
python3 -I -S -B validation/exec-frame-reserve-compile-refusal-v1-20261231/restore.py --output /absolute/fresh/frame-compile-refusal
```

The restorer verifies every part, the complete XZ archive, each regular member and the restored bytes and modes. It never loads an ELF, compiles source, maps physical memory or starts a guest.

The source-only stack checker checkpoint in this capsule was not run against an owner ELF. It therefore carries no numerical stack bound. Live caller integration, workspace residency, linear lease ownership, shadow-table ownership and terminal completion remain separate obligations; runtime adoption and full Linux acceptance remain on hold.
