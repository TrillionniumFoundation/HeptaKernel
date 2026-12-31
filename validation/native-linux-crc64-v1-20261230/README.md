# Native Linux CRC64 evidence — 2026-12-30

Both ordinary HIA CRC64 functions completed the local native campaign against
the complete original pinned Linux C. A separate saved-reader process checked
every retained observation under an execution audit. Both processes exited
zero with empty stderr, and recovered identical results.

## Actual completed returns

| Phase | HIA returns | Original C returns |
|---|---:|---:|
| One-byte inputs and full-width seed schedules | 331,264 | 331,264 |
| Other bulk, empty and refusal cases | 2,054 | 1,990 |
| Retained streams and whole-buffer checks | 126 | 126 |
| Protected normal returns | 40 | 18 |
| Compiled incorrect controls | 10 | 0 |
| **Total completed returns** | **333,494** | **333,398** |

The one-byte schedule covers every byte with 135 full-width seed patterns for
each algorithm, plus two complete 16-bit seed windows per algorithm. It is
finite coverage and does not enumerate all possible 64-bit seeds or buffers.
Fourteen streams each retain actual HIA output-buffer state and actual C return
state across eight chunks, including empty chunks, plus a whole-buffer check.

The **46 protected cases comprise 40 normal HIA returns and six deliberate
faults: four HIA SIGSEGVs and two C SIGSEGVs**. C returns normally in 18 cases.
Faults are excluded from all completed-return totals. Refused buffers are not
passed to the original C API, which has no captured-length admission interface.
Protected input and output use separate two-page mappings. Valid inputs are
read only and end at an inaccessible following page. Every valid output ends
at its own inaccessible following page; both owners are checked completely.

Six incorrect HIA modules are actually compiled through the unchanged gate:
wrong polynomials, incorrect extent comparison, missing initial NVMe inversion,
missing final NVMe inversion, 32-bit seed truncation, and incorrect output-size
admission. All ten control calls disagree with the original contract.

## Source, ABI and native result

The baseline is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete unchanged
`lib/crc/crc64-main.c`, public header, original table generator and Makefile
are bound by size, SHA-256 and Git blob identity. The original C and its table
generator are each compiled twice, with identical complete ELF bytes. Both
generator executions produce the exact retained header, and both actual
compiled read-only tables match it. All **43 compiler dependencies** are saved.
The C configuration leaves `CONFIG_CRC64_ARCH` undefined and uses the complete
original generic implementation. No host shim contains CRC arithmetic.

The HIA exports `native_linux_crc64_be_v1` and `native_linux_crc64_nvme_v1`
accept `(readbuf data, mutbuf result8, u64 nbytes, u64 seed)`, occupying six
machine words. Status is separate from the full 64-bit result written in LE8
form, so every valid CRC remains representable. The exact eight-byte output
shape and full input extent are checked before any access. Empty input writes
the exact seed without loading input. Invalid metadata preserves both owners.

HIA source SHA-256:
`2ccf95833d3e60af33f496500fe66a094b22cf17b99ba5b945a7972b83531e01`.
The correct closed object has **8,154 text bytes** and maximum analyzed stack
requirement **11,536 bytes** under the existing 65,536-byte policy. Existing
compiler capsules, production sources and acceptance gates were unchanged.

## Saved replay and complete archive

The separate saved reader admitted only exact resolved GNU inspection tools
and denied subject-library loads or direct program launches. Its receipt shows
**seven objdump subprocesses**, zero compiler invocations, zero subject-library
loads, zero native subject invocations and zero guests. Popen and posix_spawn
audit events for the same process are counted once. A process-handle-only
`ctypes.dlopen(None)` event is separately recorded. Loaded HIA text, original
C text and both original tables match their complete before/after captures.

`complete-campaign.tar.xz` contains all correct HIA and C build products,
generator executions, complete dependency bytes, raw observations, six bad
builds, 70-file source snapshots, full reports, logs, actual launch argv and
audit receipts. All **315 regular members** were
read back and compared byte for byte and by mode, with zero mismatches.

- Archive size: **8,622,752 bytes**.
- Archive SHA-256: `e78ded898af96011d4eff45460ac0f0a27a3b0feac2d2eec6c074e17fa98193c`.
- Uncompressed regular member bytes: **21,700,867**.
- Source closure: **70 files**.

Original reports retain their absolute output and compiler paths. Existing
pinned restoration capsules provide the compilers; this archive does not
duplicate those tool installations. The saved reader does not silently
relocate paths or substitute a different compiler.

## Independent root review

The complete `root-review-r1.py`, JSON receipt, stdout and empty stderr are
included in the archive. The root agent independently reviewed both HIA
algorithms, the six-word ABI, full-width result publication, complete original
C and generator bindings, owner effects, retained streams, protected faults
and six compiled incorrect variants. Its separate restricted saved replay
also passed with identical return counts and seven actual objdump subprocesses,
without invoking a compiler, native subject or guest. The review JSON SHA-256
is `ff80519a4e0508e84fa150fdfa72081097182db5e0f412f95357784e7d26a4bc`.

## Native CI entry and scope

```sh
/usr/bin/python3 -I -S -B tests/test_linux_crc64_v1_native.py \
  --core-compiler "$LINUX_NATIVE_WORK/toolchains/core/native-compiler-rebuilt-2" \
  --disjoint-compiler-dir "$LINUX_NATIVE_WORK/toolchains/runtime-v1/profiles/disjoint" \
  --output "$LINUX_NATIVE_WORK/campaign"
/usr/bin/python3 -I -S -B tests/replay_linux_crc64_v1.py \
  --report "$LINUX_NATIVE_WORK/campaign/report.json"
```

Use an output outside the checkout, GNU C/binutils and a system Python with
memfd sealing support. Preserve the complete work directory with modes even
on failure. The standalone `tools/linux_crc64_v1.mk` provides the same targets.

This evidence records local x86-64 native qualification. It claims no GitHub
Actions run, architecture acceleration, storage-driver integration, guest
execution, default-runtime adoption or full Linux completion. Full Linux
acceptance remains **HOLD**.

## Native CI source integration

The native Linux workflow now includes `crc64` as its fourth matrix member. Both push and pull-request filters contain 233 paths, covering all 70 CRC64 source inputs and the previously bound compiler-restoration dependencies. The original CRC64 harness and saved reader are selected directly. All 20 subject/run-script Bash syntax combinations passed. `root-ci-review-r1.json` records this static check separately from the native archive; it adds no compiler execution, native call, guest or observed GitHub Actions run.
