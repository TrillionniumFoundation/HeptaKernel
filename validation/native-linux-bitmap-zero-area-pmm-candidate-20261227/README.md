# Linux zero-area search and contiguous-PMM caller: pending candidate

**Status: GENERATOR_ONLY_AWAITING_EMISSION_AND_NATIVE. This directory is not a PASS receipt.**

This candidate preserves authored work while the ordinary execution environment is unavailable. It has no confirmed compilation or execution result. A remote compile attempt was launched or submitted before the connection stopped responding; its result is unknown and is not counted as success.

## Existing caller and bounded change

The existing source is src/pmm_contiguous.hepta, function pmm_contiguous. Its original request32 / reply24 / state64+bitmap format, u32 return statuses 0 through 7, and six-word native argument transport are retained by the generator.

The additive borrower replaces only the claim search between claim_begin and claim_commit with the same HIA block template used by the Linux donor. All code from claim_commit onward, including publication, whole-range release validation, geometry, reserved-prefix checks, tail-bit checks and the free-count validation, remains source-identical. The original prefix before claim_begin also remains source-identical apart from the module profile/export declaration.

The generated borrower uses the ordinary disjoint module profile with an explicit pmm_contiguous export. The old standalone v8 compiler's generic f0 export is not claimed to be an unchanged binary-link binding. No default image or live kernel caller is changed here.

The mapping is:

| Linux search argument | Existing PMM value |
| --- | --- |
| size | Validated page count |
| start | Validated reserved prefix |
| nr | Requested page count |
| align_mask | Validated power-of-two alignment minus one |
| align_offset | Validated physical base shifted right by 12 |
| bitmap bytes | State starting at byte 64 |

The old owner stores allocation bits and a free count; it does not have per-page reference counts. No reference counting implementation is claimed. The test lane changes ordinary resident descriptor bytes only. It does not allocate, release, unmap or recycle actual physical memory.

## Prepared files

- tools/author_linux_bitmap_zero_area_v1.py
- tests/linux_bitmap_zero_area_v1_cases.py
- tests/test_linux_bitmap_zero_area_v1_models.py
- tests/test_linux_bitmap_zero_area_v1_native.py
- tests/pmm_contiguous_linux_bitmap_v2_native_support.py
- compatibility/native-linux-bitmap-zero-area-v1-linux-source-lock.json

The emitted HIA and ABI files are deliberately absent from this candidate because no completed emission result was recovered. Running the generator is intended to create:

- src/linux_bitmap_zero_area_v1.hepta
- src/pmm_contiguous_linux_bitmap_v2.hepta
- compatibility/native-linux-bitmap-zero-area-v1-abi.json
- compatibility/pmm-contiguous-linux-bitmap-v2-abi.json

The generator also reproduces the staged u32 native support module from a SHA-pinned copy of the existing ordinary native helper. Only the expected result metadata code and ctypes result binding change to u32; ELF admission, native prelink, whole-object identity checks and reconstructed stack policy remain present. The frozen helper is not modified.

## Prepared contract

The independent donor has explicit 32-bit and 64-bit unsigned-long profiles and three views: captured bitmap, request40 and output8. nr is normalized as unsigned int in both profiles. Logical bitmap storage is bounded to 65536 bits / 8192 bytes; bits use least-significant-bit-first order within each byte.

Searching requires a nonwrapping power-of-two alignment mask and conservative no-overflow checks for size + mask + offset and size + mask + nr. A start at or beyond size returns size without bitmap loads. Zero-length ranges still first locate a clear bit, matching the pinned Linux implementation. Every invalid donor call preserves the entire output and returns u64(-22).

The Linux pin is 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Its lib/bitmap.c implementation returns size after an unsuccessful search. This candidate does not use the older implementation's end value as the failure result. Exact upstream excerpts and file blob identities are retained in the source lock.

## Acceptance still required

Run emission and --check, then the independent model laws, then the complete native harness with the exact qualified toolchain. The prepared harness checks both emitted components, reuses the frozen PMM oracle and campaign, adds host-byte-alignment and protected-memory admission cases, compiles intentionally incorrect providers, and replays all saved observations in a fresh process.

None of those planned cases or controls has a confirmed PASS in this candidate. The prepared source must not be treated as qualified because it contains a test harness.

The intended ordinary native command, after exact tool restoration, is:

    python3 tools/author_linux_bitmap_zero_area_v1.py
    python3 tools/author_linux_bitmap_zero_area_v1.py --check
    python3 tests/test_linux_bitmap_zero_area_v1_models.py
    python3 tests/test_linux_bitmap_zero_area_v1_native.py --core-compiler CORE --compiler-directory DISJOINT --output FRESH_OUTPUT
    python3 tests/test_linux_bitmap_zero_area_v1_native.py --verify-saved FRESH_OUTPUT

Preserve any failed native output. A successful receipt must be created from actual reports only.

## Unknown remote attempts

- u32 ABI probe: ai395 job 1a2b7bfff20-d253-3e17a, output directory /home/qq/hk975-pmm-abi-probe-r1.
- Candidate emission/compile request: idempotency key hk975-zero-area-author-compile-r1; no durable job ID was recovered. Intended output directory /home/qq/hk975-zero-area-compile-r1.

Do not relaunch those unknown attempts under a new key. Their status must be reconciled separately. Fresh validation in another isolated environment is separate evidence and does not establish what happened to these attempts.

Default-runtime integration, guest execution and full Linux acceptance remain unqualified.
