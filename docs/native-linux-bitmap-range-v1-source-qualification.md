# Bounded Linux bitmap_set / bitmap_clear — source qualification

The frozen R2 source tuple passed all 20 source controls with 43 unchanged inputs and 5 actual project modules. The qualified exports are native_linux_bitmap_set32_v1, native_linux_bitmap_clear32_v1, native_linux_bitmap_set64_v1, and native_linux_bitmap_clear64_v1.

Both start and nbits follow the pinned Linux unsigned-int low32 contract in both word profiles. A captured view may contain at most 4096 bytes. This size check comes before the zero-length return. For a nonempty interval, the wide sum must be at most 32768 and the captured buffer must contain the complete final word. All admission precedes mutation; refusal preserves every byte. Successful writes preserve all bits outside the requested interval.

Actual source evidence includes 16300 corpus rows, 128 literals evaluated at eight offsets (1024 rows), 13440 property observations, 60 mutation observations, 40 parser refusals, and 288 Python/observer/pin refusals. Maximum-path controls verified 20528/20530 instructions and 4102 blocks under the original 65536/8192 limits.

This document is an additive qualification record. The original 43 tested files, including their earlier draft documentation, retain their exact bytes. It does not change that frozen tuple or the existing kernel single-bit allocator helper.

The ordinary machine stages have not run for this component. Full bitmap/cpumask integration, allocator and scheduler integration, default runtime adoption, and whole-kernel acceptance remain outside this source-only result.

Full original evidence and representation details are indexed under validation/native-linux-bitmap-range-v1-20261223/source-r2/. Public report projections preserve original numeric tokens and explicitly identify their private originals. Three large streams totaling 84116079 bytes await the separately reviewed lossless archive.
