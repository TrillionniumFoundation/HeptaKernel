# Signed Linux kstrtoll: source qualification

The HIA signed 64-bit parser has passed 19 original source controls, including 12,764 full-root corpus observations, 64 literal facts across eight source offsets, 4,563 property observations, 33 semantic mutants, and 12 parser refusals. The only source job `1a2a58dd57c-d253-170d3` exited 0; all 30 input bytes/modes and five loaded module identities were preserved.

This covers the captured-input contract in [native-linux-kstrtoll-v1.md](native-linux-kstrtoll-v1.md): a readonly 1..4096-byte capture with first NUL, low 32-bit base 0..16, and an exact 8-byte output. It preserves Linux's single sign, negative zero, INT64_MIN/MAX, one trailing LF, and error ordering: unsigned overflow before trailing syntax before signed range. The base 1 zero-string behavior is included because it is present in the pinned Linux definition. Unsupported bases are outside this explicit profile; no behavior for Linux's undefined base domain is inferred.

The original VM counters are 17,869 calls and 17,867 returns. One deliberate instruction-fuel refusal and one scan-bound mutant refusal explain the retained difference. All numbers and observations are preserved in original report and JSONL bytes.

No compiler, decoder, gate, native library load/call, syscall integration, default path, or guest was run for this signed source qualification. Eight offsets are source-interpreter coverage, not native alignment credit. The original candidate document remains frozen for exact provenance.

Full report, controls report, original process records, measured inputs, driver/core whole inverses, root reviews, and independent read-only results are indexed in [the source evidence README](../validation/native-linux-kstrtoll-v1-20261223/source-r1/README.md). The larger original JSONL archive is deferred; its complete file identities and exact retained paths are in that evidence directory.
