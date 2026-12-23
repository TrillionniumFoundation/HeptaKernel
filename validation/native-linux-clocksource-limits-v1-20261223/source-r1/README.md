# Linux clocksource limits: complete source-only evidence

This capsule preserves the completed source-only qualification of three supplied-value helpers: maximum adjustment, the negative-motion threshold, and maximum nanoseconds with maximum cycles. It contains no compiler, decoder, admission gate, subject library load, native call, guest, clock read, or default-runtime execution.

## Exact source and arithmetic scope

The Linux source is fixed to `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Eleven complete Linux source/header files bind the definitions and the x86_64 / CONFIG_64BIT / LP64 integer and division conventions. The original Disjoint toolchain lock is preserved without changes.

The 9,449-byte HIA contains four functions, 14 blocks, and 150 instructions. Its three public entries retain the original candidate byte for byte:

- `native_linux_clocksource_max_adjustment_v1` normalizes its argument to u32, multiplies by 11, and divides by 100.
- `native_linux_clocksource_max_raw_delta_v1` uses the full u64 mask and adds its three independently truncated right shifts. Its scalar result is data, including values above INT64_MAX.
- `native_linux_clocks_max_nsecs_v1` has four u64 arguments and one mutable view, totaling six flattened words. It requires an exact 16-byte output, then a normalized shift below 64, then a nonzero wrapped u32 divisor. It computes the mask-clamped quotient, wrapped u32 difference and wrapped u64 product; shifts and halves the resulting value; and writes two complete u64 little-endian words. Normal refusals return raw u64 EINVAL with the complete output allocation unchanged.

The private divider uses 64 iterations, with indices 63 through 0, a nonzero u32 divisor, remainder below that divisor, and the next candidate below 2^33. Its complete 15-edit derivation restores the pinned 5,278-byte ktime-units ancestor. The retained candidate HIA, ABI, Linux source lock, reference, corpus, and earlier draft/review documents were not rewritten. In particular, the original ABI's draft-stage annotation remains an original historical field; the separate completed control report records this source-stage outcome.

## Actual completed work

The unique control request was executed as job `1a2a3759128-d253-13d02`. Its authoritative terminal state was exit 0, with complete outer stdout of 189 bytes and empty stderr. The internal unittest streams contain 0 stdout bytes and 4,779 stderr bytes; all 26 tests passed in the original recorded 8.634 seconds.

The controls comprise 10 author/source checks and 16 independent model, typed-text interpreter, preservation, and rejection checks. They retained:

| Observation set | Original rows |
|---|---:|
| Unchanged deterministic corpus | 4,910 |
| Twenty manual literal cases, including all eight mutable offsets | 83 |
| Actual HIA semantic mutants | 22 |
| Typed parser refusals | 22 |
| Private divider argument pairs, with all 65 loop states | 81 |
| Boundary and preservation properties | 233 |
| Distinct wrong-algorithm witnesses | 7 |
| Retained source, input-byte, and mode refusals | 6 |

The actual functional read set contains all 28 declared source files, and six project Python modules were loaded. All 28 files were read back with identical bytes and modes after the controls. There were no errors, failures, skipped tests, or blocked execution attempts. The text interpreter's full counters and all original observations are retained in the report and JSONL files; they do not count as native invocations. The bytearray offsets and guards are source-model observations, not native address-alignment or guard-page qualification.

The report is 25,370 bytes, SHA256 `f014881a06ec2e6ba4e538848c2e73da84d43848728d12f36732ca0baa32fb3c`, actual Git blob `9a03f1cc0c06df6027335ff305dc29369030656d`.

## Preparation, review, and original failures

The original candidate preparation job was `1a2a349224b-d253-13957`: 22 source files, three Python AST parses, and zero tests. The isolated preparation job was `1a2a3694da3-d253-13be3`: 28 source files, six AST parses, and zero project imports or source tests. That preparation preserved all 23 original input bindings, including the additional parent interpreter, by bytes and mode.

The independent peer review is actual Git blob `8c038c363b0a4d8fd5dfdb2a6c575ef6218f01b2`. It read all candidate source and all four complete inverses, checked all 28 source identities, and independently checked the 20 literal results. It executed no project function, interpreter, source suite, or machine stage. Its retained local reader diagnostic is distinct from the producer controls.

The preparation record also preserves the two in-memory JavaScript construction syntax errors, which occurred before remote dispatch, and the later rejected multi-file read exceeding the tool's 16-path limit. These caused no project execution or source mutation. They were not rewritten as successful calls.

## Complete evidence and reproducibility

`raw-evidence.tar.xz` preserves the entire qualified 28-file source root, the complete original 22-file candidate, the preparation inputs and driver, all original control outputs and six tampered source-copy directories, all three durable process directories, the independent peer review, and every actual source Git-create receipt. Original request, stdin, start, terminal, stdout, stderr, and JSONL bytes are archived as data without reserializing their integer contents.

The archive is fully read back member by member against the original files, including every mode. `manifest.json` identifies every member; `readback.json` retains the full verification table; `summary.json` records the observed counts and scope. `pack-command-records.json` is captured after the pack completes and preserves that pack's exact original process records.

The contextual repository commit for the frozen source preparation is `af6e10858a9cce163da9afbdfb676c46fcf1adff`; it is context, not a claim that this new leaf had already been published there. Root publishes the actual new source identities separately.

This evidence grants source/model/typed-interpreter credit only. It does not qualify a compiled object, an admission gate, a complete caller stack, a native ABI execution, a syscall, or default runtime integration. Full Linux acceptance remains HOLD.
