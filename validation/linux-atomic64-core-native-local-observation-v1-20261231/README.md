# Atomic64 core: observed local campaign and incomplete archive

The reviewed local campaign reported a successful correct-library run and both
expected behavioral rejections. The execution environment then reset and removed
the temporary working directory before its complete reports and traces were
copied to durable storage. **The original local archive/report preservation gate
is HOLD.** This directory is an observation and source handoff, not the missing
native report, a reconstructed trace, or a complete native qualification capsule.

No local subject was executed again after that reset. An independent CI campaign
must generate and retain its own complete results. Its totals must come from its
own actual returns; the old local totals are not expected totals for another
schedule.

## Observed execution

The retained, hash-matched terminal stdout reports:

| Variant | HIA public calls returned | Original C public calls returned | Functional outcome |
| --- | ---: | ---: | --- |
| Correct library | 61,384 | 60,200 | PASS |
| `fetch-add-returns-new` control | 1 | 1 | FAIL, expected rejection |
| `try-cmpxchg-drops-expected` control | 2 | 2 | FAIL, expected rejection |

The reviewed driver requires 8,146 sequential cases, 26 paired eight-pthread
trials, and 64 paired two-pthread `set(0)`/`fetch_add(1)` races before PASS. These
matrix counts are assertions of the source that produced the observed PASS;
the original case stream is unavailable in this handoff.

The r2 orchestrator reported three C compiler invocations, zero new HIA compiler
invocations, and zero guest executions. An earlier r1 C compilation failed before
any subject/reference calls, so the observed local total is four C compiler
attempts, including that failure. Six original `-O`/`-OO` entry checks covered the
author, builder, and native driver. Two further entry checks covered the corrected
native driver. These checks rejected before output creation and performed no
HIA compilation or subject calls.

Explicit caller-level CAS retries explain why correct C and HIA return counts can
differ between schedules. The test never counts hidden CAS iterations inside a
public operation.

## Exact surviving streams

Both files below were recovered from complete text already emitted by tools.
Their byte lengths and SHA256 values were checked against identities observed
before the reset.

| File | Bytes | SHA256 |
| --- | ---: | --- |
| `campaign-outer-r2.stdout` | 491 | `81ef6d3a382096cb98ea8848fd49589bbdc26a307a1cc81f53dd8a1989c37980` |
| `native-correct-r1-compile-original-linux-reference.stderr` | 1,992 | `1d697fa558e9c7c5c5a479f7826a7355268c6a67affbecfe338f685c4d2b3c27` |

These streams do not replace the unavailable `report.json`, `worker-result.json`,
`cases.jsonl`, thread-return arrays, loaded-text artifacts, or complete original
command/resource records. `observation-summary.json` and
`environment-reset-probe.json` were authored after the reset and are explicitly
labelled observations. They are not original execution reports.

The retained pre-execution freeze and orchestrator sources preserve source
provenance only. They confer no missing archive credit.

## Small environment fix

The original r1 C compilation reached the host GNU pthread/scheduler UAPI through
the test's `linux/types.h` environment shim. The shim did not yet expose host
`__u32`, `__s32`, and `__u64` types. `host-uapi-types-fix.patch` adds exactly two lines:
a comment and `#include_next <linux/types.h>`, preserving those host UAPI types.

The complete pinned Linux headers, C transport, HIA component, ABI snapshot, and
test matrix were unchanged. The ABI file remains the original 8,135-byte
`COMPILED_NATIVE_PENDING` snapshot; a new qualification record must describe any
later independent CI execution.

## Reusable source and commands

`final-source-freeze.json` binds the final Python driver, C transport, and
standalone Make fragment. The native Make target consumes an existing admitted
build and never implicitly compiles HIA.

From the repository root, after the original kernel-profile compiler has been
restored and admitted:

```sh
python3 -I -S -B tools/build_linux_atomic64_core_v1.py \
  --compiler-dir "$atomic64_artifacts/toolchains/profiles/kernel" \
  --qualification-root "$PWD" \
  --output "$atomic64_artifacts/build"

make -f tools/linux_atomic64_core_v1.mk native-linux-atomic64-core-v1 \
  HIA_ATOMIC64_CORE_PYTHON=/usr/bin/python3 \
  HIA_ATOMIC64_CORE_BUILD_REPORT="$atomic64_artifacts/build/report.json" \
  HIA_ATOMIC64_CORE_LIBRARY="$atomic64_artifacts/build/linux-atomic64-core.so" \
  HIA_ATOMIC64_CORE_NATIVE_OUTPUT="$atomic64_artifacts/native"
```

For a control, use the same builder with `--source` naming that exact retained
incorrect HIA source and a fresh build directory. Pass its own report/library to
the same native target with a fresh native output.

Direct Python invocation returns 1 for a functional rejection; Make normalizes
a failed recipe to exit 2. A control is accepted as rejected only after checking
its precise `execution.first_failure.export`, actual positive return counts,
`behavioral_mismatch=true`, successful independent data readback, and final
custody. An arbitrary nonzero exit is not a passing control.

The final driver includes all five unchanged Linux headers, compiles its C
reference with `-fwrapv`, uses owned aligned writable memory, and preserves
complete library bytes in sealed memfds. It compares actual loaded `.text`
before and after calls. Concurrent function pointers use their exact one-, two-,
or three-word ABI, with no Python callbacks in pthreads.

Its pure-data API is:

```python
verify_execution(native_output_path, worker_result_json, worker_config_json)
```

This reader does not load or call either tested library. It reads the retained
case records and binary return arrays, recomputes counts, and checks saved image
receipts. It expects the original output path layout recorded in its inputs.
The ordinary native command already invokes it; a CI readback may invoke it again
without new subject calls. Preserve its original full tree before archiving.

This lane covers ordinary owned coherent RAM on x86-64. It does not establish
LKMM, NMI behavior, invalid-address semantics, kernel-wide concurrency, production
consumer adoption, or full Linux acceptance.
