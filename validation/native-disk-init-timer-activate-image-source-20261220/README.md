# Runtime102 full-image entry: source evidence

This directory preserves the source and unexecuted-layout results for the
second runtime102 integration batch. It contains text receipts, source
identities and the complete negative-layout report. The layout fixture
binaries are reproducible and are not archived here; their temporary paths
in the raw report record the actual run. No native entries or guests ran.

## Results

- Source regression: 5 tests passed after one retained fixture failure.
- Guest entry contract: 7 tests passed.
- Full source closure: 582 files present; all 287 Python files parsed.
- Original four stack modules and four policies unchanged; two explicit
  adapters recover their original bytes and ASTs reversibly.
- Original complete saved-image verifier recovered; all eight original
  stack-prover call ASTs preserved across build and saved reread.
- Actual ELF64/ELF32 assembly layout: 31 rejected negative controls,
  25 retained boundary bindings and 31 candidate assembly calls.

The first source run failed because the explicitly unexecuted layout stub
fixture omitted the retained `native_disk_init_stop_report` symbol. Only
the fixture symbol set was corrected. The original fault binder, all source
checks and every stack capacity/margin were retained. Both failure and
successful rerun logs remain here.

## Reproduction

Run from the repository root with fresh output paths:

```sh
python3 -I -S -B tests/test_disk_init_timer_activate_runtime_source.py
python3 -I -S -B tests/test_disk_init_timer_activate_guest_contract.py
python3 -I -S -B tools/check_disk_init_timer_activate_runtime_source.py \
  --output /tmp/runtime102-source-projection-fresh.json
python3 -I -S -B tests/test_disk_init_timer_activate_image_layout.py \
  --output /tmp/runtime102-layout-fresh
python3 -I -S -B tools/build_disk_init_timer_activate_runtime.py --help
```

`summary.json` records the original invocation paths, scope flags and byte
identities of every preserved raw receipt. `source-closure.json` records the
complete source input identities evaluated with the actual new image
module's `source_contract()` and `source_paths()` functions.

## Remaining execution gates

These results do not establish a fresh 102-object native image, actual
whole-image four-stack bounds, 104 metadata controls on such an image, the
882-call timer functional campaign, or the 14-case normal guest campaign.
The implemented entry points require those real inputs and gates; the
source/unit fixtures do not supply successful native or guest receipts.
All broader runtime qualification flags remain false and complete Linux
acceptance remains `HOLD`.
