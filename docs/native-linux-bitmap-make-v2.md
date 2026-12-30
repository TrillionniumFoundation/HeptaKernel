# Complete native bitmap Make entry points

The root Makefile exposes the twelve qualified component campaigns below through
the same original native drivers as their dedicated workflows. Each qualification
runs source reproduction, independent model tests and original-C provenance
checks, then performs a fresh HIA build, the complete actual native campaign and
an audited replay of its saved observations.

| Component | Complete qualification target | Saved-only target |
| --- | --- | --- |
| LE64 word and byte access | `qualify-linux-bitmap-word-access-v1` | `replay-linux-bitmap-word-access-v1` |
| Bounded hexadecimal parser | `qualify-linux-bitmap-parse-v1` | `replay-linux-bitmap-parse-v1` |
| Weight from an offset | `qualify-linux-bitmap-weight-from-v1` | `replay-linux-bitmap-weight-from-v1` |
| Weighted OR and XOR | `qualify-linux-bitmap-weighted-binary-v1` | `replay-linux-bitmap-weighted-binary-v1` |
| Complete-word copy, tail clearing and extension | `qualify-linux-bitmap-copy-tail-v1` | `replay-linux-bitmap-copy-tail-v1` |
| Decimal, range and grouped list parsing | `qualify-linux-bitmap-parselist-v1` | `replay-linux-bitmap-parselist-v1` |
| Power-of-two region allocation and release | `qualify-linux-bitmap-region-v1` | `replay-linux-bitmap-region-v1` |
| Captured whole-bitmap remapping | `qualify-linux-bitmap-remap-v1` | `replay-linux-bitmap-remap-v1` |
| Dynamic zero, fill and copy over the complete u32 count domain | `qualify-linux-bitmap-bulk-dynamic-v2` | `replay-linux-bitmap-bulk-dynamic-v2` |
| Dynamic AND, OR, XOR and ANDNOT with full-width slice offsets | `qualify-linux-bitmap-binary-dynamic-v2` | `replay-linux-bitmap-binary-dynamic-v2` |
| Dynamic equal, intersects, subset and OR-equal over one readonly pool | `qualify-linux-bitmap-relations-dynamic-v1` | `replay-linux-bitmap-relations-dynamic-v1` |
| Dynamic complement over distinct buffers or one mutable owner | `qualify-linux-bitmap-complement-dynamic-v2` | `replay-linux-bitmap-complement-dynamic-v2` |

## Run a complete campaign

Supply the pinned qualified Core compiler and disjoint compiler directory.
The existing tool-restoration utility can restore their retained capsule:

```sh
/usr/bin/python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /absolute/fresh/bitmap-tools

make qualify-linux-bitmap-weighted-binary-v1 \
  HIA_BITMAP_CORE_COMPILER=/absolute/fresh/bitmap-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  HIA_BITMAP_DISJOINT_DIR=/absolute/fresh/bitmap-tools/qualified-tools/disjoint \
  HIA_BITMAP_NATIVE_WORK=/absolute/fresh/bitmap-campaign
```

The qualification creates a new component directory underneath the selected work
directory. An already existing component directory causes an immediate failure.
Successful and failed outputs remain at their original paths. Each successful
campaign has separate `build/report.json`, `native/report.json` and
`replay/report.json` files. Native drivers retain the source bindings, tool
identities, subprocess records, original C libraries, actual call observations,
protected-memory results and complete saved replay evidence.

`make qualify-linux-bitmap-v2` runs all twelve complete campaigns. With `make -j`,
the twelve component directories remain distinct. The supplied compiler directory
is read by the component builders; each component retains its own reports.

The fragment is also directly callable as
`make -f tools/linux_bitmap_native_v2.mk TARGET`. Its recipes are the same as the
root Makefile's explicit component targets. The root default remains the existing
102-object production entry.

## Replay an existing native report

The saved-only targets require the original native report and a fresh output.
They do not require a compiler argument and do not rebuild or call the HIA or C
subjects:

```sh
make replay-linux-bitmap-word-access-v1 \
  HIA_BITMAP_REPLAY_REPORT=/absolute/original/native/report.json \
  HIA_BITMAP_REPLAY_WORK=/absolute/fresh/bitmap-replay
```

The output is `bitmap-word-access-v1/report.json` below the selected replay work
directory. Each driver checks its own frozen source and original report closure,
permits only its recorded complete-text static decoder operations, and rejects
new subject entries, library loads, compilers and guests. These targets require
the original retained files and their bound paths; downloading an archive alone
does not establish a successfully restored campaign.

These entry points expose the completed ordinary component qualifications.
Default-runtime adoption and complete Linux replacement retain their own
execution requirements.
