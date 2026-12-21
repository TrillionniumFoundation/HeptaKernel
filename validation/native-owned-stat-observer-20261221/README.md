# Owned stat observer repair and native metadata qualification

The owned caller normalizes stat/lstat through the existing newfstatat provider. Older observers still expected the raw pathname owner's refusals for the virtual root and repeated leading slashes, and packed a successful current-directory result as a regular-file record. This change corrects those independent expectations and observes the complete 144-byte directory record plus surrounding bytes.

The original pathname owner and model remain unchanged. Every original invocation is checked against that model. Only four explicit cases may differ from the normalized caller: stat and lstat on `/`, and stat and lstat on `//alpha`. Their original result remains `-EOPNOTSUPP`; the normalized caller succeeds with its documented semantics. Every other native differential remains exact. Expected root metadata is packed from the component ABI before subject execution.

## Completed evidence

| Actual observation | Count |
| --- | ---: |
| Native packet construction calls | 33,321 |
| Native normalized metadata calls | 33,321 |
| Original native pathname-owner calls | 18,645 |
| Incorrect normalization controls | 6 |
| Total native calls | 85,293 |
| Complete root bytes compared | 708,442,176 |
| Separate native root-record crosschecks | 38 |
| Separate host Linux cwd comparisons | 3 |

The six controls are included in 85,293; the 38 native crosschecks and three Linux calls are separate. This metadata campaign executes no privileged provider or guest. Its request normalization is host-authored.

The 12 root/model regressions, six semantic-boundary regressions and 31 retained runtime-consumer tests passed. The original complete runtime verifier passed before and after the metadata campaign. The original failure, strict source-domain rejection, complete reports, source identities and full diff are retained here.

## Source domains and guest status

The explicit observer-overlay runners execute the native verifier from its original source directory. They compare all 553 native build inputs with the observer checkout and retain actual module origins and verifier-function identities. They do not rewrite native receipt paths or substitute native verifiers. The strict cross-directory rejection remains retained. Overlay success does not imply that the retained report was built from the newer observer checkout.

`source-and-evidence-readback.json` records independent rereading of every supplied blob, both copies of all 553 inputs and the imported modules. This adds zero execution credit.

The corrected stat/path guest observers produced eight passing case reports in their first campaigns, then received external cancellation requests during complete qualification. Those campaigns remain unqualified. Fresh sequential campaigns must complete every original input reread before they can supply whole-target results.

The default image is unchanged. This publication does not establish one-source 82-target success. Full Linux acceptance remains **HOLD**.

## Reproduction

```sh
python3 -I -S -B tests/test_disk_init_owned_stat_root_oracle.py
python3 -I -S -B tests/test_disk_init_owned_stat_metadata_oracle.py
python3 -I -S -B tests/test_runtime_callback_dispatch_consumers.py
```

The existing Make targets use the current checkout. Separately retained runtimes use `tools/run_disk_init_owned_stat_observer.py` or `tools/run_disk_init_owned_stat_metadata_observer.py`; their receipts preserve the exact command, both source roots and all imported modules.

Each `*.json.gz` expands to its exact original bytes; `summary.json` records compressed and original identities. The complete 33,421,949-byte call trace has SHA-256 `2b4d0467a33a0865ceb780ced14ccc13e7b48edbe31c486f20bd9f1776986382`. Its multipart delivery remains a separate pending artifact obligation at this source checkpoint.
