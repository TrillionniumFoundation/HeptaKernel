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

The corrected stat/path guest observers produced eight passing case reports in their first campaigns, then received external cancellation requests during complete qualification. Those campaigns remain unqualified.

The fresh sequential **stat R2** campaign completed all original preflight and final checks: **four PC/Q35 boots, 146 completed syscall returns, 90 metadata calls and 4,476 copied bytes**. The [summary](guest-r2-stat/summary.json), [complete consumer report](guest-r2-stat/report.json.gz) and [observer binding](guest-r2-stat/observer-binding.json.gz) retain both source domains. Its [complete artifact archive](guest-r2-stat/complete-guest-artifacts.tar.xz) contains all 1,256 regular output files; every archived member was reread and compared byte for byte with the untouched output.

The owned-pathname R2 campaign again received an external cancellation request after four passing case reports (122 returns), before whole-target qualification finished. It remains unqualified. [This task's interruption record](interruption-r2-path.json) preserves the cancellation request, authoritative terminal status and report identities without attributing an unknown caller.

The default image is unchanged. This publication does not establish one-source 82-target success. Full Linux acceptance remains **HOLD**.

## Independent saved-path completion

The [new saved-evidence qualification](guest-r2-path-saved-completion/README.md)
completed both original input verifiers and replayed the complete original
memory observer for all four retained PC/Q35 cases. It qualifies **122 historical
returns** with full readonly QMP/program binding, 553 frozen native source
inputs, 233 module origins and 168 preserved verifier functions. The original
R2 reports remain FAIL and the original process remains cancelled; the new
qualification is recorded separately and performs zero new guest boots or
syscalls.

The [exact dependency recovery](exact-dependency-recovery/README.md) restored
25 missing predecessor reports at their original lengths and SHA-256 digests.
Three complete reports came from retained embedded objects; 22 came from the
frozen additive producer chain. No surviving file was replaced. The resulting
full inventory verifies 22,797 identities and 1,261,659,040 bytes.

The source helper now rejects non-integer QMP IDs and preserves full-width
integers while comparing the original JSON representation of tuples and lists.
All 44 regression tests pass; the prior helper fails four newly added
representation/type cases. The [root publication review](guest-r2-path-saved-completion/root-publication-review.json)
binds all 23 supplied files, all 1,408 members of the recovery, interrupted and
completion archives, all 865,000,753 original member bytes, and the complete
compressed qualification report. Its retained first attempt used an incorrect
receipt field name after finishing the archive readback; the corrected review
preserves that receipt and changes no original qualification or evidence.

## Reproduction

```sh
python3 -I -S -B tests/test_disk_init_owned_stat_root_oracle.py
python3 -I -S -B tests/test_disk_init_owned_stat_metadata_oracle.py
python3 -I -S -B tests/test_runtime_callback_dispatch_consumers.py
python3 -I -S -B tests/test_disk_init_owned_path_evidence_completion.py
```

The existing Make targets use the current checkout. Separately retained runtimes use `tools/run_disk_init_owned_stat_observer.py` or `tools/run_disk_init_owned_stat_metadata_observer.py`; their receipts preserve the exact command, both source roots and all imported modules.

Each `*.json.gz` expands to its exact original bytes; `summary.json` records compressed and original identities. The complete 33,421,949-byte call trace has SHA-256 `2b4d0467a33a0865ceb780ced14ccc13e7b48edbe31c486f20bd9f1776986382`. Its [lossless trace capsule](metadata-trace/README.md) is now complete: a 1,086,276-byte XZ preserves all 1,806,708,141 raw JSONL bytes and 33,321 rows. The supplied restorer was executed and reproduced the exact original gzip bytes, using the preserved header and line-write pattern.

The [independent main43056 full frame capsule](../native-vfs-frame-full-20261221/independent-main43056/README.md) separately retains all 7,004 frame calls, its complete trace, source map and byte-for-byte comparison of the 101 native objects and ELF. Those calls are not part of the 85,293 metadata calls above.

`complete-evidence-readback.json` records the root review of all 48 delivered trace/stat files (42,561,686 stored bytes), both full raw streams (2,311,020,567 bytes), four decompressed original reports and all 1,256 stat archive members (88,313,648 original bytes). The complete XZ and original gzip streams match; the previously reconstructed gzip files were reread. These delivery checks execute no subject calls or guests.

The archived reports and guest outputs do not replace the separately retained native build artifacts and qualified toolchains required by full native saved-report verification.
