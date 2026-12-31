# Four-subject native library CI — 2026-12-30

GitHub Actions [run 52879257125, attempt 1](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52879257125)
completed successfully for exact commit
`b343e01afec23eb6c76990591201936ec41c5212` on `main`. The workflow is
`.github/workflows/native-linux-bitrev-ccitt-itu-v1.yml`, ID `475078098`.
This directory is a read-only audit of that one four-subject run. No refs were
updated and no workflow was rerun by this audit.

## Actual job results

All four jobs completed successfully. Each completed the original compiler
restoration, actual original-C/HIA native comparison, separate saved replay,
mode-preserving archive creation and artifact upload steps successfully.
The complete jobs response reports `total_count: 4` and contains all four jobs.

| Subject | Job ID | HIA summary from the native job | Original C summary |
|---|---:|---|---:|
| bitrev | 163703663312 | 75,720 main calls, plus 4 separately reported incorrect-module calls | 151,440 calls |
| CCITT / ITU | 163703662955 | 398,742 completed returns, including 4 controls | 398,688 calls |
| CRC7 | 163703663434 | 134,091 completed returns, including 4 controls | 134,066 returns |
| CRC64 | 163703663376 | 333,494 completed returns, including 10 controls | 333,398 returns |

Each native summary and its later saved-reader summary are identical. The
saved reader verifies the retained observations; it does not add another set
of native calls. Deliberate protection faults remain separately reported in
the original JSON. The table preserves the different summary conventions of
the four harnesses and does not silently combine their totals.

## Uploaded artifacts

The complete artifacts response reports `total_count: 4`. Every artifact is
unexpired in this observation, is bound to the exact head above, and has a ZIP
SHA-256 matching the corresponding successful upload log.

| Artifact | ID | ZIP bytes | GitHub / upload SHA-256 |
|---|---:|---:|---|
| `linux-native-bitrev-52879257125-1` | 18295626281 | 26,633,944 | `c7c14fecc2cb6cb7f67194b4337e9750e6f9339295133abee1d31af188d466e5` |
| `linux-native-ccitt-itu-52879257125-1` | 18295276096 | 28,808,397 | `aae678474dca6e56414fe91198fa7a7b21e20fad48e1b25d7af970f49b390b55` |
| `linux-native-crc7-52879257125-1` | 18294966925 | 26,626,868 | `4992b4205d4b10f7838c5b4827ddf08d72768842ea3dffd54b757c9c5428f644` |
| `linux-native-crc64-52879257125-1` | 18294154069 | 35,587,115 | `1b6f0980779119cc4fe3380c356b977cf3112fc502d608ecac373cefe0c62d26` |

**The artifact ZIPs were not downloaded or unpacked in this audit.** Artifact
verification here covers GitHub metadata, exact-head binding, successful upload
and matching logged ZIP digest. It does not independently verify ZIP member
bytes, archive modes or artifact-contained replay. Those limits are also
recorded in `review.json`.

## Retained evidence

`run.json`, `jobs.json` and `artifacts.json` preserve the exact decoded response
text returned by the GitHub connector, encoded as UTF-8 without an added newline.
The four `job-*.log` files likewise preserve the complete decoded job logs.
`review.json` records the selected native/replay results, complete step summaries,
artifact records and matching digest log lines. `manifest.json` binds every
other regular file in this directory by byte count, SHA-256 and mode.

The directory date uses America/New_York. Upstream timestamps are retained
unchanged, including the logs' UTC date of 2026-12-31. This evidence establishes
the four ordinary native component jobs only; it does not establish default
kernel integration or full Linux acceptance.
