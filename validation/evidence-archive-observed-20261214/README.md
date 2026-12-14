# Observed validation evidence archive

[Run 49226165314](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49226165314) / [job 151438988293](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49226165314/job/151438988293) completed successfully on archive workflow source [cb8944f3659ce78b801e27f6ea6764fef6e14ad9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/cb8944f3659ce78b801e27f6ea6764fef6e14ad9). The job ran from 2026-12-14T06:50:15Z to 2026-12-14T06:51:26Z. It verified all six pinned original ZIP byte strings and retained them with their reviewed manifest as exactly seven assets in a GitHub draft release.

The completed archive receipt printed PASS at 2026-12-14T06:51:23.9063366Z. A separate read-only GET of the release and its complete asset list at 2026-12-14T06:53:16Z independently confirmed each asset ID, name, byte length, uploaded state and server SHA-256 against the reviewed manifest and CI receipt.

## Draft identity

| Field | Observed value |
| --- | --- |
| Release ID | 481214386 |
| Actual GitHub draft link | [HeptaKernel validation evidence 2026-12-14 r1](https://github.com/TrillionniumFoundation/HeptaKernel/releases/tag/untagged-25fe9e2560ca3f452c16) |
| Requested tag name | `validation-evidence-2026-12-14-r1` |
| Target commit | `69ca8b327eb163db7d09ffdca33ffbe85c0bd18e` |
| Draft / prerelease | true / true |
| Published at | null |
| Asset inventory | Six original ZIPs plus one reviewed manifest |
| Original ZIP bytes | 1,115,179,398 |
| Total release asset bytes, including manifest | 1,115,182,651 |
| Manifest bytes | 3,253 |
| Manifest SHA-256 | `ddc437747aea9f93b104715fa98dea4b0b297e30981e0f9c529acc17893879ff` |

GitHub returned an `untagged-` URL for the unpublished draft. The release's API `tag_name` remains the exact requested archive tag above. This evidence records the returned draft URL and does not treat it as a public release.

## Exact archived inventory

| Scope | Original Actions artifact | Release asset | Bytes | SHA-256 |
| --- | ---: | ---: | ---: | --- |
| Reviewed manifest | — | 878267919 | 3,253 | `ddc437747aea9f93b104715fa98dea4b0b297e30981e0f9c529acc17893879ff` |
| exit-publication host component | 16721332739 | 878267768 | 15,460,863 | `79ae83900eaa7c7f16c1b32264cdc83cd6ba9bf52714a6eeb4a27556b99d3832` |
| 86-object kernel runtime and qualified QEMU evidence | 16717525083 | 878265449 | 759,635,104 | `69cae2404bbe869fccde8e21257e8a97acd73d656c9f060c258f977aec28a414` |
| 86-object first non-reentrant IST1 static fault-stack proof | 16719436567 | 878267028 | 282,457,874 | `42540260fbeda94506bf5b708c581c9cd7cb72f3619e84ef9d7eea00ac14afa2` |
| SHA-256 compression host component | 16721415390 | 878267587 | 16,214,515 | `855cd5e2c7ff2a27cf7269bb128ee2de171fa420925d5a3a90ef579385548f48` |
| SHA-256 one-shot digest host component | 16721349750 | 878267852 | 16,886,357 | `da51a1ccfcfd306c65e966d9be7d0ac055195eca26e2496d311921a86f20ce7a` |
| 86-object kernel runtime and qualified QEMU evidence | 16713981357 | 878266825 | 24,524,685 | `b834ff43ef92f06a64f1cf230670f81b99090eef7f01010a9a5baf116d68001c` |

The complete filename, original source-commit/run mapping and download link for each asset is in [independent-readback.json](independent-readback.json). The original reviewed six-ZIP manifest is [retained unchanged](../evidence-archive-20261214/manifest.json). Its corresponding archive script is also unchanged by this evidence commit.

The six independent download observations in the job log each report `download_verified: true`. The retained receipt binds their original artifact names, byte lengths, digests, repository IDs, run IDs and source SHAs to the fixed manifest. It also records the final uploaded assets. The independent API readback found the exact seven assets, all in `uploaded` state, with no additional or duplicate names.

## Retained evidence

This directory contains the complete decoded job log, the complete CI receipt transcribed from the log, all six download observations, the independent release and asset API responses, their comparison result, and the original workflow run/job metadata. The raw log contains 40567 UTF-8 bytes with SHA-256 `08641b3c34f8554b04fe88f092db01a42d4bfa0485feebcfd1a4f401bf67a8f2`. The source script was 16889 bytes with SHA-256 `55fbf10096d7317300072f9be5afd6b892a53f57d9a9dd96ba12986956cbfc50`; the workflow's printed source identities match the repository files exactly.

The workflow also produced a small receipt artifact [16724292881](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49226165314/artifacts/16724292881), named `validation-evidence-archive-receipt-cb8944f3659ce78b801e27f6ea6764fef6e14ad9`. It contains 10821 bytes and reports digest `sha256:e8ad98249ae6d056da0642b757eb5a335ce0f871e2602cb96f980130aee1f4a0`. Its recorded expiry is 2027-03-14T06:20:09Z. That artifact contains the receipt, reviewed manifest, script and original README; the six large ZIPs are separately retained as the draft release assets above.

`manifest.json` in this observation directory records every evidence-file byte length and SHA-256. It is distinct from the reviewed archive manifest. Keeping this observation directory separate also leaves the original archive workflow's path inputs unchanged.

## Scope

This PASS establishes preservation and identity of the six specified evidence ZIPs. The archive workflow did not extract them or execute their native contents, and the evidence collector added no native execution. The independently inspected release remained a draft and prerelease, with no publication timestamp. Each source run retains its original qualification scope: the 86-object runtime, bounded static fault-stack evidence and three specified host components do not become a full Linux acceptance result through archival.

`full_linux_acceptance` remains HOLD and `full_rewrite_complete` remains false. This evidence-only commit changes no archive script, reviewed manifest, compiler lock, workflow, production source or test.
