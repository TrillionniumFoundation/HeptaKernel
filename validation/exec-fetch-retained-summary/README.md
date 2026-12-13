# Fresh retained-entry regression results

The fresh campaign passes **28 PC/Q35 boots, 936 actual syscalls and 936 complete returns** on the unchanged 78-object HIA image. Full Linux acceptance remains **HOLD**.

The qualification is fixed to source commit `cf28850bb6a4e2b7e4ceb7cb4fc87f34668d6f94` and tree `0e211a422d1b88f526b3e90edc9b2aa16f747ddd`. All 388 frozen repository inputs match their exact Git blobs in that commit. Reconstruction of all 4,812 pinned tree leaves verifies the source tree identity independently of later branch updates.

| Suite | Boots | Returns | Original report SHA-256 |
|---|---:|---:|---|
| anon | 4 | 132 | `2bc81b91d697ca7306b20d22101a14b05f24c2cdf5be7a721b046e715075992f` |
| mprotect | 4 | 140 | `bbeb0f0adc490a3a0ffb8eb3d35257e1d0e3440c3da0c35bd7fcde6b6fe0f94b` |
| usercopy | 4 | 116 | `3ebd192d83120b648116c6cb3d6da9b9477662335ee93dcd55633d5e672f4382` |
| owned_fstat | 4 | 140 | `9300e0cc9f365df5b8df5dccc8a93080d630719cfff863042c68076e5bb0370c` |
| owned_pio | 4 | 150 | `f8f3675739959202cc9be9580f9148e9e4e544b9ced680025f092e013a697f57` |
| owned_stat | 4 | 146 | `c05d3b80c8c4e00266accb68a0a98f311affac59eab423c84432b583f4d46525` |
| owned_open | 4 | 112 | `b25cc39c3f361babf0565df90082592e7bc873f684a54d843d39bd5773f601be` |

## Image and retained evidence

- Image SHA-256: `40dd9e04698a26066d4e04452598241ea066209ab8b12be458291116b0f37d16`.
- Original build report SHA-256: `c6287ff2d7f93a03bb4e7eece262441848f013e7fafa7bc7de435bd4e3669d06`.
- Complete local evidence archive SHA-256: `722e5887d74b0d09f689ea45fab52c44fc252f64daa1bc48658cf9cd48cea9fa`.
- Archive size: 21,221,436 bytes in 11 parts; 7,382 original members contain 606,220,828 regular-file bytes.
- Source binding table: `source-bindings.json`, SHA-256 `2e49125f900c83db6cbdb3ada28bfa3c6622d3b462d830d1c2210e39751871c8`.

The standard-library verifier rechecks all part/member identities and artifact manifests, then compares 149,760 saved return-record bytes, 23,086 stack-snapshot bytes, 10,880 VM-observation bytes and 117,440,512 disk-snapshot bytes. It also checks the complete final saved syscall packets, raw return frames and runtime diagnostics. These comparisons use the retained expected records; they are not a second behavioral oracle or additional guest executions.

The source-only result bundle contains this report, the compact JSON result and the source binding table. Raw guest memory, disk images and packet contents are retained separately and have not been publicly uploaded by this task.

The earlier session's lost 28-boot run contributes no credit. The fresh first invocation refused an absolute source-root mismatch before any guest output and contributes zero boots; its original diagnostic files are retained. The successful fresh campaign runs all seven entry points against the original image without rebuilding the kernel. General scheduling, SMP, whole Linux compatibility and the complete rewrite remain outside this bounded qualification.
