# Default 104 exact candidate recovery addendum

The old candidate `.github/workflows/hia-production-kernel-entry-v1.yml` has been recovered exactly: 9,859 bytes, SHA256 `a45faa2f60f00c13010d0bf20e0551aaa92d5475f94649f563b63c4a1d1f2121`, Git blob `cdcfdbec12e0655782e629f978e856a4a29af3eb`. It changes only the old workflow's first-line title to identify the retained runtime102 entry.

The other six old candidates still need their complete original patch sections: the runtime104 workflow, docs/build.md, cold-memory pipeline documentation, both production-entry documents, and tests/test_hia_production_boot_v2.py. The 17,630-byte original candidate.patch has SHA256 `f3306faf5a26fc80b1fc85ab3b6397e3c3433597aca1990aa62f9b68f4a3491e` and is retained in the inaccessible `default104-candidate-66b-g5-r1.tar.gz` checkpoint.

`recovery.json` records the exact requirements and missing inputs. This addendum does not apply candidates, change the runtime default, start adoption, or repeat the original 48 boots. A future nine-file patch and manifest must bind the actual final parent. Current production default remains 102.
