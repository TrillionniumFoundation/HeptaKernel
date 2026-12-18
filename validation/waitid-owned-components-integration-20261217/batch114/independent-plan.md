# Exact additive integration plan112

This is a read-only comparison and local Git tree hash calculation. No tree or commit object was created and no ref was updated.

Root base: `4a215107d1fd2cc458d864a3e51d128de96087a1`; tree `61430ae4a54024680004ffbd8094ab2a2c9743f5`.

Owner: `76d5b161212b297046e78a3e7e0be9d66afc0f85`. Archive: `30e5db4d05879d58e8f6ac05a974760c46d5243d`, compared from `f1f9abe913d4b083ce3db11f921baa078d027ebf`.

## Decision

Add exactly 23 owner paths (four production, nineteen validation) and 65 post-baseline archive validation paths. The combined plan adds 88 paths, changes no existing path and preserves all 8703 existing root file mode/type/blob identities.

Both comparisons use complete untruncated recursive trees. Every downloaded subtree and root tree was reconstructed from Git tree serialization and checked against its recorded object identity.

## Predicted trees, not created objects

| Selection | Additions | Predicted root tree |
| --- | ---: | --- |
| owner_only | 23 | `9750abc3e8d394cb522909fe729e5944347aed69` |
| archive_only | 65 | `56e29949c99ff2146ac18bace9e2b20ec8b3ca65` |
| combined | 88 | `79e4f499e61b2b7d5750ac04755dfa6bf1c25c9f` |

These predictions apply only to the exact root base above. If root advances, preserve the new tree and recompute; never substitute the older tree or Makefile.

## Existing differences that remain at root

| Path | Preserved root blob | Rejected owner blob |
| --- | --- | --- |
| `Makefile` | `f8d24e45d1d622f60b27d0c9b3a462ff41797402` | `09c744b4b73b820d483898f9dcb5b794a8615c31` |
| `tests/disk_init_fionbio_usercopy_closure.py` | `a17f4da69ae1d71bfe71908465d4659c88b0a9f4` | `c051eb6f6eefab6945aacef7d6e5fc4dd9a0c183` |
| `tools/build_disk_init_fionbio_runtime.py` | `a7432091711cdcca38826f7fc1423fef519e8fe6` | `f4d3b333bc8cca927026c66613fe917950862715` |
| `tools/ensure_disk_init_fionbio_runtime.py` | `b53a7f96f2ac36f34d77576211477d701e673726` | `47b3a698d3e7d0e7eb1972228ee45b49f3ed4d56` |

The root admission Make include, workflow, documentation, helper and all other existing root paths remain present. Root has 276 entries absent from owner, including seven outside validation; none is deleted.

## Exact owner additions

| Path | Bytes | Git blob |
| --- | ---: | --- |
| `compatibility/task-waitid-normal-siginfo-step-abi.json` | 15745 | `9e1207f11c4ad6406fd80d019844a1763c4fd3bd` |
| `docs/native-task-waitid-normal-siginfo-step.md` | 7715 | `388d62a453ad47d128071bc56f0cc197c2cac635` |
| `src/task_waitid_normal_siginfo_step.hepta` | 16828 | `dc4b0d63c1e8316f8ca7abc92687acc5ba2981f9` |
| `tools/author_task_waitid_normal_siginfo_step.py` | 20194 | `7aeb6a3f39aafc58419836187cad038139a10336` |
| `validation/task-waitid-normal-linux-reference-20261217/execution02/launch-observation.json` | 1006 | `d85e36b5f133a477935d98c71db3331760561618` |
| `validation/task-waitid-normal-linux-reference-20261217/execution02/request-recovery-driver.py` | 5995 | `9dce66818fe083f95822ac21d1583d3fbd383d15` |
| `validation/task-waitid-normal-linux-reference-20261217/execution02/request-recovery.json` | 1781 | `4d0a69b5b9cfcc66a6a12d14482f16ebb84e790d` |
| `validation/task-waitid-normal-linux-reference-20261217/execution02/start-request.json` | 431967 | `982a2cad5459b2301eb672b5dc31308075acf27c` |
| `validation/task-waitid-normal-siginfo-step-20261217/source01/independent-mechanical-driver.py` | 11499 | `abedbd4a4928dae89e26f0b8b61d1f570dd65dbe` |
| `validation/task-waitid-normal-siginfo-step-20261217/source01/independent-mechanical-original.json` | 18592 | `924e03237f44bfbe62dbe82ae12721a0d8c9cdf4` |
| `validation/task-waitid-normal-siginfo-step-20261217/source01/independent-source-review.json` | 15000 | `e9a70798c25dd92b0353197be86091cf677dfbc9` |
| `validation/task-waitid-normal-siginfo-step-20261217/source01/source-check-driver.py` | 22593 | `91da7bb0f4a4a6a952fa3cc300e27a1bbef0892c` |
| `validation/task-waitid-normal-siginfo-step-20261217/source01/source-check-original.json` | 24042 | `fa72d410a90a62242be93a1890fe4d922124fe00` |
| `validation/task-waitid-normal-siginfo-step-20261217/source01/source-packet.json` | 67054 | `b58f12ce98b726a8b68cf26e228d6a8e3da6806f` |
| `validation/task-waitid-normal-siginfo-step-20261217/source01/source-recovery-receipt.json` | 2059 | `5b4df0aaddae27e535577f8be5a337abe2bc2add` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/driver.py` | 18742 | `217daae5c2be611bbfc9d254452dcdd2323cb4d1` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/exact-restoration-verification.json` | 1967 | `27f92b98cb695b7e09c2d968ff9bdfac39ea09b8` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/freeze-request.py` | 11156 | `64002da8022fe008aed7a68cdcf63f3f2e1988df` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/published-source-binding.json` | 46283 | `b450ece539c3e7a726fe6944395aa06030b6b9a6` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/request-freeze-receipt.json` | 1330 | `cf66df214dff6112b08f231ae9b18c44816698b4` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/source-check-report.json` | 3188 | `25e20590631691a5066a97f0d0afae98234ed44d` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/stage.py` | 8542 | `8756abcea3fd01d3983e9a8206ca2139197d0d0d` |
| `validation/task-waitid-siginfo-normal-20261217/execution01/start-request.json` | 271100 | `8e6caaf8ab5ef1caf8552c90179bb1060a6cc29e` |

## Exact archive additions after f1f9abe

All 65 paths are new validation entries, with no modified or deleted path in this archive increment. None overlaps the current root. Import no old archive production file: 26 existing production paths differ from the current root.

| Path | Bytes | Git blob |
| --- | ---: | --- |
| `validation/native106-matrix82-readonly-status-from-archive-review/observation.json` | 893 | `99eeec717e87355ceac4cc362769501c8b87e9d6` |
| `validation/native106-matrix82-readonly-status-from-archive-review/operation-result.json` | 1505 | `413b3859066be78b6594bd028fe97cddf832912b` |
| `validation/native106-matrix82-readonly-status-from-archive-review/operation-start.json` | 548 | `436181f62f7b1b39623a92828030205963712304` |
| `validation/native106-matrix82-readonly-status-from-archive-review/operation-status.json` | 805 | `7e1ffdf0fb205f4b3cbe82e5086f253c3878e37d` |
| `validation/native106-matrix82-readonly-status-from-archive-review/original-authoritative-status.json` | 470 | `7fd127c249e51e203159ca48ebc51915d69f8858` |
| `validation/native106-matrix82-readonly-status-from-archive-review/original-sdk-payload.json` | 617 | `177afebb2d5d26533e84623ecc21e4a9268843b9` |
| `validation/native106-matrix82-readonly-status-from-archive-review/read-request.json` | 221 | `1486379099b045c0afeb1da23649d9e4d545c210` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection110/host-list.captured-original.json` | 2014 | `a11e47294d5603585898a46932038f3b852c7e01` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection110/host-list.request.json` | 172 | `a5e6d9891c3d35ab703258f2cc8237f735db90c4` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection110/observation.json` | 1220 | `d0cc6b5660f49d292a68b914b98a09f69705af4f` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection110/process-list.captured-original.json` | 180 | `5fb9d36007379bdb055da626876504562df5609a` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection110/process-list.request.json` | 161 | `4e7b11e2218c623d14c29b42b1ecce7d39dfa7c2` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection111/assessment.json` | 4295 | `149e44b4b48da233a27d76ff3d4f49016f6caf9f` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection111/git-trust-inspection.json` | 4972 | `2065fe1c2f79b0f7ea0aa60af22f8698baf33634` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection111/hardware-snapshot.captured-original.json` | 5663 | `e20d0ba88c722f3707defde4b62a9d0554f8c655` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection111/hardware-snapshot.request.json` | 260 | `42ca5ed29624dfc08ae99c1e8a20e8043fcdd9d3` |
| `validation/waitid-admission-fba42e-original-archive/transfer/connection111/inspect-git-trust.py` | 6659 | `8535fb5daf4f9a384d82f69d8f20a718ef96e46d` |
| `validation/waitid-admission-fba42e-original-archive/transfer/hash-and-base64.js` | 2831 | `93fa83204977b2ac34a38c25852d7c6ab2a056ea` |
| `validation/waitid-admission-fba42e-original-archive/transfer/offline-source-preflight.execution.json` | 5886 | `9cb789c0080e176bf1f3fe504992bd790f8c1529` |
| `validation/waitid-admission-fba42e-original-archive/transfer/offline-source-preflight.json` | 768 | `59d4b0581376a6decad70c1c2b00fc60f60b9c66` |
| `validation/waitid-admission-fba42e-original-archive/transfer/offline-verify.py` | 4808 | `cac80a305dcce43920970bb641ab8f65b7fc5a4d` |
| `validation/waitid-admission-fba42e-original-archive/transfer/receive-pages.js` | 6349 | `26a8bf7aef7570bebf075ac500e5d4eed2a506cc` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery-checkpoint-00000.json` | 797 | `b93288faa8fca1cc1563cb3f38de4e249fddeeb3` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery-checkpoint-00010.json` | 10996 | `e90a1fb2ab45d2d092abc6e78f8364b18c527d0f` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery-checkpoint-00030.json` | 30192 | `f9c8956d41499691794de3e3c22a5a24e5b6b072` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery-checkpoint-00060.json` | 57443 | `4de17e74e35da9e565c1a234ac565adf7b5906a3` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery107/receive-local.py` | 8043 | `8a2046d5f206cb76a7e0868fa68408ae17c95e3a` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery107/receive-pages-local.js` | 5493 | `618ec23bdb8b317ba80db8a9a4222e5a4bd7d8ba` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery107/resumption-report.json` | 1366 | `2c394af6aca3cddaefd2cdd15141b504c64a6ba0` |
| `validation/waitid-admission-fba42e-original-archive/transfer/recovery107/status-local-00166.json` | 1641 | `93f9d9326e6ac00a1c7d86bbdb05510ad248fbcd` |
| `validation/waitid-admission-fba42e-original-archive/transfer/reset109/recovered-local-state-00060.json` | 125716 | `a36a130a8e04dfd74b21243c23e50cff307841d0` |
| `validation/waitid-admission-fba42e-original-archive/transfer/reset109/restoration-report.json` | 2109 | `2007764ba771c32265842af97cb94f59cf21a3d6` |
| `validation/waitid-admission-fba42e-original-archive/transfer/reset109/restore-local60.py` | 7829 | `b705fcb4472e68eac60601bcad1396a415316236` |
| `validation/waitid-admission-fba42e-original-archive/transfer/response-errors/generic-multi-file-read-error.txt` | 122 | `6cfc83c0e805977f7d49aa6b4474be007d1c604f` |
| `validation/waitid-admission-fba42e-original-archive/transfer/response-errors/pages-00000-00002-timeout-01.txt` | 129 | `c7f9e040f841f646cdfd2d66bcdd510f52901a8f` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00000-00001.json` | 128702 | `09c0bcf33fdea48572973883c49b5a5b82ec44c7` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00002-00003.json` | 128702 | `f34cd50ae533dad891497325974b3255a1901d4d` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00004-00005.json` | 128702 | `94462d860e48a2dd7385f136d10ca41b21a03dca` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00006-00007.json` | 128702 | `edabb1a6ac71e8dcf15cfc2b4b185ad1461ae2c3` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00008-00009.json` | 128702 | `8021ce2940db0eda1eca165966f708976ee4cb6e` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00010-00011.json` | 128702 | `779c8535e82c918e2ee3ad1e750ce1742e85db8e` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00012-00013.json` | 128702 | `1e173a69fe69135ef59b7de47946d21115354f68` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00014-00015.json` | 128702 | `6ac3a4277c1f80c900b432253f08a175ec3ec6c2` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00016-00017.json` | 128702 | `b30ab3190f9a2cf350d15e88704d84f81205859b` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00018-00019.json` | 128702 | `560e51f1f20c35fab3618a3c2780b7cf6f5895dd` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00020-00021.json` | 128702 | `34a941c66d888535a744c743ab04ad8bb113521e` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00022-00023.json` | 128702 | `6789404383c84fae644bfa2791b4361370d6cf95` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00024-00025.json` | 128702 | `288ccdd1dd9b1d472e82b86905085242792eb779` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00026-00027.json` | 128702 | `e85a750cc0369515dca8b5cde4e3e9998ab409bf` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00028-00029.json` | 128702 | `4b42b0e01b5472dce8af7cfe6d6128c2e5befea0` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00030-00031.json` | 128702 | `692aa14ed4606896e8706ccef7287e7c953abab1` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00032-00033.json` | 128702 | `3de31bb6f84a1b0f0036a539d5c217ea95deebce` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00034-00035.json` | 128702 | `3bd7575b70821047f9834db970e461c6a4c6b70a` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00036-00037.json` | 128702 | `f66b235b743ba6dd1c6c0bb6e0b9c71cd001a298` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00038-00039.json` | 128702 | `ae20eed5265d7684cd52009b35cd8140d5a07e32` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00040-00041.json` | 128702 | `6669df05a572183dd83432ab17e2590a962e53b0` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00042-00043.json` | 128702 | `84af1bb09dd5f19e07aad566784a52fa24f54014` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00044-00045.json` | 128702 | `11c975128fe47d9581cbdde380fe7d4b59c74828` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00046-00047.json` | 128702 | `f703d5ab46eb206b4c5a48c20b739f2f9cd688a8` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00048-00049.json` | 128702 | `1e36f5d0e085d2fa93572d6e9826814caaf69965` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00050-00051.json` | 128702 | `bf395f9f2487d5fa65c5c54c0804ec6315288407` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00052-00053.json` | 128702 | `e053d641839e801ea07d8528370bae92282c1535` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00054-00055.json` | 128702 | `5a5a934fa26a27e7226f6117388232195a49c2a1` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00056-00057.json` | 128702 | `85ab672cda57df1e8597045ff6a2c944c4ed2128` |
| `validation/waitid-admission-fba42e-original-archive/transfer/responses/pages-00058-00059.json` | 128702 | `582a3bc4ea7ab83d4ef71d4fcdde87e3ad2f1243` |

## Older baseline paths intentionally excluded

Thirty-four native106 preparation paths already present at f1f9abe are absent from the selected root tree. They are not new after f1f9abe. This plan does not backfill them or describe their absence as a new deletion. Their exact identities are recorded separately.

| Excluded old baseline path | Git blob |
| --- | --- |
| `validation/native106-original-runtime-archive-20261217/preparation/actual-original-size-inventory-report.json` | `6a9421c025064ef3dea16ea6d193d97d12e6d427` |
| `validation/native106-original-runtime-archive-20261217/preparation/archive-config.json` | `4c8c061081dd7549674792cd44a6ea0a01d78daf` |
| `validation/native106-original-runtime-archive-20261217/preparation/archive-driver.py` | `5d88278820159e6fe622f63fe51f2ee72859a648` |
| `validation/native106-original-runtime-archive-20261217/preparation/archive-launcher.py` | `d6885b59cbf2bd240fb1a776a049ee86e02b44e0` |
| `validation/native106-original-runtime-archive-20261217/preparation/archive-request.json` | `b0016181344d597669b61edb925b11f6af92d5b3` |
| `validation/native106-original-runtime-archive-20261217/preparation/archive-start.json` | `61e546e9311ebf5228252f90baa5ddf60a3655e6` |
| `validation/native106-original-runtime-archive-20261217/preparation/archive_engine.py` | `f11072a502f6adde71dd6b579f71da208419c1fd` |
| `validation/native106-original-runtime-archive-20261217/preparation/archive_engine_regression.py` | `be07e58aa72a20775e70370dfcb2de8ca864b850` |
| `validation/native106-original-runtime-archive-20261217/preparation/original-regression.stdout` | `d5724b12c65d013370a57b797e58437fe0ec52b4` |
| `validation/native106-original-runtime-archive-20261217/preparation/original54-56-supplemental-inputs.json.gz` | `74a89115f73d42784bf7824037a7f2924794fea1` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression-execution.json` | `d1b8ac834a7dda4188fbded0ca21dffe938f7e2b` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/mutation-task/archive-output-20261218T031957Z-d73674415cec/index.json` | `224c34ce75e9e1cfdf0e92e2f795addbd6f2ee62` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/mutation-task/archive-output-20261218T031957Z-d73674415cec/progress.jsonl` | `69a5fa4828016560289a350500caf16ea14c86d3` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/mutation-task/archive-output-20261218T031957Z-d73674415cec/report.json` | `d47b92861c597fb1855e634848b1396baa8383fd` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/mutation-task/archive-output-20261218T031957Z-d73674415cec/roundtrip-report.json` | `8a91d2709bd3a57955eb7b259650e5141852dcd7` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/mutation-task/archive-output-20261218T031957Z-d73674415cec/volumes-index.json` | `2097db79481df4f3dcb8e41fd823e32d43a32b18` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/originals/nested/small.json` | `d0f8aa17e2aa547309f4bfc8fdff1da31bbd89b1` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/overlap-task/archive-output-20261218T031957Z-cc83a4009b22/progress.jsonl` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/overlap-task/archive-output-20261218T031957Z-cc83a4009b22/report.json` | `b0d576cabdffe84c4cc4b9dbe121686a77c2f880` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/overlap-task/archive-output-20261218T031957Z-cc83a4009b22/roundtrip-report.json` | `d6a58d01c047ca4016a707ac74a4a464994d62d8` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/regression-report.json` | `98f9250fc21c1e9366645e4de94af0d488084430` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/special-task/archive-output-20261218T031957Z-8623dc12bc26/progress.jsonl` | `46d815ff6ffd3e490d7c2baf16d6b46b9ea59763` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/special-task/archive-output-20261218T031957Z-8623dc12bc26/report.json` | `8c8f2a1c0a5c11debd2ca99ac41519ce896dfc48` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/special-task/archive-output-20261218T031957Z-8623dc12bc26/roundtrip-report.json` | `e6f9774f4187364a860174ef5bd76ec93e07741d` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031953Z-dfd957282d9d/index.json` | `a854d535bf01e2dd25fdd0cf7d0aa3ed3f93d46c` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031953Z-dfd957282d9d/progress.jsonl` | `c02d9d432fe1d4d6b1e20587c81e023fe7b79f8e` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031953Z-dfd957282d9d/report.json` | `81944f2e1599caf8e9428d8473e1bb0b0bf2de52` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031953Z-dfd957282d9d/roundtrip-report.json` | `e5518dba783fb2d1cfb24dae8f16573619fb9514` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031953Z-dfd957282d9d/volumes-index.json` | `5b7fe74ad1029bd2e23be52c8eedb10730ba55d9` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031957Z-329c69521908/progress.jsonl` | `7566a24fed4abc4fc97548b6efdd7406906ad5ae` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031957Z-329c69521908/report.json` | `d121a9bc083342fee9c3ec7238997374d7adacd6` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/archive-output-20261218T031957Z-329c69521908/roundtrip-report.json` | `a9b138c88ba6fafeec5744589ee2c2b532d9de30` |
| `validation/native106-original-runtime-archive-20261217/preparation/recovered-regression/task/supplemental/original-receipt.json` | `fc7431ea6d082c1dce1af4b7eb1005121f2ebd8b` |
| `validation/native106-original-runtime-archive-20261217/preparation/source-recovery-checkpoint.json` | `0c4d90633b7fefd176dac4df2c16156b074e2c04` |

## Qualification boundary

GitHub activity was GET only: eight successful responses and four 404 responses from abbreviated git-commit object URLs before resolving the complete commits. Local work parsed trees and hashed bytes. Git object writes, ref updates, production writes, local Git commands, HIA/C compiles, native entries, CI, h calls and added execution qualification are all zero. Full Linux remains HOLD.

Archived requests and scripts remain saved evidence; this plan does not launch them.
