#!/usr/bin/env python3
"""Read only actual frozen per-CPU counter fold source-model evidence.

SOURCE-ONLY ACTUAL-BOUND REVISION: the original successful CI run and its raw
API, log, archive and saved-statistics identities are fixed below. This source
has not been parsed or executed during binding preparation. No new independent
saved-data result is claimed. The original source model, parser, campaign,
author, compiler, linker, library and target entry are never imported or run.
All existing custody, finite arithmetic, file bounds and failure gates remain.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import zlib

OWN_PATH = "tools/review_linux_percpu_counter_fold_saved.py"
DRIVER_PATH = "tools/check_linux_percpu_counter_fold_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_percpu_counter_fold.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-fold-abi.json"
RELATION_PATH = "compatibility/linux-percpu-counter-fold-source-relation.json"
REVIEW_PATH = "validation/linux-percpu-counter-fold-model-source-8180/independent-review.json"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
FOLD_EXPORT = "native_linux_percpu_counter_fold_snapshot"
EXPORTS = (FOLD_EXPORT,)
WORD = 1 << 64
MASK = WORD - 1
SIGN = 1 << 63
GUARD = 32
MAX_CASES = 3000
MAX_TRACE = 64 * 1024 * 1024
MAX_LINE = 65536
MAX_EVIDENCE_FILE = 128 * 1024 * 1024
MAX_TAR = 160 * 1024 * 1024
MODEL_NAMES = ("case-inventory.json", "cases.jsonl.gz", "attempt-ledger.jsonl",
               "trace-record-index.json", "report.json")
FILE_MARK = "HEPTAKERNEL_PERCPU_COUNTER_FOLD_MODEL_FILE_V1 "
PART_MARK = "HEPTAKERNEL_PERCPU_COUNTER_FOLD_MODEL_PART_V1 "

# All ordinary source inputs are data only; neither Python nor HIA is loaded.
FROZEN = json.loads(r'''{
  "src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
  },
  "compatibility/linux-percpu-counter-fold-abi.json": {
    "bytes": 5882,
    "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61",
    "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29"
  },
  "compatibility/linux-percpu-counter-fold-source-relation.json": {
    "bytes": 12815,
    "sha256": "295c668a4cd753747a55d8eca9f935c43e1490d4b1f0e601b740bbe48dbfd29f",
    "git_blob": "00a572a07a382727441f50e67417a4ae36d9e1fd"
  },
  "docs/linux-percpu-counter-fold.md": {
    "bytes": 8862,
    "sha256": "2d4a3e8ce0ddf1125a05b055337fd00d53c695e62cd45279a0cc15e00dd16720",
    "git_blob": "b6ec688cd993da129635bf0a9b9f991c4ab014ff"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/mman.h": {
    "bytes": 4265,
    "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058",
    "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/mm_init.c": {
    "bytes": 76467,
    "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c",
    "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "src/linux_vm_stat_account_shadow_disabled.hepta": {
    "bytes": 8233,
    "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27",
    "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449"
  },
  "compatibility/linux-vm-stat-account-shadow-disabled-abi.json": {
    "bytes": 11108,
    "sha256": "525e1ba79480b278ec970e46d505309615f5f8075e81eb3347c598b01eb4010e",
    "git_blob": "17fd98a13d3d8f032fc805628865ce0e6bf64daf"
  },
  "src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f"
  },
  "compatibility/linux-vm-committed-as-batch-abi.json": {
    "bytes": 4933,
    "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021",
    "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6"
  },
  "src/linux_vm_commit_policy.hepta": {
    "bytes": 17426,
    "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a",
    "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5"
  },
  "compatibility/linux-vm-commit-policy-abi.json": {
    "bytes": 10173,
    "sha256": "086493dab9e85bd30d9cd7452f2b48fbe741dfa93d14fae576c810f0ec638e57",
    "git_blob": "8b524454b00fa4820efbb8c5566b87fa97aae8e3"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-percpu-counter-fold-review-8180/review.json": {
    "bytes": 13966,
    "sha256": "d71b25c1c74d8821f519b28a8e5ae72b608a5801da943f653cce3cb78dd92101",
    "git_blob": "becf12d0de3d2bd5b0e5c35c7f235d43cb3c8495"
  },
  "tools/check_linux_vm_committed_as_batch_source.py": {
    "bytes": 48624,
    "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71",
    "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236"
  },
  "tools/check_linux_vm_commit_policy_source.py": {
    "bytes": 50791,
    "sha256": "291f7ddf887cbbbd06491ac92544c0b01765f940479a24c69313c697dc888e96",
    "git_blob": "7ee499965b3cd57fc394a1210b7a4e6b98fad38d"
  },
  "tools/check_linux_percpu_counter_fold_source.py": {
    "bytes": 50948,
    "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3",
    "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd"
  }
}''')
FROZEN_REVIEW = {
    "bytes": 10578,
    "sha256": "37746d30c04174d104e1302ed2204a6a70ea69537838de215dfc473f338b5962",
    "git_blob": "869feab74d9b8d7f3ccfa6d5d87ff411ded3b78f"
}

# Exact independently reviewed CI sources are data only. Their archive layout
# is a source-derived expectation, not an observed successful run or model result.
# Any source change requires a separately reviewed revision of these identities.
CI_SOURCE_PINS = {
    "tools/check_linux_percpu_counter_fold_source_ci.py": {
        "bytes": 35704,
        "sha256": "a8caefea6781a0aa4fa05cdb85a16e48a6b32905b66b7395a515489467b16e71",
        "git_blob": "0bec83a46243f4983d9e2406058d912733a5993b"
    },
    ".github/workflows/linux-percpu-counter-fold-source-model.yml": {
        "bytes": 4982,
        "sha256": "2fe64e5a08d29b4303eb907200b8dbdb287e90206036ab4435ac52f7dc9798fd",
        "git_blob": "f5d1b550b7e0c87b81892f2e478cf2e49532ee63"
    }
}

# Set only in a later independently reviewed revision after the real run.
# Required schema and exact keys are checked by actual_pins() before I/O.
ACTUAL_PINS = json.loads(r'''{
  "schema": "heptakernel.linux-percpu-counter-fold-saved-actual-pins.v1",
  "run_id": 50008073814,
  "job_id": 154150440182,
  "source_commit": "b6a30b24854a1d8fb31a109e1782fc4e63a3859f",
  "run_attempt": 1,
  "workflow_path": ".github/workflows/linux-percpu-counter-fold-source-model.yml",
  "evidence_files": {
    "api-run.json": {
      "bytes": 13843,
      "sha256": "dc1c56b578148232fb81dc16ab49c812c3f9c97d9def77b7054c6f97818a45c1",
      "git_blob": "10af5030b63bbc3469451b7c3a39cc4718975ddc"
    },
    "api-jobs.json": {
      "bytes": 2971,
      "sha256": "0a5fe77e917bf49b0e3e08a6ff50ab0a9643408a909474e230ed8189fe886989",
      "git_blob": "500018f659d0a0c35e8ff722e1c7a0d23e0331fb"
    },
    "api-artifacts.json": {
      "bytes": 790,
      "sha256": "083d2d3025901482ccb1bd24862a3867a36c926a9e8e176f88aa5eadba79c77a",
      "git_blob": "a3a1dac41d6a3449c56466e05597f7d9ab1de3e9"
    },
    "job.log": {
      "bytes": 1625814,
      "sha256": "610519498f57244b6a88dec73d5db0b7d8bc19924dc3da1d0f33f8dbc33e5d04",
      "git_blob": "4f9995d37c6069ce82f078c4f99ead37e8b7ca71"
    },
    "archive-manifest.json": {
      "bytes": 17084,
      "sha256": "8dc4a3a2824ce90e296b6a4d96b706ff2f20e2b48484249fa088a09f57dd2fe5",
      "git_blob": "d310a686cf2d05994723f58c1d66e8a7842c5f58"
    },
    "evidence.tar.gz.b64": {
      "bytes": 1442073,
      "sha256": "740a3ccb5d49c5746972e25dfd419936170b28ce29b29939da27fcb0f3a1c620",
      "git_blob": "0d20e6ba0cf797f7673274015fa09495fccd9672"
    }
  },
  "archive": {
    "bytes": 1081552,
    "git_blob": "f3a0a6aa16c009216a3feecc060ff7ae6451e59b",
    "sha256": "7153ff093f571cc0b17ded2d1d6792250e04280ddfe82acbd9f324bdbeac851d"
  },
  "members": {
    "driver.stderr": {
      "bytes": 0,
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
      "mode": 384,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "driver.stdout": {
      "bytes": 5054,
      "git_blob": "22c8b5e5338e52dc5fe16452cc31456fcb209f4f",
      "mode": 384,
      "sha256": "d93b1af90c410607d5acf0775b99c4eeaf40d2f0a456f0fb252d7b1a91a0963e"
    },
    "inputs/.github/workflows/linux-percpu-counter-fold-source-model.yml": {
      "bytes": 4982,
      "git_blob": "f5d1b550b7e0c87b81892f2e478cf2e49532ee63",
      "mode": 384,
      "sha256": "2fe64e5a08d29b4303eb907200b8dbdb287e90206036ab4435ac52f7dc9798fd"
    },
    "inputs/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "inputs/compatibility/linux-percpu-counter-fold-abi.json": {
      "bytes": 5882,
      "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29",
      "mode": 384,
      "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61"
    },
    "inputs/compatibility/linux-percpu-counter-fold-source-relation.json": {
      "bytes": 12815,
      "git_blob": "00a572a07a382727441f50e67417a4ae36d9e1fd",
      "mode": 384,
      "sha256": "295c668a4cd753747a55d8eca9f935c43e1490d4b1f0e601b740bbe48dbfd29f"
    },
    "inputs/compatibility/linux-vm-commit-policy-abi.json": {
      "bytes": 10173,
      "git_blob": "8b524454b00fa4820efbb8c5566b87fa97aae8e3",
      "mode": 384,
      "sha256": "086493dab9e85bd30d9cd7452f2b48fbe741dfa93d14fae576c810f0ec638e57"
    },
    "inputs/compatibility/linux-vm-committed-as-batch-abi.json": {
      "bytes": 4933,
      "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
      "mode": 384,
      "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021"
    },
    "inputs/compatibility/linux-vm-stat-account-shadow-disabled-abi.json": {
      "bytes": 11108,
      "git_blob": "17fd98a13d3d8f032fc805628865ce0e6bf64daf",
      "mode": 384,
      "sha256": "525e1ba79480b278ec970e46d505309615f5f8075e81eb3347c598b01eb4010e"
    },
    "inputs/docs/linux-percpu-counter-fold.md": {
      "bytes": 8862,
      "git_blob": "b6ec688cd993da129635bf0a9b9f991c4ab014ff",
      "mode": 384,
      "sha256": "2d4a3e8ce0ddf1125a05b055337fd00d53c695e62cd45279a0cc15e00dd16720"
    },
    "inputs/src/linux_percpu_counter_fold.hepta": {
      "bytes": 5300,
      "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7",
      "mode": 384,
      "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe"
    },
    "inputs/src/linux_vm_commit_policy.hepta": {
      "bytes": 17426,
      "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5",
      "mode": 384,
      "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a"
    },
    "inputs/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
    },
    "inputs/src/linux_vm_stat_account_shadow_disabled.hepta": {
      "bytes": 8233,
      "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
      "mode": 384,
      "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27"
    },
    "inputs/tools/check_linux_percpu_counter_fold_source.py": {
      "bytes": 50948,
      "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd",
      "mode": 384,
      "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3"
    },
    "inputs/tools/check_linux_percpu_counter_fold_source_ci.py": {
      "bytes": 35704,
      "git_blob": "0bec83a46243f4983d9e2406058d912733a5993b",
      "mode": 384,
      "sha256": "a8caefea6781a0aa4fa05cdb85a16e48a6b32905b66b7395a515489467b16e71"
    },
    "inputs/tools/check_linux_vm_commit_policy_source.py": {
      "bytes": 50791,
      "git_blob": "7ee499965b3cd57fc394a1210b7a4e6b98fad38d",
      "mode": 384,
      "sha256": "291f7ddf887cbbbd06491ac92544c0b01765f940479a24c69313c697dc888e96"
    },
    "inputs/tools/check_linux_vm_committed_as_batch_source.py": {
      "bytes": 48624,
      "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236",
      "mode": 384,
      "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71"
    },
    "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "inputs/validation/linux-percpu-counter-fold-model-source-8180/independent-review.json": {
      "bytes": 10578,
      "git_blob": "869feab74d9b8d7f3ccfa6d5d87ff411ded3b78f",
      "mode": 384,
      "sha256": "37746d30c04174d104e1302ed2204a6a70ea69537838de215dfc473f338b5962"
    },
    "inputs/validation/linux-percpu-counter-fold-review-8180/review.json": {
      "bytes": 13966,
      "git_blob": "becf12d0de3d2bd5b0e5c35c7f235d43cb3c8495",
      "mode": 384,
      "sha256": "d71b25c1c74d8821f519b28a8e5ae72b608a5801da943f653cce3cb78dd92101"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/mman.h": {
      "bytes": 4265,
      "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
      "mode": 384,
      "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/mm_init.c": {
      "bytes": 76467,
      "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4",
      "mode": 384,
      "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c"
    },
    "inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
    },
    "invocation-result.json": {
      "bytes": 1159,
      "git_blob": "d7e1aecdbb1a2c9478565b8f838a93d1edc0116d",
      "mode": 384,
      "sha256": "1d6fe529b24836121c92bfc4cab35287a3660358fec020e5dd2120fc69871301"
    },
    "invocation-start.json": {
      "bytes": 906,
      "git_blob": "d3225bba1227cbb93612d9565d1a2e766f75acb8",
      "mode": 384,
      "sha256": "a8bcb07e8d4d8dd00fa519645e4b52e06f039d5ec615bd85a7027e638a4c312b"
    },
    "model/attempt-ledger.jsonl": {
      "bytes": 508159,
      "git_blob": "4eb3801e8897e8cf803c989d881873af35e8c490",
      "mode": 384,
      "sha256": "4d3913521e073487acb86e6870e5091d3a217f3782ce6ac751bd18acbb2c59df"
    },
    "model/case-inventory.json": {
      "bytes": 1725178,
      "git_blob": "dcf224a5b0dcbf7029a4361aa79e66a489f3cbe3",
      "mode": 384,
      "sha256": "1d6bc8c772096c2b241113d89956ee1ec083ce337061eff9d9c5e1ac0f4c4277"
    },
    "model/cases.jsonl.gz": {
      "bytes": 442989,
      "git_blob": "50ebd5fff69408af380319a09ab77f7a674fd6ee",
      "mode": 384,
      "sha256": "a565237d452b855ee7a0ea377dcb843e432593d9fccaf234a022bdf8fd89f68b"
    },
    "model/inputs/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "model/inputs/compatibility/linux-percpu-counter-fold-abi.json": {
      "bytes": 5882,
      "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29",
      "mode": 384,
      "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61"
    },
    "model/inputs/compatibility/linux-percpu-counter-fold-source-relation.json": {
      "bytes": 12815,
      "git_blob": "00a572a07a382727441f50e67417a4ae36d9e1fd",
      "mode": 384,
      "sha256": "295c668a4cd753747a55d8eca9f935c43e1490d4b1f0e601b740bbe48dbfd29f"
    },
    "model/inputs/compatibility/linux-vm-commit-policy-abi.json": {
      "bytes": 10173,
      "git_blob": "8b524454b00fa4820efbb8c5566b87fa97aae8e3",
      "mode": 384,
      "sha256": "086493dab9e85bd30d9cd7452f2b48fbe741dfa93d14fae576c810f0ec638e57"
    },
    "model/inputs/compatibility/linux-vm-committed-as-batch-abi.json": {
      "bytes": 4933,
      "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
      "mode": 384,
      "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021"
    },
    "model/inputs/compatibility/linux-vm-stat-account-shadow-disabled-abi.json": {
      "bytes": 11108,
      "git_blob": "17fd98a13d3d8f032fc805628865ce0e6bf64daf",
      "mode": 384,
      "sha256": "525e1ba79480b278ec970e46d505309615f5f8075e81eb3347c598b01eb4010e"
    },
    "model/inputs/docs/linux-percpu-counter-fold.md": {
      "bytes": 8862,
      "git_blob": "b6ec688cd993da129635bf0a9b9f991c4ab014ff",
      "mode": 384,
      "sha256": "2d4a3e8ce0ddf1125a05b055337fd00d53c695e62cd45279a0cc15e00dd16720"
    },
    "model/inputs/src/linux_percpu_counter_fold.hepta": {
      "bytes": 5300,
      "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7",
      "mode": 384,
      "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe"
    },
    "model/inputs/src/linux_vm_commit_policy.hepta": {
      "bytes": 17426,
      "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5",
      "mode": 384,
      "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a"
    },
    "model/inputs/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
    },
    "model/inputs/src/linux_vm_stat_account_shadow_disabled.hepta": {
      "bytes": 8233,
      "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
      "mode": 384,
      "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27"
    },
    "model/inputs/tools/check_linux_percpu_counter_fold_source.py": {
      "bytes": 50948,
      "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd",
      "mode": 384,
      "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3"
    },
    "model/inputs/tools/check_linux_vm_commit_policy_source.py": {
      "bytes": 50791,
      "git_blob": "7ee499965b3cd57fc394a1210b7a4e6b98fad38d",
      "mode": 384,
      "sha256": "291f7ddf887cbbbd06491ac92544c0b01765f940479a24c69313c697dc888e96"
    },
    "model/inputs/tools/check_linux_vm_committed_as_batch_source.py": {
      "bytes": 48624,
      "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236",
      "mode": 384,
      "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71"
    },
    "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "model/inputs/validation/linux-percpu-counter-fold-review-8180/review.json": {
      "bytes": 13966,
      "git_blob": "becf12d0de3d2bd5b0e5c35c7f235d43cb3c8495",
      "mode": 384,
      "sha256": "d71b25c1c74d8821f519b28a8e5ae72b608a5801da943f653cce3cb78dd92101"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/mman.h": {
      "bytes": 4265,
      "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
      "mode": 384,
      "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/mm_init.c": {
      "bytes": 76467,
      "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4",
      "mode": 384,
      "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c"
    },
    "model/inputs/validation/linux-percpu-counter-fold-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
    },
    "model/report.json": {
      "bytes": 19387,
      "git_blob": "039b445859a431db195339d562e792f76481aae0",
      "mode": 384,
      "sha256": "bc9f47de7777943370dd5e953c911df2374709c388e3820099f8d186601e2006"
    },
    "model/trace-record-index.json": {
      "bytes": 321563,
      "git_blob": "a5bf4f6ea0c681f1e604c8a6444db6478eb7f90d",
      "mode": 384,
      "sha256": "1d348a0578b0d59f2df640a1a8da2a6df4690446aba5803dcb1316b646887e5b"
    },
    "report.json": {
      "bytes": 34360,
      "git_blob": "18b077a3ae43a0caf614febe96ffbb5c7519df44",
      "mode": 384,
      "sha256": "deb0ffed65f2594d6d08ced835ccfd49875f95537c190cd0d63243e658e521a0"
    }
  },
  "ordinary_case_count": 1793,
  "raw_trace_identity": {
    "bytes": 7986449,
    "sha256": "f7ca52a2368f34664f49dcda79e5169ec1c64c68dc13bb3c37d31f2c9784cca0"
  },
  "saved_statistics": {
    "HIA_calls_during_readback": 0,
    "all_original_row_bytes_reread": true,
    "all_roots_oracle_and_receipts_rechecked": true,
    "counters": {
      "alias_allocation_bytes_compared": 768,
      "alias_rows": 3,
      "complete_postcall_allocation_bytes_compared": 301084,
      "fold_calls": 1723,
      "maximum_depth": 2,
      "maximum_steps": 715,
      "ordinary_rows": 1793,
      "steps": 1231323
    },
    "decisions": {
      "negative-local": 957,
      "nonnegative-local": 766,
      "shape-refusal": 70
    },
    "phases": {
      "all-field-bits": 192,
      "baseline": 16,
      "complete-output": 3,
      "complete-sum-cancellation": 168,
      "ignored-upper32": 272,
      "local-amount-cancellation": 168,
      "mixed-full-width": 256,
      "shape-before-local-content": 6,
      "shape-both": 4,
      "shape-input": 34,
      "shape-output": 26,
      "signed-and-wrap-boundaries": 648
    },
    "rows": 1796,
    "sha256": "f7ca52a2368f34664f49dcda79e5169ec1c64c68dc13bb3c37d31f2c9784cca0",
    "statuses": {
      "0": 1723,
      "1": 70
    },
    "uncompressed_bytes": 7986449
  }
}
''')


def need(condition, message):
    if not condition:
        raise ValueError(message)


def natural(value, maximum, label):
    need(type(value) is int and 0 <= value <= maximum, label)
    return value


def hex_text(value, digits, label):
    need(type(value) is str and len(value) == digits
         and all(c in "0123456789abcdef" for c in value), label)
    return value


def identity(raw):
    need(type(raw) is bytes, "identity operates on unmodified bytes")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def id_spec(value):
    need(type(value) is dict and set(value) == {"bytes", "sha256", "git_blob"},
         "complete byte identity only")
    natural(value["bytes"], MAX_EVIDENCE_FILE, "identity byte bound")
    hex_text(value["sha256"], 64, "SHA256")
    hex_text(value["git_blob"], 40, "Git blob")
    return value


def relative(value):
    need(type(value) is str and value and not value.startswith("/")
         and "\\" not in value and "\0" not in value
         and all(part not in ("", ".", "..") for part in value.split("/")),
         "canonical relative data path")
    return value


def exact_json(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON")))


def pretty(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def line(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def read_regular(path, maximum):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular non-symlink file: " + str(path))
    need(0 <= info.st_size <= maximum, "bounded file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) == info.st_size and len(raw) <= maximum, "stable complete file length")
    return raw


def bound_file(root, name, expected, retained):
    relative(name)
    path = root / name
    current = root
    for part in name.split("/"):
        current = current / part
        need(not current.is_symlink(), "no symlink in an original input path")
    resolved = path.resolve(strict=True)
    need(resolved.is_relative_to(root) and not path.is_symlink(), "input stays under root")
    raw = read_regular(path, expected["bytes"])
    need(identity(raw) == expected, "complete input identity: " + name)
    retained.append((path, raw, stat.S_IMODE(path.stat().st_mode)))
    return raw


def reread(retained):
    for path, raw, mode in retained:
        need(read_regular(path, len(raw)) == raw
             and stat.S_IMODE(path.stat().st_mode) == mode,
             "final whole input bytes and mode: " + str(path))


def write_checked(path, raw):
    created = False
    try:
        with path.open("xb") as handle:
            created = True
            need(handle.write(raw) == len(raw), "whole new file write")
            handle.flush()
        path.chmod(0o600)
        need(read_regular(path, len(raw)) == raw, "whole new file readback")
    except BaseException as primary:
        if created:
            try:
                path.unlink(missing_ok=True)
            except BaseException as secondary:
                try:
                    primary.add_note("owned partial-file cleanup: " + type(secondary).__name__ + ": " + str(secondary))
                except BaseException:
                    pass
        raise


def actual_pins():
    # This gate precedes reading files, decoding evidence, making fixtures or outputs.
    need(type(ACTUAL_PINS) is dict, "PENDING: no actual successful CI evidence identities are bound")
    need(type(CI_SOURCE_PINS) is dict and len(CI_SOURCE_PINS) == 2,
         "PENDING: exactly the reviewed CI runner and workflow must be bound")
    need(set(ACTUAL_PINS) == {"schema", "run_id", "job_id", "source_commit", "run_attempt",
                              "workflow_path", "evidence_files", "archive", "members",
                              "ordinary_case_count", "raw_trace_identity", "saved_statistics"},
         "closed actual evidence descriptor")
    p = ACTUAL_PINS
    need(p["schema"] == "heptakernel.linux-percpu-counter-fold-saved-actual-pins.v1", "actual pins schema")
    natural(p["run_id"], (1 << 53) - 1, "run id")
    natural(p["job_id"], (1 << 53) - 1, "job id")
    need(p["run_id"] > 0 and p["job_id"] > 0 and p["run_attempt"] == 1, "single completed run attempt")
    hex_text(p["source_commit"], 40, "actual source commit")
    workflow = relative(p["workflow_path"])
    need(workflow.startswith(".github/workflows/") and workflow.endswith(".yml")
         and workflow in CI_SOURCE_PINS, "fixed reviewed workflow role")
    runner = next(name for name in CI_SOURCE_PINS if name != workflow)
    need(runner.startswith("tools/") and runner.endswith(".py"), "fixed reviewed CI wrapper role")
    for name, row in CI_SOURCE_PINS.items():
        relative(name)
        id_spec(row)
        need(name not in FROZEN and name != REVIEW_PATH, "distinct CI source roles")
    evidence_names = {"api-run.json", "api-jobs.json", "api-artifacts.json", "job.log",
                      "archive-manifest.json", "evidence.tar.gz.b64"}
    need(type(p["evidence_files"]) is dict and set(p["evidence_files"]) == evidence_names,
         "complete fixed raw evidence files")
    for row in p["evidence_files"].values():
        id_spec(row)
    id_spec(p["archive"])
    need(type(p["members"]) is dict and len(p["members"]) == 63, "exact original CI archive membership")
    ci_inputs = {**FROZEN, REVIEW_PATH: FROZEN_REVIEW, **CI_SOURCE_PINS}
    need(len(FROZEN) == 25 and len(ci_inputs) == 28, "twenty-five model and twenty-eight CI inputs")
    model_names = {"inputs/" + name for name in FROZEN} | set(MODEL_NAMES)
    expected_names = {"model/" + name for name in model_names}
    expected_names |= {"inputs/" + name for name in ci_inputs}
    expected_names |= {"driver.stdout", "driver.stderr", "invocation-start.json", "invocation-result.json", "report.json"}
    need(set(p["members"]) == expected_names, "exact sixty-three names; no extra source or executable")
    for name, row in p["members"].items():
        relative(name)
        need(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob", "mode"}
             and row["mode"] == 0o600, "exact ordinary archive mode")
        id_spec({key: row[key] for key in ("bytes", "sha256", "git_blob")})
    n = natural(p["ordinary_case_count"], MAX_CASES, "finite ordinary count")
    need(n > 0, "nonempty actual ordinary inventory")
    need(type(p["raw_trace_identity"]) is dict
         and set(p["raw_trace_identity"]) == {"bytes", "sha256"}, "complete raw trace identity")
    natural(p["raw_trace_identity"]["bytes"], MAX_TRACE, "raw trace byte bound")
    hex_text(p["raw_trace_identity"]["sha256"], 64, "raw trace SHA256")
    need(type(p["saved_statistics"]) is dict, "frozen actual full saved-statistics projection")
    return p, ci_inputs


def little_words(raw):
    need(len(raw) % 8 == 0, "whole snapshot words")
    return tuple(int.from_bytes(raw[pos:pos + 8], "little") for pos in range(0, len(raw), 8))


def words_bytes(values):
    return b"".join((value % WORD).to_bytes(8, "little") for value in values)


def numeric_expectation(export, payload, initial):
    """Direct signed integer arithmetic on saved words; no HIA evaluation."""
    need(export == FOLD_EXPORT, "the one fixed public slow-fold snapshot")
    if (len(payload), len(initial)) != (24, 16):
        return {"status": 1, "output": initial, "reads": [],
                "decision": "shape-refusal", "fold": False}
    global_bits, local_word, amount_bits = little_words(payload)
    global_signed = global_bits - WORD if global_bits >= SIGN else global_bits
    amount_signed = amount_bits - WORD if amount_bits >= SIGN else amount_bits
    local_low = local_word % (1 << 32)
    local_signed = local_low - (1 << 32) if local_low >= (1 << 31) else local_low
    total_bits = (global_signed + local_signed + amount_signed) % WORD
    return {"status": 0, "output": words_bytes((total_bits, 0)), "reads": [0, 8, 16],
            "decision": "negative-local" if local_signed < 0 else "nonnegative-local",
            "fold": True}



def pattern(length, salt):
    return bytes((salt + pos * 29 + (pos // 4)) % 256 for pos in range(length))


def guarded_bytes(payload, which):
    return pattern(32, 0x21 + which * 53) + payload + pattern(32, 0xC7 - which * 31)


def allocation_view(raw, extent, which):
    need(type(raw) is bytes and len(raw) == extent + 64, "complete guarded allocation")
    need(raw[:32] == pattern(32, 0x21 + which * 53)
         and raw[-32:] == pattern(32, 0xC7 - which * 31), "observed exact guard bytes")
    return {"allocation_bytes": len(raw), "allocation_hex": raw.hex(),
            "payload_span": [32, 32 + extent], "payload_hex": raw[32:32 + extent].hex(),
            "prefix_hex": raw[:32].hex(), "suffix_hex": raw[-32:].hex(), "identity": identity(raw)}


def access_expectation(payload, expected):
    events = hashlib.sha256()
    count = 0
    for off in expected["reads"]:
        need(0 <= off and off + 8 <= len(payload), "fixed read schedule stays in payload")
        for at in range(off, off + 8):
            events.update(("read:input:" + str(32 + at) + ":" + str(payload[at]) + "\n").encode("ascii"))
            count += 1
    stores = len(expected["output"]) if expected["status"] == 0 else 0
    for at in range(stores):
        events.update(("write:output:" + str(32 + at) + ":" + str(expected["output"][at]) + "\n").encode("ascii"))
    return {"access_event_sha256": events.hexdigest(),
            "buffer_byte_reads": {"input": count} if count else {},
            "buffer_byte_writes": {"output": stores} if stores else {},
            "written_positions": {"output": list(range(32, 32 + stores))} if stores else {}}


def expected_cases():
    """A bounded numeric input recipe; enumeration never calls the HIA source."""
    result, used = [], set()
    base = (0x0123456789ABCDEF, 0x80000000, 0xFEDCBA9876543210)

    def add(phase, name, values=None, *, payload=None, output_bytes=16, output=None):
        key = phase + ":" + name
        need(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        need((values is None) != (payload is None), "one input representation")
        data = words_bytes(values) if values is not None else payload
        need(type(data) is bytes and 0 <= len(data) <= 256
                and type(output_bytes) is int and 0 <= output_bytes <= 64,
                "fully allocated small payloads")
        before = pattern(output_bytes, 0xA9) if output is None else output
        need(type(before) is bytes and len(before) == output_bytes, "exact initial output bytes")
        result.append({"name": key, "phase": phase, "export": FOLD_EXPORT,
                       "payload": data, "output": before})

    baselines = (
        (0, 0, 0), (1, 0, 0), (MASK, 0, 1), (0, 0, MASK),
        (SIGN - 1, 0, 1), (SIGN, 0, MASK),
        (0, 0x7FFFFFFF, 0), (0, 0x80000000, 0), (0, 0xFFFFFFFF, 0),
        (MASK, 1, 0), (0, 0xFFFFFFFF, 1), (1, 0xFFFFFFFF, 0),
        (0, 0x100000000, 0), (0, 0xFFFFFFFF00000000, 0),
        (0, 0xFFFFFFFF80000000, 0), (SIGN, 0x7FFFFFFF, SIGN))
    for index, values in enumerate(baselines):
        add("baseline", str(index), values)

    for field in range(3):
        for bit in range(64):
            values = list(base)
            values[field] ^= 1 << bit
            add("all-field-bits", f"field-{field}-bit-{bit}", values)

    boundaries64 = (0, 1, 2, 0x7FFFFFFF, 0x80000000,
                    SIGN - 1, SIGN, MASK - 1, MASK)
    locals32 = (0, 1, 0x7FFFFFFE, 0x7FFFFFFF,
                0x80000000, 0x80000001, 0xFFFFFFFE, 0xFFFFFFFF)
    for global_word in boundaries64:
        for local_low in locals32:
            for amount in boundaries64:
                add("signed-and-wrap-boundaries", f"g-{global_word}-l-{local_low}-a-{amount}",
                    (global_word, local_low, amount))

    # Each single upper bit and both complete upper patterns are data only.
    # Their identical low32 values must have identical arithmetic meaning.
    upper32 = (0, 0xFFFFFFFF) + tuple(1 << bit for bit in range(32))
    for local_low in locals32:
        for high in upper32:
            add("ignored-upper32", f"low-{local_low}-high-{high}",
                (0x1020304050607080, (high << 32) | local_low, 0x8090A0B0C0D0E0F0))

    cancellation_globals = (0, 1, 0xFFFFFFFF, SIGN - 1, SIGN, MASK - 1, MASK)
    for local_low in locals32:
        local = local_low - (1 << 32) if local_low >= (1 << 31) else local_low
        for global_word in cancellation_globals:
            for delta in (-1, 0, 1):
                add("local-amount-cancellation", f"g-{global_word}-l-{local_low}-d-{delta}",
                    (global_word, local_low, (-local + delta) & MASK))
                add("complete-sum-cancellation", f"g-{global_word}-l-{local_low}-d-{delta}",
                    (global_word, local_low, (-global_word - local + delta) & MASK))

    state = 0xF01D8180C0FFEE17
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        return state
    for index in range(256):
        add("mixed-full-width", str(index), (random_word(), random_word(), random_word()))

    for octet in (0, 0xFF, 0x39):
        add("complete-output", str(octet), base, output=bytes([octet]) * 16)

    for size in tuple(range(33)) + (64, 256):
        if size != 24:
            add("shape-input", str(size), payload=pattern(size, 0x62))
    for size in tuple(range(25)) + (32, 64):
        if size != 16:
            add("shape-output", str(size), base, output_bytes=size)
    for in_size, out_size in ((0, 0), (23, 0), (0, 17), (25, 15)):
        add("shape-both", f"{in_size}-{out_size}",
            payload=pattern(in_size, 0x71), output_bytes=out_size)
    for local_low in (0x7FFFFFFF, 0x80000000):
        for out_size in (0, 15, 17):
            add("shape-before-local-content", f"local-{local_low}-out-{out_size}",
                (MASK, 0xFFFFFFFF00000000 | local_low, MASK), output_bytes=out_size)
    return result


def case_plan(case):
    expected = numeric_expectation(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"], "expected_read_word_offsets": expected["reads"],
            "fold_used": expected["fold"]}


RECEIPT_KEYS = {
    "steps", "step_limit", "maximum_call_depth", "call_depth_limit",
    "function_entries", "block_entries", "operation_counts", "branch_counts",
    "buffer_byte_reads", "buffer_byte_writes", "written_positions",
    "loans_created", "loans_ended", "access_event_sha256",
}
SOURCE_FUNCTIONS = {FOLD_EXPORT, "data_rlimit_read_word", "data_rlimit_write_word"}
SOURCE_OPERATIONS = {
    "buffer.len", "buffer.load", "buffer.store", "const", "compare.eq", "compare.lt",
    "compare.ge", "bool.and", "call", "int.cast", "int.add.wrap", "int.sub.wrap",
    "int.mul.wrap", "int.shr.checked", "int.shl.checked", "bit.or",
}



def positive_counter(value, label):
    need(type(value) is dict and all(type(k) is str for k in value), label + " map")
    for count in value.values():
        natural(count, 2000000, label + " count")
        need(count > 0, label + " positive canonical count")
    return value


def saved_receipt(receipt, export, payload, initial, expected, alias=False):
    # Fixed-source algebra on saved counts, not instruction dispatch, a parser
    # or a new HIA interpreter. The result comes from signed integer addition.
    need(type(receipt) is dict and set(receipt) == RECEIPT_KEYS, "complete original receipt fields")
    need(receipt["step_limit"] == 2000000 and receipt["call_depth_limit"] == 32,
         "original step/depth limits")
    natural(receipt["steps"], 2000000, "saved original step count")
    natural(receipt["maximum_call_depth"], 32, "saved maximum call depth")
    need(type(receipt["loans_created"]) is int and receipt["loans_created"] == 0
         and type(receipt["loans_ended"]) is int and receipt["loans_ended"] == 0, "no loan operations")
    fn = positive_counter(receipt["function_entries"], "function entries")
    blocks = positive_counter(receipt["block_entries"], "block entries")
    ops = positive_counter(receipt["operation_counts"], "operation counts")
    branches = positive_counter(receipt["branch_counts"], "branch counts")
    need(set(fn) <= SOURCE_FUNCTIONS and set(ops) <= SOURCE_OPERATIONS,
         "saved roles belong to the fixed three-function ordinary source")
    for name in blocks:
        need("." in name and name.split(".", 1)[0] in fn, "saved block has an entered fixed function")
    for name in branches:
        need(name.endswith((":true", ":false")) and name.rsplit(":", 1)[0] in blocks,
             "saved branch has a visited block")
    for block, count in blocks.items():
        need(branches.get(block + ":true", 0) + branches.get(block + ":false", 0) <= count,
             "saved branch counts cannot exceed block entries")
    need(receipt["steps"] == sum(fn.values()) + 2 * sum(blocks.values()) + sum(ops.values()),
         "unchanged core tick bookkeeping: function + block + body + terminator")
    need(ops.get("call", 0) == sum(fn.values()) - (0 if alias else 1),
         "closed direct-call count versus function entries")
    if alias:
        need(receipt["steps"] == 0 and receipt["maximum_call_depth"] == 0
             and fn == blocks == ops == branches == {}, "pre-entry alias performed no HIA steps")
        for field in ("buffer_byte_reads", "buffer_byte_writes", "written_positions"):
            need(receipt[field] == {}, "pre-entry alias performed no byte access")
        need(receipt["access_event_sha256"] == hashlib.sha256(b"").hexdigest(), "empty alias access journal")
        return
    need(export == FOLD_EXPORT, "the one original public entry")
    observed_access = access_expectation(payload, expected)
    for key, value in observed_access.items():
        need(receipt[key] == value, "whole original ordered access projection: " + key)
    need(ops.get("buffer.load", 0) == sum(observed_access["buffer_byte_reads"].values())
         and ops.get("buffer.store", 0) == sum(observed_access["buffer_byte_writes"].values()),
         "byte operations equal saved read/write events")
    wanted_functions = {FOLD_EXPORT: 1}
    wanted_blocks = {FOLD_EXPORT + ".shape": 1}
    wanted_branches = {}
    status = expected["status"]
    if status == 1:
        need(expected["fold"] is False, "no private fold on shape refusal")
        wanted_blocks[FOLD_EXPORT + ".refused"] = 1
        wanted_branches[FOLD_EXPORT + ".shape:false"] = 1
        wanted_ops = {"buffer.len": 2, "const": 3, "compare.eq": 2, "bool.and": 1}
        depth, steps = 1, 13
    else:
        need(status == 0 and expected["fold"] is True, "fixed admitted-shape success")
        local_low = little_words(payload)[1] % (1 << 32)
        negative = local_low >= (1 << 31)
        need(expected["decision"] == ("negative-local" if negative else "nonnegative-local"),
             "the sign path depends only on the low32 local count")
        wanted_functions.update({"data_rlimit_read_word": 3, "data_rlimit_write_word": 2})
        wanted_blocks.update({
            FOLD_EXPORT + ".capture": 1,
            FOLD_EXPORT + (".negative" if negative else ".nonnegative"): 1,
            FOLD_EXPORT + ".fold": 1})
        wanted_branches.update({
            FOLD_EXPORT + ".shape:true": 1,
            FOLD_EXPORT + (".capture:true" if negative else ".capture:false"): 1})
        # Independently counted fixed-source body operations: each of the three
        # word readers contributes 100, each of the two writers contributes 92,
        # and the public nonnegative path contributes 25. Sign extension adds
        # one constant and one wrapping subtraction, not another memory access.
        wanted_ops = {
            "const": 145 + int(negative), "buffer.len": 2, "compare.eq": 2,
            "bool.and": 1, "call": 5, "int.cast": 82, "compare.ge": 1,
            "int.add.wrap": 82, "compare.lt": 45, "int.mul.wrap": 40,
            "buffer.load": 24, "int.shl.checked": 24, "bit.or": 24,
            "int.shr.checked": 16, "buffer.store": 16}
        if negative:
            wanted_ops["int.sub.wrap"] = 1
        depth, steps = 2, 713 + 2 * int(negative)
    for helper in ("data_rlimit_read_word", "data_rlimit_write_word"):
        calls = wanted_functions.get(helper, 0)
        if calls:
            for suffix, times in (("start", 1), ("loop", 9), ("byte", 8), ("done", 1)):
                wanted_blocks[helper + "." + suffix] = calls * times
            wanted_branches[helper + ".loop:true"] = calls * 8
            wanted_branches[helper + ".loop:false"] = calls
    need(fn == wanted_functions and blocks == wanted_blocks and branches == wanted_branches
         and ops == wanted_ops and receipt["steps"] == steps
         and receipt["maximum_call_depth"] == depth,
         "complete fixed public/helper,operation,loop,branch and depth observations")



def ordinary_row(row, case, index):
    expected = numeric_expectation(case["export"], case["payload"], case["output"])
    payload, initial = case["payload"], case["output"]
    before = (guarded_bytes(payload, 0), guarded_bytes(initial, 1))
    after = (before[0], guarded_bytes(expected["output"], 1))
    need(row["kind"] == "ordinary" and row["index"] == index
         and row["name"] == case["name"] and row["phase"] == case["phase"]
         and row["export"] == case["export"] and row["status"] == "PASS", "saved ordinary identity")
    need(type(row["function_status"]) is int and row["function_status"] == expected["status"],
         "independent component status")
    need(row["before"] == [allocation_view(before[0], len(payload), 0),
                           allocation_view(before[1], len(initial), 1)]
         and row["after"] == [allocation_view(after[0], len(payload), 0),
                              allocation_view(after[1], len(initial), 1)], "whole saved guarded allocations")
    need(row["expected_output_hex"] == expected["output"].hex()
         and row["expected_read_word_offsets"] == expected["reads"]
         and row["oracle_decision"] == expected["decision"]
         and row["fold_used"] is expected["fold"], "saved original prediction agrees with independent math")
    need(row["readonly_input_unchanged"] is True and row["all_actual_guards_retained"] is True
         and row["separate_python_allocations"] is True, "saved declared ordinary-root scope")
    compared = len(before[0]) + len(before[1])
    need(row["complete_postcall_allocation_bytes_compared"] == compared, "complete saved byte count")
    saved_receipt(row["source_model_receipt"], case["export"], payload, initial, expected)
    return expected, compared


def alias_row(row, offset, index):
    export = EXPORTS[offset // 3]
    variant = ("same-start", "one-byte-tail", "one-byte-head")[offset % 3]
    name = "fold:" + variant
    input_bytes, output_bytes = 24, 16
    output_at = {"same-start": 64, "one-byte-tail": 64 + input_bytes - 1,
                 "one-byte-head": 64 - output_bytes + 1}[variant]
    before = pattern(256, 0xB7)
    need(row["kind"] == "preentry-alias" and row["index"] == index
         and row["name"] == name and row["export"] == export
         and row["variant"] == variant and row["status"] == "PREENTRY_CONTRACT_REFUSAL",
         "fixed three alias records")
    need(row["allocation_bytes"] == 256 and row["before_hex"] == before.hex()
         and row["after_hex"] == before.hex()
         and row["source_entries"] == row["source_returns"] == 0, "complete alias allocation unchanged")
    need(row["views"] == [
        {"label": "input", "span": [64, 64 + input_bytes], "mutable": False},
        {"label": "output", "span": [output_at, output_at + output_bytes], "mutable": True}],
        "original complete alias-root geometry")
    saved_receipt(row["source_model_receipt"], export, b"", b"", None, alias=True)
    return export, variant, name


def expected_ledger(cases):
    rows = []
    for index, case in enumerate(cases):
        status = numeric_expectation(case["export"], case["payload"], case["output"])["status"]
        rows.extend((
            {"event": "model_call_started", "index": index, "name": case["name"],
             "export": case["export"], "kind": "ordinary"},
            {"event": "model_call_returned", "index": index, "name": case["name"], "status": status},
        ))
    for export_index, export in enumerate(EXPORTS):
        for variant_index, variant in enumerate(("same-start", "one-byte-tail", "one-byte-head")):
            index = len(cases) + 3 * export_index + variant_index
            name = "fold:" + variant
            rows.extend((
                {"event": "model_call_started", "index": index, "name": name,
                 "export": export, "kind": "preentry-alias"},
                {"event": "preentry_contract_refusal", "index": index, "name": name},
            ))
    return b"".join(line(row) for row in rows)



def decode_transport(raw):
    need(raw.endswith(b"\n") and b"\n" not in raw[:-1] and b"\r" not in raw,
         "one canonical base64 line and final LF")
    data = base64.b64decode(raw[:-1], validate=True)
    need(base64.b64encode(data) + b"\n" == raw, "canonical complete base64 roundtrip")
    return data


def recover_log_files(raw_log):
    headers, fragments = {}, {}
    allowed = {"evidence.tar.gz", "archive-manifest.json", "run/report.json", "run/model/report.json"}
    for saved_line in raw_log.decode("utf-8-sig").splitlines():
        timestamp, separator, text = saved_line.partition(" ")
        if not separator or not timestamp.endswith("Z") or "T" not in timestamp:
            continue
        if text.startswith(FILE_MARK):
            row = exact_json(text[len(FILE_MARK):].encode("utf-8"))
            need(set(row) == {"name", "bytes", "sha256", "git_blob", "encoding", "part_chars", "parts"},
                 "complete file export header")
            name = row["name"]
            need(name in allowed and name not in headers, "unique expected exported file")
            need(row["encoding"] == "base64" and row["part_chars"] == 4096, "fixed export encoding")
            id_spec({key: row[key] for key in ("bytes", "sha256", "git_blob")})
            natural(row["parts"], 65536, "bounded export parts")
            need(row["parts"] > 0, "nonempty required export")
            headers[name], fragments[name] = row, []
        elif text.startswith(PART_MARK):
            row = exact_json(text[len(PART_MARK):].encode("utf-8"))
            need(set(row) == {"name", "index", "parts", "base64"}, "complete file export part")
            name = row["name"]
            need(name in headers and row["parts"] == headers[name]["parts"]
                 and type(row["index"]) is int and row["index"] == len(fragments[name]),
                 "ordered unique complete export parts")
            need(type(row["base64"]) is str and 0 < len(row["base64"]) <= 4096, "part length")
            if row["index"] + 1 < row["parts"]:
                need(len(row["base64"]) == 4096, "full nonfinal part")
            fragments[name].append(row["base64"])
    need(set(headers) == allowed, "all four original exports are present")
    result = {}
    for name in sorted(allowed):
        header = headers[name]
        need(len(fragments[name]) == header["parts"], "complete part count")
        encoded = "".join(fragments[name]).encode("ascii")
        value = base64.b64decode(encoded, validate=True)
        need(base64.b64encode(value) == encoded, "whole canonical exported bytes")
        need(identity(value) == {key: header[key] for key in ("bytes", "sha256", "git_blob")},
             "complete original exported file identity")
        result[name] = value
    return result, headers


def unpack_archive(packed, expected_members):
    # A fixed gzip/USTAR data reader; no filesystem extraction or source parser.
    need(len(packed) >= 18 and packed[:4] == b"\x1f\x8b\x08\x00"
         and packed[4:8] == b"\0\0\0\0", "one ordinary mtime-zero gzip member")
    reader = zlib.decompressobj(31)
    raw = reader.decompress(packed, MAX_TAR + 1)
    need(len(raw) <= MAX_TAR and not reader.unconsumed_tail, "bounded complete gzip data")
    raw += reader.flush()
    need(len(raw) <= MAX_TAR and reader.eof and not reader.unused_data, "complete CRC/ISIZE and no gzip suffix")
    need(len(raw) % 512 == 0, "whole USTAR blocks")
    members, offset = {}, 0
    def field(header, start, size):
        raw_field = header[start:start + size]
        head, separator, tail = raw_field.partition(b"\0")
        if separator:
            need(not any(tail), "canonical NUL-padded tar field")
        return head
    def octal(header, start, size):
        value = header[start:start + size].strip(b" \0")
        need(bool(value) and all(48 <= c <= 55 for c in value), "ordinary tar octal field")
        return int(value, 8)
    while offset < len(raw):
        header = raw[offset:offset + 512]
        if not any(header):
            need(len(raw) - offset >= 1024 and not any(raw[offset:]), "complete tar zero trailer")
            break
        need(len(members) < 63 and header[257:263] == b"ustar\0"
             and header[263:265] == b"00" and header[156:157] in (b"0", b"\0"),
             "only the sixty-three expected USTAR regular members")
        name = field(header, 0, 100)
        prefix = field(header, 345, 155)
        path = (prefix + b"/" + name if prefix else name).decode("utf-8")
        relative(path)
        need(path in expected_members and path not in members, "unique expected tar name")
        size = octal(header, 124, 12)
        mode = octal(header, 100, 8)
        need(mode == expected_members[path]["mode"] == 0o600
             and octal(header, 108, 8) == octal(header, 116, 8) == octal(header, 136, 12) == 0,
             "original mode600 and zero uid/gid/mtime")
        need(octal(header, 148, 8) == sum(header[:148]) + 8 * 32 + sum(header[156:]), "USTAR header checksum")
        need(not field(header, 157, 100) and not field(header, 265, 32)
             and not field(header, 297, 32), "no link or user/group name")
        need(size <= MAX_EVIDENCE_FILE and offset + 512 + size <= len(raw), "bounded full member bytes")
        content = raw[offset + 512:offset + 512 + size]
        need(identity(content) == {key: expected_members[path][key]
                                  for key in ("bytes", "sha256", "git_blob")}, "whole original member identity")
        padding = (-size) % 512
        need(not any(raw[offset + 512 + size:offset + 512 + size + padding]), "zero member padding")
        members[path] = content
        offset += 512 + size + padding
    need(offset < len(raw) and set(members) == set(expected_members), "complete exact archive membership")
    return members, {"gzip": identity(packed), "uncompressed_tar_bytes": len(raw),
                     "regular_members": len(members), "regular_member_bytes": sum(map(len, members.values())),
                     "all_regular_payloads_hashed": True, "gzip_crc_and_isize_checked": True}


def official_success(pins, data):
    run = exact_json(data["api-run.json"])
    jobs = exact_json(data["api-jobs.json"])
    artifacts = exact_json(data["api-artifacts.json"])
    need(run["id"] == pins["run_id"] and run["head_sha"] == pins["source_commit"]
         and run["head_branch"] == BRANCH and run["event"] == "push" and run["run_attempt"] == 1
         and run["path"] == pins["workflow_path"] and run["repository"]["full_name"] == REPOSITORY
         and run["status"] == "completed" and run["conclusion"] == "success", "exact completed successful official run")
    need(jobs["total_count"] == 1 and len(jobs["jobs"]) == 1, "complete single-job response")
    job = jobs["jobs"][0]
    need(job["id"] == pins["job_id"] and job["run_id"] == pins["run_id"]
         and job["head_sha"] == pins["source_commit"]
         and job["status"] == "completed" and job["conclusion"] == "success", "exact successful original job")
    need(type(job["steps"]) is list and len(job["steps"]) > 0
         and all(step["status"] == "completed" and step["conclusion"] == "success" for step in job["steps"]),
         "every original job step completed successfully")
    need(artifacts["total_count"] == 1 and len(artifacts["artifacts"]) == 1,
         "complete single-artifact official response")
    artifact = artifacts["artifacts"][0]
    need(artifact["workflow_run"]["id"] == pins["run_id"]
         and artifact["workflow_run"]["head_sha"] == pins["source_commit"]
         and artifact["workflow_run"]["head_branch"] == BRANCH
         and artifact["name"] == "linux-percpu-counter-fold-source-model-ci", "original artifact belongs to exact run")
    natural(artifact["id"], (1 << 53) - 1, "artifact id")
    natural(artifact["size_in_bytes"], 512 * 1024 * 1024, "official outer ZIP size")
    need(type(artifact["digest"]) is str and artifact["digest"].startswith("sha256:"), "official outer ZIP digest")
    hex_text(artifact["digest"][7:], 64, "official outer ZIP SHA256")
    return {"run_id": run["id"], "job_id": job["id"], "source_commit": run["head_sha"],
            "step_count": len(job["steps"]), "all_steps_success": True,
            "outer_artifact_id": artifact["id"], "outer_zip_official_bytes": artifact["size_in_bytes"],
            "outer_zip_official_sha256": artifact["digest"][7:],
            "outer_zip_downloaded_or_independently_hashed_by_reviewer": False}


def verify_model_report(report, members, pins):
    need(report["schema"] == "heptakernel.linux-percpu-counter-fold-source-model.v1"
         and report["status"] == "SOURCE_MODEL_NUMERIC_PASS", "original positive model report")
    n = pins["ordinary_case_count"]
    need(report["ordinary_case_count"] == n and report["actual_invocations"] == {
        "attempts": n + 3, "returns": n, "source_entries": n, "preentry_refusals": 3},
        "actual ordinary returns and pre-entry refusals remain distinct")
    need(report["source"] == FROZEN[SUBJECT_PATH] and report["source_input_count"] == 25
         and report["source_inputs"] == FROZEN, "complete fixed original model source set")
    core = report["original_source_model"]
    need(core == {"path": CORE_PATH, **FROZEN[CORE_PATH],
                  "loaded_from_same_verified_raw_bytes": True, "cached_project_code_loaded": False,
                  "modified": False, "step_limit": 2000000, "call_depth_limit": 32},
         "unchanged original source model identity and limits")
    structure = report["source_structure_from_original_parser"]
    for key, count in {"functions": 3, "blocks": 14, "statements": 69,
                       "internal_call_sites": 5, "imports": 0}.items():
        need(structure[key] == count, "saved original parser observation, without rerunning parser")
    need(report["source_parser_calls"] == 1 and report["private_export_calls"] == 0,
         "historical one parser and no private export calls")
    for key in ("source_model_access_event_replaced", "source_model_subclassed",
                "source_model_profile_hook_used", "original_source_or_limits_changed",
                "runtime_activation", "genuine_accounting_observed",
                 "live_CPU_or_lock_authority_authenticated", "live_SMP_or_atomicity_qualified",
                 "actual_percpu_or_vm_committed_as_publication"):
        need(report[key] is False, "original unmodified numeric-only boundary: " + key)
    for key in ("complete_input_and_output_byte_transcript", "preentry_alias_refusals_are_not_HIA_returns",
                "complete_input_readback", "complete_artifact_readback"):
        need(report[key] is True, "original complete-data observation: " + key)
    for key in ("compiler_invocations", "linker_invocations", "native_subject_entries",
                "native_libraries_loaded", "native_prelink_entries", "provider_entries", "guest_entries"):
        need(type(report[key]) is int and report[key] == 0, "original zero execution boundary: " + key)
    need(report["full_linux_acceptance"] == "HOLD"
         and report["complete_original_receipts_saved"] == n + 3
         and report["raw_trace_identity"] == pins["raw_trace_identity"],
         "finite source-model qualification boundary")
    expected_inventory = {}
    for name, raw in members.items():
        if name.startswith("model/") and name != "model/report.json":
            expected_inventory[name[6:]] = {**identity(raw), "mode": pins["members"][name]["mode"]}
    need(len(expected_inventory) == 29 and report["artifact_inventory"] == expected_inventory,
         "all twenty-nine original model artifacts and modes")
    for member, report_key in (("case-inventory.json", "finite_expected_inventory"),
                               ("trace-record-index.json", "trace_row_index")):
        need(identity(members["model/" + member]) == report[report_key], "whole raw model plan/index identity")
    need(identity(members["model/attempt-ledger.jsonl"]) == report["attempt_ledger_readback"]["identity"],
         "whole original ledger identity")
    return n


def verify_ci_report(ci, model, members, pins, ci_sources):
    need(ci["schema"] == "heptakernel.linux-percpu-counter-fold-source-model-ci.v1"
         and ci["status"] == "PASS", "positive original CI wrapper receipt")
    need(ci["repository"] == REPOSITORY and ci["source_commit"] == pins["source_commit"]
         and ci["source_ref"] == "refs/heads/" + BRANCH, "original CI source relation")
    need(ci["source_input_count"] == 28 and ci["inputs"] == ci_sources, "all twenty-eight CI input identities")
    for name, wanted in ci_sources.items():
        need(identity(members["inputs/" + name]) == wanted, "CI source snapshot identity: " + name)
    for name, wanted in FROZEN.items():
        need(identity(members["model/inputs/" + name]) == wanted
             and members["model/inputs/" + name] == members["inputs/" + name],
             "model and CI source snapshots are the same original bytes")
    need(ci["model_driver_spawn_attempts"] == ci["model_driver_process_starts"] == 1,
         "exact one original driver spawn")
    for key in ("author_process_starts", "compiler_processes", "linker_processes", "native_subject_entries",
                "provider_entries", "library_loads", "native_prelink_entries", "guest_entries"):
        need(type(ci[key]) is int and ci[key] == 0, "no broadened CI execution: " + key)
    for key in ("runtime_activation", "new_HIA_interpreter_or_validator",
                "independent_saved_data_qualification_performed_by_wrapper",
                "independent_numeric_oracle_or_HIA_rerun_in_CI_wrapper"):
        need(ci[key] is False, "wrapper does not grant independent semantic qualification")
    for key in ("all_source_and_model_artifact_bytes_reread", "original_streams_reread",
                "original_invocation_receipts_reread", "original_model_report_not_reserialized",
                "driver_reported_full_trace_readback"):
        need(ci[key] is True, "original wrapper full-byte observation")
    need(ci["full_linux_acceptance"] == "HOLD"
         and ci["ordinary_case_count"] == model["ordinary_case_count"]
         and ci["actual_invocations"] == model["actual_invocations"], "CI forwards exact original model counts")
    need(ci["original_model_source_input_count"] == 25 and ci["original_model_regular_files"] == 30
         and ci["original_model_report"] == identity(members["model/report.json"]), "original model report binding")
    model_inventory = {name[6:]: {**identity(raw), "mode": pins["members"][name]["mode"]}
                       for name, raw in members.items() if name.startswith("model/")}
    need(ci["original_model_artifacts"] == model_inventory and len(model_inventory) == 30,
         "complete original thirty-file model custody")
    all_other = {name: {**identity(raw), "mode": pins["members"][name]["mode"]}
                 for name, raw in members.items() if name != "report.json"}
    need(ci["artifacts_excluding_ci_report"] == all_other and len(all_other) == 62,
         "all sixty-two original CI artifacts excluding its report")
    for member, key in (("driver.stdout", "stdout"), ("driver.stderr", "stderr"),
                        ("invocation-start.json", "invocation_start"),
                        ("invocation-result.json", "invocation_result")):
        need(ci[key] == identity(members[member]), "original command or invocation identity")
    need(members["driver.stderr"] == b"", "original successful driver stderr is empty")
    start = exact_json(members["invocation-start.json"])
    result = exact_json(members["invocation-result.json"])
    need(start["schema"] == "heptakernel.percpu-counter-fold-model-invocation-start.v1"
         and start["driver"] == FROZEN[DRIVER_PATH] and start["process_start_not_yet_observed"] is True,
         "actual pre-spawn observation is not falsely promoted")
    need(result["schema"] == "heptakernel.percpu-counter-fold-model-invocation-result.v1"
         and result["spawn_attempts"] == result["process_starts"] == 1
         and result["exit_code"] == 0 and result["cleanup_errors"] == []
         and "error" not in result, "completed exact original child")
    command = start["command"]
    need(command == result["command"], "same declared original command")
    need(ci["command"] == {**command, "exit_code": result["exit_code"],
                           "elapsed_seconds": result["elapsed_seconds"]}, "completed wrapper command observation")
    argv = command["argv"]
    need(type(argv) is list and len(argv) == 9 and all(type(value) is str for value in argv)
         and argv[1:4] == ["-I", "-S", "-B"] and argv[5] == "--root" and argv[7] == "--output",
         "one exact Python source-model CLI shape")
    root = command["cwd"]
    need(type(root) is str and root.startswith("/") and argv[4] == root + "/" + DRIVER_PATH
         and argv[6] == root
         and argv[8] == root + "/build/linux-percpu-counter-fold-source-model-ci/run/model",
         "fixed original driver and output roles, not caller-selected executable")
    need(command["environment"] == {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
         and command["timeout_seconds"] == 2400, "original bounded empty-PATH child environment")
    for key, name in (("stdout", "driver.stdout"), ("stderr", "driver.stderr")):
        need(result[key] == identity(members[name]), "original result stream identity")
    stdout = members["driver.stdout"].decode("ascii").splitlines()
    need(len(stdout) == model["ordinary_case_count"] // 50 + 1, "complete original progress and final lines")
    for number, row in enumerate(stdout[:-1], 1):
        completed = 50 * number
        need(exact_json(row.encode("ascii")) == {
            "event": "percpu-counter-fold-source-progress", "completed_ordinary_returns": completed,
            "observed_source_entries": completed, "recorded_rows": completed},
            "real cumulative original progress only")
    final = exact_json(stdout[-1].encode("ascii"))
    need(final == {"status": model["status"], "report": argv[8] + "/report.json",
                   "report_identity": identity(members["model/report.json"]),
                   "actual_invocations": model["actual_invocations"]},
         "final original driver stdout belongs to the complete model report")
    return {"driver_starts": 1, "driver_exit_code": 0,
            "original_model_ordinary_returns": model["ordinary_case_count"],
            "original_preentry_alias_refusals": 3, "all_63_original_members_bound": True}



def inspect_saved_trace(members, model, pins, cases, checked_stream):
    inventory_raw = members["model/case-inventory.json"]
    inventory = exact_json(inventory_raw)
    n = len(cases)
    need(n == pins["ordinary_case_count"] and 0 < n <= MAX_CASES,
         "exact future bound count versus mechanically retained pure fixture enumeration")
    public_cases = [case_plan(case) for case in cases]
    expected_inventory = {"schema": "heptakernel.linux-percpu-counter-fold-source-inputs.v1",
                          "ordinary_case_count": n, "preentry_alias_attempts": 3,
                          "cases": public_cases, "subject_execution_during_enumeration": 0}
    need(inventory == expected_inventory and inventory_raw == pretty(expected_inventory),
         "entire saved fixture inventory equals the original pure arithmetic input recipe")
    index = exact_json(members["model/trace-record-index.json"])
    need(type(index) is dict and set(index) == {"schema", "rows"}
         and index["schema"] == "heptakernel.complete-trace-row-identities.v1"
         and type(index["rows"]) is list and len(index["rows"]) == n + 3,
         "complete original per-row index")
    for row_id in index["rows"]:
        id_spec(row_id)
        need(0 < row_id["bytes"] <= MAX_LINE, "bounded saved row identity")
    compressed = members["model/cases.jsonl.gz"]
    need(compressed[:4] == b"\x1f\x8b\x08\x00" and compressed[4:8] == b"\0\0\0\0",
         "original single mtime-zero trace gzip")
    decoder = zlib.decompressobj(31)
    plain = decoder.decompress(compressed, MAX_TRACE + 1)
    need(len(plain) <= MAX_TRACE and not decoder.unconsumed_tail, "bounded raw trace")
    plain += decoder.flush()
    need(len(plain) <= MAX_TRACE and decoder.eof and not decoder.unused_data, "complete trace gzip CRC and ISIZE")
    need({"bytes": len(plain), "sha256": hashlib.sha256(plain).hexdigest()} == pins["raw_trace_identity"],
         "entire decompressed original trace bytes")
    stats, phases, decisions, statuses = Counter(), Counter(), Counter(), Counter()
    checked_digest, checked_bytes, checked_rows = hashlib.sha256(), 0, 0
    with io.BytesIO(plain) as stream:
        for index_number in range(n + 3):
            raw = stream.readline(MAX_LINE + 1)
            need(raw and raw.endswith(b"\n") and len(raw) <= MAX_LINE,
                 "bounded complete original JSONL record")
            need(identity(raw) == index["rows"][index_number], "complete original row identity")
            row = exact_json(raw)
            if index_number < n:
                case = cases[index_number]
                expected, compared = ordinary_row(row, case, index_number)
                receipt = row["source_model_receipt"]
                stats["ordinary_rows"] += 1
                stats["complete_postcall_allocation_bytes_compared"] += compared
                stats["steps"] += receipt["steps"]
                stats["fold_calls"] += int(expected["fold"])
                stats["maximum_steps"] = max(stats["maximum_steps"], receipt["steps"])
                stats["maximum_depth"] = max(stats["maximum_depth"], receipt["maximum_call_depth"])
                phases[case["phase"]] += 1
                decisions[expected["decision"]] += 1
                statuses[str(expected["status"])] += 1
                checked = {"index": index_number, "kind": "ordinary", "name": case["name"],
                           "original_row": identity(raw), "status": "SAVED_DATA_CHECK_PASS",
                           "expected_component_status": expected["status"],
                           "expected_output": identity(expected["output"]),
                           "expected_access": access_expectation(case["payload"], expected),
                           "complete_guarded_allocation_bytes_compared": compared,
                           "new_HIA_entries": 0}
            else:
                export, variant, name = alias_row(row, index_number - n, index_number)
                stats["alias_rows"] += 1
                stats["alias_allocation_bytes_compared"] += 256
                checked = {"index": index_number, "kind": "preentry-alias", "name": name,
                           "original_row": identity(raw), "status": "SAVED_PREENTRY_REFUSAL_CHECK_PASS",
                           "complete_allocation_bytes_compared": 256, "new_HIA_entries": 0}
            checked_raw = line(checked)
            need(checked_stream.write(checked_raw) == len(checked_raw), "whole new saved-data check row")
            checked_digest.update(checked_raw)
            checked_bytes += len(checked_raw)
            checked_rows += 1
            if checked_rows % 100 == 0:
                checked_stream.flush()
                print(json.dumps({"event": "saved-percpu-counter-fold-records-reviewed",
                                  "completed_saved_records": checked_rows, "new_HIA_entries": 0},
                                 sort_keys=True), flush=True)
        need(stream.read(1) == b"", "no omitted or extra original trace records")
    observed_summary = {
        "rows": n + 3, "uncompressed_bytes": len(plain),
        "sha256": hashlib.sha256(plain).hexdigest(),
        "counters": dict(sorted(stats.items())), "phases": dict(sorted(phases.items())),
        "decisions": dict(sorted(decisions.items())), "statuses": dict(sorted(statuses.items())),
        "all_original_row_bytes_reread": True, "all_roots_oracle_and_receipts_rechecked": True,
        "HIA_calls_during_readback": 0}
    need(observed_summary == model["saved_trace_readback"]
         and observed_summary == pins["saved_statistics"],
         "independently aggregated complete saved-trace statistics equal original report and actual pins")
    ledger_raw = expected_ledger(cases)
    need(members["model/attempt-ledger.jsonl"] == ledger_raw,
         "whole ordered start/return/pre-entry-refusal ledger bytes")
    ledger = {"events": 2 * (n + 3), "identity": identity(ledger_raw), "complete_raw_equality": True}
    need(model["attempt_ledger_readback"] == ledger, "independent exact attempt ledger projection")
    return {"ordinary_records": n, "preentry_alias_records": 3,
            "all_saved_records": n + 3, "original_summary_recomputed": observed_summary,
            "original_attempt_ledger_recomputed": ledger,
            "checked_record_output": {"bytes": checked_bytes, "sha256": checked_digest.hexdigest(),
                                      "rows": checked_rows},
            "new_HIA_entries": 0}


def validate_final_log_summary(raw, members, packed):
    candidates = []
    for saved_line in raw.decode("utf-8-sig").splitlines():
        stamp, separator, value = saved_line.partition(" ")
        if not separator or not stamp.endswith("Z") or not value.startswith("{"):
            continue
        try:
            row = exact_json(value.encode("utf-8"))
        except (ValueError, UnicodeError):
            continue
        if type(row) is dict and {"archive", "report", "original_member_count"} <= set(row):
            candidates.append(row)
    need(len(candidates) == 1, "one complete final parent summary")
    expected = {"status": "PASS", "report": identity(members["report.json"]),
                "archive": identity(packed), "original_member_count": 63,
                "model_driver_process_starts": 1,
                "original_model_report": identity(members["model/report.json"]),
                "native_subject_entries": 0}
    need(candidates[0] == expected, "final parent summary agrees with complete original bytes")
    return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True,
                        help="exact checkout containing the frozen source bytes and this reviewer")
    parser.add_argument("--evidence", type=Path, required=True,
                        help="six complete pinned raw API/log/archive evidence files, read only")
    parser.add_argument("--output", type=Path, required=True, help="fresh saved-data review output")
    args = parser.parse_args()
    try:
        pins, ci_sources = actual_pins()
    except BaseException as error:
        # The source-only version always stops here. No file is read or written
        # and no fixture arithmetic or archived data is processed in this branch.
        try:
            print(json.dumps({"status": "HOLD_UNBOUND_ACTUAL_EVIDENCE",
                              "error_type": type(error).__name__, "error": str(error),
                              "new_HIA_entries": 0, "files_written": 0}, sort_keys=True),
                  file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 2
    retained, output_owned, report_path = [], False, None
    output = args.output.absolute()
    completed = None
    try:
        need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
             and not sys.flags.optimize and __debug__, "invoke the saved-data reviewer with Python -I -S -B")
        root = args.root.resolve(strict=True)
        evidence_root = args.evidence.resolve(strict=True)
        need(root.is_dir() and evidence_root.is_dir() and not args.root.is_symlink()
             and not args.evidence.is_symlink(), "existing source and evidence directories")
        need(not output.exists() and not output.is_symlink()
             and output != root and output != evidence_root
             and not root.is_relative_to(output) and not evidence_root.is_relative_to(output),
             "new output cannot replace or contain either original input tree")
        own = Path(__file__).resolve(strict=True)
        need((root / OWN_PATH).resolve(strict=True) == own, "executing exact reviewer source path")
        own_raw = read_regular(own, 131072)
        retained.append((own, own_raw, stat.S_IMODE(own.stat().st_mode)))
        source_raw = {}
        for name, spec in sorted(ci_sources.items()):
            source_raw[name] = bound_file(root, name, spec, retained)
        need(len(source_raw) == 28, "complete original CI source closure")
        review = exact_json(source_raw[REVIEW_PATH])
        need(review["schema"] == "heptakernel.linux-percpu-counter-fold-campaign-independent-review.v1"
             and review["status"] == "STATIC_SOURCE_REVIEW_PASS" and review["blocking_findings"] == [],
             "fixed complete source review")
        need({key: review["candidate"][key] for key in ("bytes", "sha256", "git_blob")}
             == FROZEN[DRIVER_PATH], "source review covers exact original model driver")
        data = {name: bound_file(evidence_root, name, spec, retained)
                for name, spec in sorted(pins["evidence_files"].items())}
        official = official_success(pins, data)
        log_exports, log_headers = recover_log_files(data["job.log"])
        packed = decode_transport(data["evidence.tar.gz.b64"])
        need(identity(packed) == pins["archive"] and log_exports["evidence.tar.gz"] == packed,
             "full original archive equals complete log export and exact actual pin")
        need(log_exports["archive-manifest.json"] == data["archive-manifest.json"],
             "whole original archive manifest equals logged bytes")
        manifest = exact_json(data["archive-manifest.json"])
        need(manifest == {"schema": "heptakernel.linux-percpu-counter-fold-model-ci-archive.v1",
                          "archive": pins["archive"], "members": pins["members"],
                          "all_regular_members_whole_byte_readback": True},
             "complete original manifest matches every frozen member")
        members, archive = unpack_archive(packed, pins["members"])
        need(log_exports["run/report.json"] == members["report.json"]
             and log_exports["run/model/report.json"] == members["model/report.json"],
             "both logged reports are unmodified original archive members")
        for name, raw in source_raw.items():
            need(members["inputs/" + name] == raw, "whole source checkout equals original CI snapshot")
            if name in FROZEN:
                need(members["model/inputs/" + name] == raw, "whole model input equals exact original source")
        model = exact_json(members["model/report.json"])
        ci = exact_json(members["report.json"])
        verify_model_report(model, members, pins)
        ci_summary = verify_ci_report(ci, model, members, pins, ci_sources)
        final_log = validate_final_log_summary(data["job.log"], members, packed)
        # Only pure mathematical fixture enumeration follows the complete
        # actual-run/custody gate. No original Python module is imported.
        cases = expected_cases()
        need(len(cases) == pins["ordinary_case_count"], "frozen original pure input recipe count")
        reread(retained)
        output.mkdir(parents=True, mode=0o700)
        output_owned = True
        report_path = output / "report.json"
        checks_path = output / "checked-records.jsonl"
        with checks_path.open("xb") as checked:
            checks_path.chmod(0o600)
            completed = inspect_saved_trace(members, model, pins, cases, checked)
            checked.flush()
        checked_raw = read_regular(checks_path, MAX_TRACE)
        need(len(checked_raw) == completed["checked_record_output"]["bytes"]
             and hashlib.sha256(checked_raw).hexdigest() == completed["checked_record_output"]["sha256"],
             "complete newly produced saved-data check transcript readback")
        original_source_ids = {name: identity(raw) for name, raw in sorted(source_raw.items())}
        evidence_ids = {name: identity(raw) for name, raw in sorted(data.items())}
        report = {
            "schema": "heptakernel.linux-percpu-counter-fold-saved-data-review.v1",
            "status": "SAVED_DATA_NUMERIC_REVIEW_PASS",
            "official_success": official, "original_CI_receipt": identity(members["report.json"]),
            "original_model_receipt": identity(members["model/report.json"]),
            "archive": archive, "log_exports": log_headers, "final_original_log_summary": final_log,
            "original_source_inputs": original_source_ids, "original_source_input_count": 28,
            "raw_evidence_inputs": evidence_ids, "reviewer_source": identity(own_raw),
            "original_CI_wrapper_summary": ci_summary, "saved_data": completed,
            "checked_records": identity(checked_raw),
            "all_original_source_and_evidence_bytes_reread": True,
            "original_JSON_or_trace_bytes_modified": False,
            "source_fixture_recipe": "Frozen finite input recipe with one explicit signed-low32 arithmetic conversion; no dynamic extraction or original module loading.",
            "independent_integer_oracle": "Signed64 global and amount plus signed32 low local, one modulo2^64, and an exactly zero second output word; upper local bits do not enter arithmetic.",
            "access_review_scope": "Saved original SHA256 receipt compared with an independently derived ordered byte schedule and complete pre/post roots. No physical access observation is claimed.",
            "receipt_review_scope": "Fixed three-function call/block/branch/operation/byte counts and 13/713/715 tick-bookkeeping relations; no HIA parser, instruction dispatcher, source interpreter or new language validator.",
            "new_HIA_parser_calls": 0, "new_HIA_source_model_calls": 0, "original_driver_calls": 0,
            "author_calls": 0, "compiler_calls": 0, "linker_calls": 0, "native_subject_entries": 0,
            "native_libraries_loaded": 0, "provider_entries": 0, "guest_entries": 0,
            "runtime_activation": False, "genuine_accounting_observed": False,
            "live_CPU_or_lock_authority_authenticated": False,
            "live_SMP_or_atomicity_qualified": False,
            "actual_percpu_or_vm_committed_as_publication": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Only the saved finite ordinary source-model transcript is rechecked.",
                "A successful saved-data review is not original compiler, machine-code, live MM, authority or runtime qualification.",
                "No live per-CPU counter, CPU mask, lock, atomic primitive, synchronized SMP observation or vm_committed_as publication is accessed.",
                "The outer GitHub Actions ZIP is identified by official metadata only; the complete inner archive is independently decoded and checked."
            ]}
        reread(retained)
        need(read_regular(checks_path, len(checked_raw)) == checked_raw, "last whole checked-data output reread")
        final_raw = pretty(report)
        write_checked(report_path, final_raw)
        need(read_regular(report_path, len(final_raw)) == final_raw, "final complete review report readback")
        # Keep the last data read and final print in the same failure closure.
        print(json.dumps({"status": report["status"], "report": identity(final_raw),
                          "saved_records_reviewed": completed["all_saved_records"], "new_HIA_entries": 0},
                         sort_keys=True), flush=True)
        return 0
    except BaseException as error:
        cleanup_errors = []
        if output_owned and report_path is not None:
            try:
                report_path.unlink(missing_ok=True)
            except BaseException as cleanup:
                cleanup_errors.append({"stage": "remove_unverified_review_PASS",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
        failure = {
            "schema": "heptakernel.linux-percpu-counter-fold-saved-data-review-failure.v1",
            "status": "FAILED", "error_type": type(error).__name__, "error": str(error),
            "primary_exception_notes": list(getattr(error, "__notes__", ())),
            "cleanup_errors": cleanup_errors,
            "completed_full_review": completed, "original_evidence_modified": False,
            "new_HIA_parser_calls": 0, "new_HIA_source_model_calls": 0,
            "compiler_calls": 0, "native_subject_entries": 0,
        }
        if output_owned:
            try:
                partial = {}
                for path in sorted(output.iterdir()):
                    need(not path.is_symlink() and path.is_file(), "only ordinary new review files")
                    partial[path.name] = identity(read_regular(path, MAX_EVIDENCE_FILE))
                failure["partial_new_output_inventory"] = partial
            except BaseException as secondary:
                failure["partial_inventory_error"] = {"type": type(secondary).__name__, "message": str(secondary)}
            try:
                write_checked(output / "failure.json", pretty(failure))
            except BaseException as secondary:
                failure["failure_write_error"] = {"type": type(secondary).__name__, "message": str(secondary)}
        try:
            print(json.dumps({"status": "FAILED", "error_type": type(error).__name__,
                              "error": str(error), "cleanup_errors": cleanup_errors,
                              "new_HIA_entries": 0}, sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
