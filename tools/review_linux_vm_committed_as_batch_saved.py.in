#!/usr/bin/env python3
"""Read only frozen saved committed-as batch source-model evidence.

ACTUAL-BOUND SOURCE-ONLY CANDIDATE: pins identify successful source-model CI
49992399812 / job 154098967413 at 03de08b14d90d0ab226c0074bc3fcc53174c263d.
No candidate reviewer, original source model, parser, campaign, author, compiler,
linker, library or target entry has been run by this binding revision. The exact
six raw evidence files and forty-seven archived members are required before any
output or case construction. This saved-transcript/numeric reviewer remains
separate from HIA execution and from live kernel accounting qualification.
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

OWN_PATH = "tools/review_linux_vm_committed_as_batch_saved.py"
DRIVER_PATH = "tools/check_linux_vm_committed_as_batch_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_vm_committed_as_batch.hepta"
ABI_PATH = "compatibility/linux-vm-committed-as-batch-abi.json"
RELATION_PATH = "compatibility/linux-vm-committed-as-batch-source-relation.json"
REVIEW_PATH = "validation/linux-vm-committed-as-batch-source-model-review-8180/review.json"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
BATCH_EXPORT = "native_linux_vm_committed_as_batch_snapshot"
EXPORTS = (BATCH_EXPORT,)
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
FILE_MARK = "HEPTAKERNEL_COMMITTED_AS_BATCH_MODEL_FILE_V1 "
PART_MARK = "HEPTAKERNEL_COMMITTED_AS_BATCH_MODEL_PART_V1 "

# All ordinary source inputs are data only; neither Python nor HIA is loaded.
FROZEN = json.loads(r'''{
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
  "compatibility/linux-vm-committed-as-batch-source-relation.json": {
    "bytes": 15398,
    "sha256": "4b115c7d6e9f2ada2333b23bd6c34710637fe01872ac89c92cf3fc0a1138246a",
    "git_blob": "36c4f914aefc3ebeea218b077df0caf9803ebd1f"
  },
  "docs/linux-vm-committed-as-batch.md": {
    "bytes": 7769,
    "sha256": "e5bf869f53241c4fe4f34874e615762346531fd8c3fbc9fee3dbc31bf6bb3294",
    "git_blob": "3b0956373e098ef5441d0822d53e050c9cae072a"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/mm_init.c": {
    "bytes": 76467,
    "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c",
    "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/arch/x86/Kconfig": {
    "bytes": 105882,
    "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d",
    "git_blob": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/cpumask.h": {
    "bytes": 41066,
    "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce",
    "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/mman.h": {
    "bytes": 4265,
    "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058",
    "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/uapi/linux/mman.h": {
    "bytes": 1871,
    "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8",
    "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/src/linux_vm_stat_account_shadow_disabled.hepta": {
    "bytes": 8233,
    "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27",
    "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "tools/check_linux_vm_committed_as_batch_source.py": {
    "bytes": 48624,
    "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71",
    "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236"
  }
}''')
FROZEN_REVIEW = {
    "bytes": 12640,
    "sha256": "0a8310f17089198e333dcc76cf417d1ec3256a9373099d7564d5213fc830e437",
    "git_blob": "9df3bc41e661ce4d1e00d7549b977e9c89591ee5"
}

# Exact original CI sources, treated only as bytes. Any future source change
# requires a separately reviewed revision; no old campaign is imported.
CI_SOURCE_PINS = {
    "tools/check_linux_vm_committed_as_batch_source_ci.py": {
        "bytes": 33780,
        "sha256": "b18f68ea9a40ed9bfa3d603623629714ba5b8ddf66c33a7c75d9f0f8ce7a6517",
        "git_blob": "c239fb920094138bae96b171faecd22867789e1f"
    },
    ".github/workflows/linux-vm-committed-as-batch-source-model.yml": {
        "bytes": 4672,
        "sha256": "3fcf229a0f1baed05a7563975fd83dafa5e397e8e2a5f4646d09e2a5f8fd64b8",
        "git_blob": "3278ab163ddb80e3a59b1710ecfdbd1c9634faf6"
    }
}

# Set only in a later independently reviewed revision after the real run.
# Required schema and exact keys are checked by actual_pins() before I/O.
ACTUAL_PINS = json.loads(r'''{
  "schema": "heptakernel.linux-vm-committed-as-batch-saved-actual-pins.v1",
  "run_id": 49992399812,
  "job_id": 154098967413,
  "source_commit": "03de08b14d90d0ab226c0074bc3fcc53174c263d",
  "run_attempt": 1,
  "workflow_path": ".github/workflows/linux-vm-committed-as-batch-source-model.yml",
  "evidence_files": {
    "api-run.json": {
      "bytes": 13844,
      "sha256": "648d735e3cd79af22fe7f453da442113b233bae2a8a951762f5e40056e0fa9b1",
      "git_blob": "f7fa64f16bc8003c04730fbc21b966e6328ac2b2"
    },
    "api-jobs.json": {
      "bytes": 2969,
      "sha256": "e148c7792b2f81296111d767824666deb5241ca276c70f89805e002e62f0d29f",
      "git_blob": "f909ed047b68b9016f7112596f87da31bf025652"
    },
    "api-artifacts.json": {
      "bytes": 792,
      "sha256": "d23384a0456893ba476ff66e32dac9ff8aca65bd750e1c866811df223d82bca2",
      "git_blob": "30d0b113bc4de9ce018ff4ec55ec83aaf8b4e8c5"
    },
    "job.log": {
      "bytes": 1774542,
      "sha256": "77da8067cc819ac6907a07be020c73ded7510b9c303dd7389667ef35b57e4049",
      "git_blob": "47ef4a5f02403f45d84f4d47f32ac390e66a793d"
    },
    "archive-manifest.json": {
      "bytes": 13189,
      "sha256": "a178b3860f34f4cfaf1aab8569e54ea8ccb0ee3bbe1bd337fe97fff4321c439b",
      "git_blob": "6c82fdb477e3f7a1b347f96cdfc1043bfd0b149e"
    },
    "evidence.tar.gz.b64": {
      "bytes": 1604333,
      "sha256": "0c45dc86e9966d710ee4d65d209f6beeb6036efc41411e8e7cdb041bbd489918",
      "git_blob": "6a1931082b92eca8b899a7ecd3dcecebf1b715e1"
    }
  },
  "archive": {
    "bytes": 1203248,
    "git_blob": "34fa15bfdf46525e19a58a1be12f079a5fe971cd",
    "sha256": "53860ce294a70fdcb313cda06bf3de8a6957b5be5be2ac22941160582f8cdf1d"
  },
  "members": {
    "driver.stderr": {
      "bytes": 0,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
      "mode": 384
    },
    "driver.stdout": {
      "bytes": 6351,
      "sha256": "8a81408efcef0a4b86db69f11963a94dcc22efe57e968f5aa0f98501c3adfbfd",
      "git_blob": "a6d1b21cf30c0c7d5ac8b7e9b121a3b27d87cbd8",
      "mode": 384
    },
    "inputs/.github/workflows/linux-vm-committed-as-batch-source-model.yml": {
      "bytes": 4672,
      "sha256": "3fcf229a0f1baed05a7563975fd83dafa5e397e8e2a5f4646d09e2a5f8fd64b8",
      "git_blob": "3278ab163ddb80e3a59b1710ecfdbd1c9634faf6",
      "mode": 384
    },
    "inputs/compatibility/linux-vm-committed-as-batch-abi.json": {
      "bytes": 4933,
      "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021",
      "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
      "mode": 384
    },
    "inputs/compatibility/linux-vm-committed-as-batch-source-relation.json": {
      "bytes": 15398,
      "sha256": "4b115c7d6e9f2ada2333b23bd6c34710637fe01872ac89c92cf3fc0a1138246a",
      "git_blob": "36c4f914aefc3ebeea218b077df0caf9803ebd1f",
      "mode": 384
    },
    "inputs/docs/linux-vm-committed-as-batch.md": {
      "bytes": 7769,
      "sha256": "e5bf869f53241c4fe4f34874e615762346531fd8c3fbc9fee3dbc31bf6bb3294",
      "git_blob": "3b0956373e098ef5441d0822d53e050c9cae072a",
      "mode": 384
    },
    "inputs/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384
    },
    "inputs/tools/check_linux_vm_committed_as_batch_source.py": {
      "bytes": 48624,
      "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71",
      "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236",
      "mode": 384
    },
    "inputs/tools/check_linux_vm_committed_as_batch_source_ci.py": {
      "bytes": 33780,
      "sha256": "b18f68ea9a40ed9bfa3d603623629714ba5b8ddf66c33a7c75d9f0f8ce7a6517",
      "git_blob": "c239fb920094138bae96b171faecd22867789e1f",
      "mode": 384
    },
    "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/src/linux_vm_stat_account_shadow_disabled.hepta": {
      "bytes": 8233,
      "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27",
      "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/arch/x86/Kconfig": {
      "bytes": 105882,
      "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d",
      "git_blob": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/cpumask.h": {
      "bytes": 41066,
      "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce",
      "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/mman.h": {
      "bytes": 4265,
      "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058",
      "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/uapi/linux/mman.h": {
      "bytes": 1871,
      "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8",
      "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/mm_init.c": {
      "bytes": 76467,
      "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c",
      "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384
    },
    "inputs/validation/linux-vm-committed-as-batch-source-model-review-8180/review.json": {
      "bytes": 12640,
      "sha256": "0a8310f17089198e333dcc76cf417d1ec3256a9373099d7564d5213fc830e437",
      "git_blob": "9df3bc41e661ce4d1e00d7549b977e9c89591ee5",
      "mode": 384
    },
    "invocation-result.json": {
      "bytes": 1162,
      "sha256": "0997f2d78b18f3734bb1896bc028bdb5ed7996c939034f14677c7a00a86291ff",
      "git_blob": "76e42daaefe1abcef53e1d47130ab971a06fe7f7",
      "mode": 384
    },
    "invocation-start.json": {
      "bytes": 909,
      "sha256": "b3c194f676b1dd553385f9a8d93aed74332a29fd14faf653edf1e124950dfd55",
      "git_blob": "a1b01653d9bebc81a4411026e1f41b424e2e474d",
      "mode": 384
    },
    "model/attempt-ledger.jsonl": {
      "bytes": 638525,
      "sha256": "b415ff82f3edbfb42a028d618688e79479af073cbc3a4c8c472595535eed8395",
      "git_blob": "4d6cea4eaa15df86594f78faf61e9648c2c35eb6",
      "mode": 384
    },
    "model/case-inventory.json": {
      "bytes": 2169746,
      "sha256": "e559c3d3ae6e0079bb99c5dc09c245dcee31bdf6622b4f1c099fd01d47497ced",
      "git_blob": "36036f03868562286303d44ea61ebaeb9defea73",
      "mode": 384
    },
    "model/cases.jsonl.gz": {
      "bytes": 526186,
      "sha256": "6ba0302cdccea0b6f46802d6cea2acacb3135babc06d1105902e7cf587516621",
      "git_blob": "ac68509a4072a14cad7ba46489e0b76f88a8a383",
      "mode": 384
    },
    "model/inputs/compatibility/linux-vm-committed-as-batch-abi.json": {
      "bytes": 4933,
      "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021",
      "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
      "mode": 384
    },
    "model/inputs/compatibility/linux-vm-committed-as-batch-source-relation.json": {
      "bytes": 15398,
      "sha256": "4b115c7d6e9f2ada2333b23bd6c34710637fe01872ac89c92cf3fc0a1138246a",
      "git_blob": "36c4f914aefc3ebeea218b077df0caf9803ebd1f",
      "mode": 384
    },
    "model/inputs/docs/linux-vm-committed-as-batch.md": {
      "bytes": 7769,
      "sha256": "e5bf869f53241c4fe4f34874e615762346531fd8c3fbc9fee3dbc31bf6bb3294",
      "git_blob": "3b0956373e098ef5441d0822d53e050c9cae072a",
      "mode": 384
    },
    "model/inputs/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384
    },
    "model/inputs/tools/check_linux_vm_committed_as_batch_source.py": {
      "bytes": 48624,
      "sha256": "d33653d3495a0a253026982dbf1a9dc790f4722dafb5c5dbab7761bb58679f71",
      "git_blob": "4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236",
      "mode": 384
    },
    "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/src/linux_vm_stat_account_shadow_disabled.hepta": {
      "bytes": 8233,
      "sha256": "008795431cf95ea72ed6593e4ef73a40805849218c5a06ac6d128018ea7a4a27",
      "git_blob": "9bdf4fe6f3b9682cf3186bc9d574a6fb99109449",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/arch/x86/Kconfig": {
      "bytes": 105882,
      "sha256": "936da05210edf71a42bfb22ff0b7db793f90439f14e8002667e1dddbd69b6a7d",
      "git_blob": "15fd9ec5ecacb76a6dce6a99aaf0808c2e23ff63",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/cpumask.h": {
      "bytes": 41066,
      "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce",
      "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/linux/mman.h": {
      "bytes": 4265,
      "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058",
      "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/include/uapi/linux/mman.h": {
      "bytes": 1871,
      "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8",
      "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/mm_init.c": {
      "bytes": 76467,
      "sha256": "678410005f881a64ae94d180c82174dc4474679b056ace69b6bc3d23978f976c",
      "git_blob": "1533aebafb6885265d50dc4fa255e25aa24c26e4",
      "mode": 384
    },
    "model/inputs/validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384
    },
    "model/report.json": {
      "bytes": 15620,
      "sha256": "000a8c1ffeed36c6341a44ceaa7779b36b28cb18192b243e884996c72f1ea93d",
      "git_blob": "e4fb7fcceb2940fa54acb4baad04000e01626f4f",
      "mode": 384
    },
    "model/trace-record-index.json": {
      "bytes": 409273,
      "sha256": "7d8de8696eaf4a396507e0e35c27208df7f0bce4ee4330f6baa6f775e09a7031",
      "git_blob": "81f8cbe24c811a6be9f1b5a762186e99d18e434c",
      "mode": 384
    },
    "report.json": {
      "bytes": 26828,
      "sha256": "7c510fa4206f8c418ae3836fe2beb70e1c164263dd1abd62bf8cfd35f60e117b",
      "git_blob": "5f01e29886dc3ee52fe7e0e4e01a5912503720b9",
      "mode": 384
    }
  },
  "ordinary_case_count": 2283,
  "raw_trace_identity": {
    "bytes": 12201780,
    "sha256": "cc419677539d10b24b054e7b3908b6abfe0ed5d95c795c5df9a440b4ad15e5f1"
  },
  "saved_statistics": {
    "HIA_calls_during_readback": 0,
    "all_original_row_bytes_reread": true,
    "all_roots_oracle_and_receipts_rechecked": true,
    "counters": {
      "alias_allocation_bytes_compared": 768,
      "alias_rows": 3,
      "complete_postcall_allocation_bytes_compared": 364858,
      "division_calls": 2135,
      "maximum_depth": 3,
      "maximum_steps": 1841,
      "ordinary_rows": 2283,
      "steps": 3604631
    },
    "decisions": {
      "cpu-count-refusal": 101,
      "loose": 1050,
      "shape-refusal": 47,
      "strict": 1085
    },
    "phases": {
      "CPU-floor-wrap32": 40,
      "all-field-bits": 192,
      "baseline": 10,
      "count-refusal-ignores-prefix": 27,
      "count-width": 88,
      "memory-cap": 99,
      "mixed-full-width": 192,
      "policy-width": 28,
      "quotient-remainders": 1056,
      "real-count-samples": 504,
      "shape-before-count": 9,
      "shape-both": 4,
      "shape-input": 25,
      "shape-output": 9
    },
    "rows": 2286,
    "sha256": "cc419677539d10b24b054e7b3908b6abfe0ed5d95c795c5df9a440b4ad15e5f1",
    "statuses": {
      "0": 2135,
      "1": 47,
      "2": 101
    },
    "uncompressed_bytes": 12201780
  }
}''')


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
    need(p["schema"] == "heptakernel.linux-vm-committed-as-batch-saved-actual-pins.v1", "actual pins schema")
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
    need(type(p["members"]) is dict and len(p["members"]) == 47, "exact original CI archive membership")
    ci_inputs = {**FROZEN, REVIEW_PATH: FROZEN_REVIEW, **CI_SOURCE_PINS}
    need(len(FROZEN) == 17 and len(ci_inputs) == 20, "seventeen model and twenty CI inputs")
    model_names = {"inputs/" + name for name in FROZEN} | set(MODEL_NAMES)
    expected_names = {"model/" + name for name in model_names}
    expected_names |= {"inputs/" + name for name in ci_inputs}
    expected_names |= {"driver.stdout", "driver.stderr", "invocation-start.json", "invocation-result.json", "report.json"}
    need(set(p["members"]) == expected_names, "exact forty-seven names; no extra source or executable")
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
    """Direct C-width arithmetic on saved bytes, not the HIA division recurrence."""
    need(export == BATCH_EXPORT, "the one fixed public batch snapshot")
    if (len(payload), len(initial)) != (24, 8):
        return {"status": 1, "output": initial, "reads": [],
                "decision": "shape-refusal", "divide": False}
    policy_word, ram_pages, count_word = little_words(payload)
    count = count_word & 0xFFFFFFFF
    if count == 0 or count > 0x7FFFFFFF:
        return {"status": 2, "output": initial, "reads": [16],
                "decision": "cpu-count-refusal", "divide": False}
    policy_is_never = (policy_word & 0xFFFFFFFF) == 2
    quotient = ram_pages // count
    scaled = quotient // (256 if policy_is_never else 4)
    memory = min(scaled, 0x7FFFFFFF)
    doubled_bits = (2 * count) & 0xFFFFFFFF
    doubled_signed = doubled_bits if doubled_bits < 0x80000000 else doubled_bits - (1 << 32)
    cpu_floor = max(doubled_signed, 32)
    result = max(memory, cpu_floor)
    need(32 <= result <= 0x7FFFFFFF, "zero-extended nonnegative s32 result")
    return {"status": 0, "output": words_bytes((result,)), "reads": [16, 0, 8],
            "decision": "strict" if policy_is_never else "loose", "divide": True,
            "quotient": quotient, "scaled": scaled, "memory": memory,
            "doubled_signed": doubled_signed, "cpu_floor": cpu_floor}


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
    """A bounded input recipe only; enumeration never calls the HIA source."""
    result, used = [], set()
    base = (2, 1 << 24, 64)

    def add(phase, name, values=None, *, payload=None, output_bytes=8):
        key = phase + ":" + name
        need(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        need((values is None) != (payload is None), "one input representation")
        data = words_bytes(values) if values is not None else payload
        need(type(data) is bytes and 0 <= len(data) <= 256
                and type(output_bytes) is int and 0 <= output_bytes <= 64,
                "fully allocated small payloads")
        result.append({"name": key, "phase": phase, "export": BATCH_EXPORT,
                       "payload": data, "output": pattern(output_bytes, 0xA9)})

    baselines = (
        (2, 0, 1), (2, 0, 17), (2, 1 << 24, 64), (0, 1 << 24, 64),
        (2, 1 << 32, 8192), (1, 1 << 32, 8192), (2, MASK, 1),
        (2, 0, 0x3FFFFFFF), (2, 0, 0x40000000), (1, MASK, 0x7FFFFFFF))
    for index, values in enumerate(baselines):
        add("baseline", str(index), values)

    for field in range(3):
        for bit in range(64):
            values = list(base)
            values[field] ^= 1 << bit
            add("all-field-bits", f"field-{field}-bit-{bit}", values)

    # Representative real-count domain, not an exhaustive8192-count claim.
    real_counts = tuple(range(1, 65)) + (
        127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025,
        2047, 2048, 2049, 4095, 4096, 4097, 8191, 8192)
    for count in real_counts:
        for policy in (0, 2):
            for ram in (0, 1 << 24, MASK):
                add("real-count-samples", f"nr-{count}-policy-{policy}-ram-{ram}",
                    (policy, ram, count))

    divisors = (1, 2, 3, 7, 17, 31, 64, 255, 256, 257, 512, 8192,
                0x3FFFFFFF, 0x40000000, 0x7FFFFFFF)
    quotients = (0, 1, 3, 4, 255, 256, 257,
                 0x7FFFFFFF, 0x7FFFFFFF * 4, 0x7FFFFFFF * 256)
    for count in divisors:
        for quotient in quotients:
            for remainder in sorted({0, 1, count // 2, count - 1}):
                # A remainder must satisfy the division contract. Invalid
                # remainder1 for divisor1 is skipped, not wrapped into a case.
                if remainder >= count:
                    continue
                ram = quotient * count + remainder
                if ram > MASK:
                    continue
                for policy in (0, 2):
                    add("quotient-remainders",
                        f"nr-{count}-q-{quotient}-r-{remainder}-policy-{policy}",
                        (policy, ram, count))

    for count in (1, 2, 17, 8192, 0x3FFFFFFF, 0x40000000, 0x7FFFFFFF):
        for policy, factor in ((0, 4), (2, 256)):
            for memory in (0x7FFFFFFE, 0x7FFFFFFF, 0x80000000):
                for delta in (-1, 0, 1):
                    ram = memory * factor * count + delta
                    if 0 <= ram <= MASK:
                        add("memory-cap", f"nr-{count}-policy-{policy}-m-{memory}-d-{delta}",
                            (policy, ram, count))

    for count in (1, 15, 16, 17, 0x3FFFFFFE, 0x3FFFFFFF,
                  0x40000000, 0x40000001, 0x7FFFFFFE, 0x7FFFFFFF):
        for policy in (0, 2):
            for ram in (0, MASK):
                add("CPU-floor-wrap32", f"nr-{count}-policy-{policy}-ram-{ram}",
                    (policy, ram, count))

    for low in (0, 1, 2, 3, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        for high in (0, 1 << 32, SIGN, 0xFFFFFFFF00000000):
            add("policy-width", f"low-{low}-upper-{high}",
                (high | low, 1 << 32, 64))
    for low in (0, 1, 16, 17, 8192, 8193, 0x3FFFFFFF,
                0x40000000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
        for high in (0, 1 << 32, SIGN, 0xFFFFFFFF00000000):
            for policy in (0, 2):
                add("count-width", f"low-{low}-upper-{high}-policy-{policy}",
                    (policy, 1 << 32, high | low))

    for count in (0, 0x80000000, 0xFFFFFFFF):
        for policy in (0, 2, MASK):
            for ram in (0, SIGN, MASK):
                add("count-refusal-ignores-prefix", f"nr-{count}-policy-{policy}-ram-{ram}",
                    (policy, ram, count))

    state = 0xBA7C8180C0FFEE17
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        return state
    for index in range(192):
        policy_word, ram, count_word = random_word(), random_word(), random_word()
        policy_word = (policy_word & 0xFFFFFFFF00000000) | (index % 4)
        if index % 4 == 0:
            low = (0, 0x80000000, 0xFFFFFFFF)[(index // 4) % 3]
        else:
            low = 1 + ((count_word & 0xFFFFFFFF) % 0x7FFFFFFF)
        count_word = (count_word & 0xFFFFFFFF00000000) | low
        add("mixed-full-width", str(index), (policy_word, ram, count_word))

    for size in range(26):
        if size != 24:
            add("shape-input", str(size), payload=pattern(size, 0x62))
    for size in range(10):
        if size != 8:
            add("shape-output", str(size), base, output_bytes=size)
    for in_size, out_size in ((0, 0), (23, 0), (0, 9), (25, 7)):
        add("shape-both", f"{in_size}-{out_size}",
            payload=pattern(in_size, 0x71), output_bytes=out_size)
    for count in (0, 0x80000000, 0xFFFFFFFF):
        for out_size in (0, 7, 9):
            add("shape-before-count", f"nr-{count}-out-{out_size}",
                (MASK, MASK, count), output_bytes=out_size)
    return result


def case_plan(case):
    expected = numeric_expectation(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"], "expected_read_word_offsets": expected["reads"],
            "division_used": expected["divide"]}


RECEIPT_KEYS = {
    "steps", "step_limit", "maximum_call_depth", "call_depth_limit",
    "function_entries", "block_entries", "operation_counts", "branch_counts",
    "buffer_byte_reads", "buffer_byte_writes", "written_positions",
    "loans_created", "loans_ended", "access_event_sha256",
}
SOURCE_FUNCTIONS = {
    BATCH_EXPORT, "committed_batch_calculate", "committed_batch_divide_positive_i32",
    "data_rlimit_read_word", "data_rlimit_write_word",
}
SOURCE_OPERATIONS = {
    "buffer.len", "buffer.load", "buffer.store", "const", "compare.eq", "compare.ne",
    "compare.lt", "compare.le", "compare.gt", "compare.ge", "bool.and", "bool.or",
    "call", "int.cast", "int.add.wrap", "int.sub.wrap", "int.mul.wrap",
    "int.shr.checked", "int.shl.checked", "bit.and", "bit.or",
}


def positive_counter(value, label):
    need(type(value) is dict and all(type(k) is str for k in value), label + " map")
    for count in value.values():
        natural(count, 2000000, label + " count")
        need(count > 0, label + " positive canonical count")
    return value


def saved_receipt(receipt, export, payload, initial, expected, alias=False):
    # Fixed-source algebra on saved counts, not instruction dispatch, a parser
    # or a new HIA interpreter. The quotient comes from direct Python //.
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
         "saved roles belong to the fixed five-function ordinary source")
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
    need(export == BATCH_EXPORT, "the one original public entry")
    observed_access = access_expectation(payload, expected)
    for key, value in observed_access.items():
        need(receipt[key] == value, "whole original ordered access projection: " + key)
    need(ops.get("buffer.load", 0) == sum(observed_access["buffer_byte_reads"].values())
         and ops.get("buffer.store", 0) == sum(observed_access["buffer_byte_writes"].values()),
         "byte operations equal saved read/write events")
    wanted_functions = {BATCH_EXPORT: 1}
    wanted_blocks = {BATCH_EXPORT + ".shape": 1}
    wanted_branches = {}
    status = expected["status"]
    if status == 1:
        wanted_blocks[BATCH_EXPORT + ".shape_refused"] = 1
        wanted_branches[BATCH_EXPORT + ".shape:false"] = 1
        depth = 1
        need(ops == {"buffer.len": 2, "const": 3, "compare.eq": 2, "bool.and": 1}
             and receipt["steps"] == 13, "fixed shape-refusal bookkeeping")
    else:
        need(status in (0, 2), "fixed admitted-shape status")
        wanted_blocks[BATCH_EXPORT + ".count_gate"] = 1
        wanted_branches[BATCH_EXPORT + ".shape:true"] = 1
        if status == 2:
            wanted_functions["data_rlimit_read_word"] = 1
            wanted_blocks[BATCH_EXPORT + ".cpu_refused"] = 1
            wanted_branches[BATCH_EXPORT + ".count_gate:false"] = 1
            depth = 2
            need(receipt["steps"] == 162, "fixed count-only refusal bookkeeping")
        else:
            wanted_functions.update({
                "data_rlimit_read_word": 3, "committed_batch_calculate": 1,
                "committed_batch_divide_positive_i32": 1, "data_rlimit_write_word": 1})
            wanted_blocks[BATCH_EXPORT + ".capture"] = 1
            wanted_branches[BATCH_EXPORT + ".count_gate:true"] = 1
            depth = 3
            strict = expected["decision"] == "strict"
            capped = expected["scaled"] > 0x7FFFFFFF
            minimum = expected["doubled_signed"] <= 32
            memory_wins = expected["memory"] >= expected["cpu_floor"]
            calculate = "committed_batch_calculate."
            for suffix in ("start", "strict_scale" if strict else "loose_scale",
                           "clamp", "capped" if capped else "uncapped",
                           "cpu_floor", "minimum" if minimum else "doubled",
                           "choose", "memory_result" if memory_wins else "cpu_result"):
                wanted_blocks[calculate + suffix] = 1
            for suffix, choice in (("start", strict), ("clamp", capped),
                                   ("cpu_floor", minimum), ("choose", memory_wins)):
                wanted_branches[calculate + suffix + (":true" if choice else ":false")] = 1
            quotient = natural(expected["quotient"], MASK, "independent division quotient")
            ones = quotient.bit_count()
            divider = "committed_batch_divide_positive_i32."
            for suffix, count in (("start", 1), ("loop", 65), ("consume", 64),
                                   ("reduce", ones), ("advance", 64 - ones), ("done", 1)):
                if count:
                    wanted_blocks[divider + suffix] = count
            wanted_branches[divider + "loop:true"] = 64
            wanted_branches[divider + "loop:false"] = 1
            if ones:
                wanted_branches[divider + "consume:true"] = ones
            if ones < 64:
                wanted_branches[divider + "consume:false"] = 64 - ones
            # Seven function entries,282 blocks and1,076 body operations,
            # plus the two optional constants and three operations per set
            # quotient bit. This checks saved counts without HIA evaluation.
            need(receipt["steps"] == 1647 + int(capped) + int(minimum) + 3 * ones,
                 "fixed-source division/popcount tick algebra")
    for helper in ("data_rlimit_read_word", "data_rlimit_write_word"):
        calls = wanted_functions.get(helper, 0)
        if calls:
            for suffix, times in (("start", 1), ("loop", 9), ("byte", 8), ("done", 1)):
                wanted_blocks[helper + "." + suffix] = calls * times
            wanted_branches[helper + ".loop:true"] = calls * 8
            wanted_branches[helper + ".loop:false"] = calls
    need(fn == wanted_functions and blocks == wanted_blocks and branches == wanted_branches
         and receipt["maximum_call_depth"] == depth,
         "complete fixed public/helper,loop,branch and depth observations")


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
         and row["division_used"] is expected["divide"], "saved original prediction agrees with independent math")
    need(row["readonly_input_unchanged"] is True and row["all_actual_guards_retained"] is True
         and row["separate_python_allocations"] is True, "saved declared ordinary-root scope")
    compared = len(before[0]) + len(before[1])
    need(row["complete_postcall_allocation_bytes_compared"] == compared, "complete saved byte count")
    saved_receipt(row["source_model_receipt"], case["export"], payload, initial, expected)
    return expected, compared


def alias_row(row, offset, index):
    export = EXPORTS[offset // 3]
    variant = ("same-start", "one-byte-tail", "one-byte-head")[offset % 3]
    name = "batch:" + variant
    input_bytes, output_bytes = 24, 8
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
            name = "batch:" + variant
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
        need(len(members) < 47 and header[257:263] == b"ustar\0"
             and header[263:265] == b"00" and header[156:157] in (b"0", b"\0"),
             "only the forty-seven expected USTAR regular members")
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
         and artifact["name"] == "linux-vm-committed-as-batch-source-model-ci", "original artifact belongs to exact run")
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
    need(report["schema"] == "heptakernel.linux-vm-committed-as-batch-source-model.v1"
         and report["status"] == "SOURCE_MODEL_NUMERIC_PASS", "original positive model report")
    n = pins["ordinary_case_count"]
    need(report["ordinary_case_count"] == n and report["actual_invocations"] == {
        "attempts": n + 3, "returns": n, "source_entries": n, "preentry_refusals": 3},
        "actual ordinary returns and pre-entry refusals remain distinct")
    need(report["source"] == FROZEN[SUBJECT_PATH] and report["source_input_count"] == 17
         and report["source_inputs"] == FROZEN, "complete fixed original model source set")
    core = report["original_source_model"]
    need(core == {"path": CORE_PATH, **FROZEN[CORE_PATH],
                  "loaded_from_same_verified_raw_bytes": True, "cached_project_code_loaded": False,
                  "modified": False, "step_limit": 2000000, "call_depth_limit": 32},
         "unchanged original source model identity and limits")
    structure = report["source_structure_from_original_parser"]
    for key, count in {"functions": 5, "blocks": 31, "statements": 119,
                       "internal_call_sites": 6, "imports": 0}.items():
        need(structure[key] == count, "saved original parser observation, without rerunning parser")
    need(report["source_parser_calls"] == 1 and report["private_export_calls"] == 0,
         "historical one parser and no private export calls")
    for key in ("source_model_access_event_replaced", "source_model_subclassed",
                "source_model_profile_hook_used", "original_source_or_limits_changed",
                "runtime_activation", "genuine_accounting_observed"):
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
    need(len(expected_inventory) == 21 and report["artifact_inventory"] == expected_inventory,
         "all twenty-one original model artifacts and modes")
    for member, report_key in (("case-inventory.json", "finite_expected_inventory"),
                               ("trace-record-index.json", "trace_row_index")):
        need(identity(members["model/" + member]) == report[report_key], "whole raw model plan/index identity")
    need(identity(members["model/attempt-ledger.jsonl"]) == report["attempt_ledger_readback"]["identity"],
         "whole original ledger identity")
    return n


def verify_ci_report(ci, model, members, pins, ci_sources):
    need(ci["schema"] == "heptakernel.linux-vm-committed-as-batch-source-model-ci.v1"
         and ci["status"] == "PASS", "positive original CI wrapper receipt")
    need(ci["repository"] == REPOSITORY and ci["source_commit"] == pins["source_commit"]
         and ci["source_ref"] == "refs/heads/" + BRANCH, "original CI source relation")
    need(ci["source_input_count"] == 20 and ci["inputs"] == ci_sources, "all twenty CI input identities")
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
    need(ci["original_model_source_input_count"] == 17 and ci["original_model_regular_files"] == 22
         and ci["original_model_report"] == identity(members["model/report.json"]), "original model report binding")
    model_inventory = {name[6:]: {**identity(raw), "mode": pins["members"][name]["mode"]}
                       for name, raw in members.items() if name.startswith("model/")}
    need(ci["original_model_artifacts"] == model_inventory and len(model_inventory) == 22,
         "complete original twenty-two-file model custody")
    all_other = {name: {**identity(raw), "mode": pins["members"][name]["mode"]}
                 for name, raw in members.items() if name != "report.json"}
    need(ci["artifacts_excluding_ci_report"] == all_other and len(all_other) == 46,
         "all forty-six original CI artifacts excluding its report")
    for member, key in (("driver.stdout", "stdout"), ("driver.stderr", "stderr"),
                        ("invocation-start.json", "invocation_start"),
                        ("invocation-result.json", "invocation_result")):
        need(ci[key] == identity(members[member]), "original command or invocation identity")
    need(members["driver.stderr"] == b"", "original successful driver stderr is empty")
    start = exact_json(members["invocation-start.json"])
    result = exact_json(members["invocation-result.json"])
    need(start["schema"] == "heptakernel.committed-as-batch-model-invocation-start.v1"
         and start["driver"] == FROZEN[DRIVER_PATH] and start["process_start_not_yet_observed"] is True,
         "actual pre-spawn observation is not falsely promoted")
    need(result["schema"] == "heptakernel.committed-as-batch-model-invocation-result.v1"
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
         and argv[8] == root + "/build/linux-vm-committed-as-batch-source-model-ci/run/model",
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
            "event": "committed-as-batch-source-progress", "completed_ordinary_returns": completed,
            "observed_source_entries": completed, "recorded_rows": completed},
            "real cumulative original progress only")
    final = exact_json(stdout[-1].encode("ascii"))
    need(final == {"status": model["status"], "report": argv[8] + "/report.json",
                   "report_identity": identity(members["model/report.json"]),
                   "actual_invocations": model["actual_invocations"]},
         "final original driver stdout belongs to the complete model report")
    return {"driver_starts": 1, "driver_exit_code": 0,
            "original_model_ordinary_returns": model["ordinary_case_count"],
            "original_preentry_alias_refusals": 3, "all_47_original_members_bound": True}



def inspect_saved_trace(members, model, pins, cases, checked_stream):
    inventory_raw = members["model/case-inventory.json"]
    inventory = exact_json(inventory_raw)
    n = len(cases)
    need(n == pins["ordinary_case_count"] and 0 < n <= MAX_CASES,
         "exact future bound count versus mechanically retained pure fixture enumeration")
    public_cases = [case_plan(case) for case in cases]
    expected_inventory = {"schema": "heptakernel.linux-vm-committed-as-batch-source-inputs.v1",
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
                stats["division_calls"] += int(expected["divide"])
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
                print(json.dumps({"event": "saved-committed-as-batch-records-reviewed",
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
                "archive": identity(packed), "original_member_count": 47,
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
        need(len(source_raw) == 20, "complete original CI source closure")
        review = exact_json(source_raw[REVIEW_PATH])
        need(review["schema"] == "heptakernel.linux-vm-committed-as-batch-campaign-independent-review.v1"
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
        need(manifest == {"schema": "heptakernel.linux-vm-committed-as-batch-model-ci-archive.v1",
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
            "schema": "heptakernel.linux-vm-committed-as-batch-saved-data-review.v1",
            "status": "SAVED_DATA_NUMERIC_REVIEW_PASS",
            "official_success": official, "original_CI_receipt": identity(members["report.json"]),
            "original_model_receipt": identity(members["model/report.json"]),
            "archive": archive, "log_exports": log_headers, "final_original_log_summary": final_log,
            "original_source_inputs": original_source_ids, "original_source_input_count": 20,
            "raw_evidence_inputs": evidence_ids, "reviewer_source": identity(own_raw),
            "original_CI_wrapper_summary": ci_summary, "saved_data": completed,
            "checked_records": identity(checked_raw),
            "all_original_source_and_evidence_bytes_reread": True,
            "original_JSON_or_trace_bytes_modified": False,
            "source_fixture_recipe": "Literal name adaptation of the frozen driver's pure enumerate_cases only; no dynamic extraction or original module loading.",
            "independent_integer_oracle": "Positive low32 CPU count, direct RAM//count then //4 or //256, min(INT_MAX), signed wrap32 doubled-count floor32 and maximum; no HIA quotient recurrence.",
            "access_review_scope": "Saved original SHA256 receipt compared with an independently derived ordered byte schedule and complete pre/post roots. No physical access observation is claimed.",
            "receipt_review_scope": "Fixed-source call/block/branch/byte count and tick-bookkeeping relations, with quotient popcount from direct integer division; no HIA parser, instruction dispatcher, source interpreter or new language validator.",
            "new_HIA_parser_calls": 0, "new_HIA_source_model_calls": 0, "original_driver_calls": 0,
            "author_calls": 0, "compiler_calls": 0, "linker_calls": 0, "native_subject_entries": 0,
            "native_libraries_loaded": 0, "provider_entries": 0, "guest_entries": 0,
            "runtime_activation": False, "genuine_accounting_observed": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Only the saved finite ordinary source-model transcript is rechecked.",
                "A successful saved-data review is not original compiler, machine-code, live MM, authority or runtime qualification.",
                "No CPU mask, synchronized RAM observation, live SMP state, global batch publication or per-CPU accounting is performed.",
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
            "schema": "heptakernel.linux-vm-committed-as-batch-saved-data-review-failure.v1",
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
