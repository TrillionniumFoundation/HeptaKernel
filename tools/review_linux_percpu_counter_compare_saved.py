#!/usr/bin/env python3
"""Read only frozen saved per-CPU comparison plan and exact-result evidence.

SOURCE-ONLY TEMPLATE: ACTUAL_PINS is None. No original source model, parser,
campaign, author, compiler, linker, library or target entry is imported or run.
A later reviewed revision must bind a completed successful CI run and every raw
evidence identity before even creating an output directory or building cases.
Route1 requests a genuine precise sum; its zero placeholder is not equality.
This is a saved-transcript/numeric review, not a second HIA implementation.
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

OWN_PATH = "tools/review_linux_percpu_counter_compare_saved.py"
DRIVER_PATH = "tools/check_linux_percpu_counter_compare_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_percpu_counter_compare.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-compare-abi.json"
RELATION_PATH = "compatibility/linux-percpu-counter-compare-source-relation.json"
REVIEW_PATH = "validation/linux-percpu-counter-compare-model-source-8180/independent-review.json"
MODEL_ROOT_REVIEW_PATH = "validation/linux-percpu-counter-compare-model-source-8180/root-review.json"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
PLAN_EXPORT = "native_linux_percpu_counter_compare_plan_snapshot"
EXACT_EXPORT = "native_linux_percpu_counter_compare_exact_snapshot"
EXPORTS = (PLAN_EXPORT, EXACT_EXPORT)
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
FILE_MARK = "HEPTAKERNEL_PERCPU_COUNTER_COMPARE_MODEL_FILE_V1 "
PART_MARK = "HEPTAKERNEL_PERCPU_COUNTER_COMPARE_MODEL_PART_V1 "

# All ordinary source inputs are data only; neither Python nor HIA is loaded.
FROZEN = json.loads(r'''{
  "compatibility/linux-percpu-counter-compare-abi.json": {
    "bytes": 9603,
    "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce",
    "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697"
  },
  "compatibility/linux-percpu-counter-compare-config-map.json": {
    "bytes": 4069,
    "git_blob": "02be3657ee89c693091f4635bb062144b58913af",
    "sha256": "1f26e96c5398a53c27a85e2ca50c0e322dcb6ed14b56d63d60b7f7809653e103"
  },
  "compatibility/linux-percpu-counter-compare-source-relation.json": {
    "bytes": 15789,
    "git_blob": "0d5fc98515bafbdef6d73b84b42d5a62df5f870b",
    "sha256": "207f0e4518d2b02ca81529d887170af00e629c3d3accacb3eccf8992ebe0a6c5"
  },
  "docs/linux-percpu-counter-compare.md": {
    "bytes": 8274,
    "git_blob": "e20f4b9ba83d9c23b42fa0584a999895ddb177eb",
    "sha256": "924a6507a09267ebb8f25d08f0f50962e8cb8bcdd60fe44898741920b718cb58"
  },
  "src/linux_percpu_counter_compare.hepta": {
    "bytes": 9517,
    "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7",
    "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5"
  },
  "tools/check_linux_percpu_counter_compare_source.py": {
    "bytes": 64084,
    "git_blob": "041c1b1e5fc370d2d3848a24a3bf88fed916edcb",
    "sha256": "f042df5304c709c413c97b404e33b21e15ff428b9c54cd1bb17006c47f1d41b8"
  },
  "tools/check_linux_percpu_counter_read_source.py": {
    "bytes": 54095,
    "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa",
    "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
  },
  "validation/linux-percpu-counter-compare-source-8180/delivery-manifest.json": {
    "bytes": 9288,
    "git_blob": "504358f453c09d83cbb1abc7fa513b8080a54e6c",
    "sha256": "a188f0058dd08476814dfcb9b43db1453abfe37f00b5d57e11b288fe0c1ce579"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-sum-abi.json": {
    "bytes": 14206,
    "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903",
    "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a",
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
    "bytes": 5192,
    "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c",
    "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_sum.hepta": {
    "bytes": 7509,
    "git_blob": "e28872288d33fec8e39065e8949f563e14586c33",
    "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/cpumask.h": {
    "bytes": 41066,
    "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2",
    "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/math.h": {
    "bytes": 6091,
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
  },
  "validation/linux-percpu-counter-compare-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
  },
  "validation/linux-percpu-counter-compare-source-8180/repository-source-inventory.json": {
    "bytes": 1286,
    "git_blob": "f46feb525204a124df507c5a6f1a7243faca5130",
    "sha256": "2aaf5fad2a848533da4527e47d998225a570f39af6d635e62cb92f2d7c2abb56"
  },
  "validation/linux-percpu-counter-compare-source-review-8180/independent-review.json": {
    "bytes": 19883,
    "git_blob": "3ecb61eb29571effffc7573f657ab7feaa6f58ef",
    "sha256": "1e7033d61a8d5d60688ad26e2f15a311a4fd227827b356c93af5a734c46be01f"
  }
}''')
FROZEN_REVIEW = {
    "bytes": 14118,
    "sha256": "fc3b16ed9d0352366721f27f3559fd4d52d5ab829e279681dc493140f6d35e8d",
    "git_blob": "4efb924e41ccc715eb9caff63db4d911de98c102"
}
FROZEN_MODEL_ROOT_REVIEW = {
    "bytes": 21688,
    "sha256": "ae3dc792b0bbf08aae7b9c66e7bbeca878ca925040483efc724d871142592598",
    "git_blob": "58f6662a86119ac6bbb9fd1e845fd35c2213c8f9"
}

# These exact reviewed CI sources and the original model root review are data.
# A future binding must match the complete original29-source/64-member archive.
CI_SOURCE_PINS = {
    "tools/check_linux_percpu_counter_compare_source_ci.py": {
        "bytes": 39256,
        "sha256": "45c50c55429cbf799e4b7b0fe5d4909fd6e287e0eba6550d31019951bdc6eb75",
        "git_blob": "f2c7605912a4041630156b04667073ba6c54a5eb"
    },
    ".github/workflows/linux-percpu-counter-compare-source-model.yml": {
        "bytes": 5595,
        "sha256": "9c959197bdb89d3fe347e88274bf0caaf80221586a20c3291ebbf7219ec1c6b4",
        "git_blob": "6c10b9a1c8bbfa3a01011179c36fa2636d4a9981"
    }
}

# Set only in a later independently reviewed revision after the real run.
# Required schema and exact keys are checked by actual_pins() before I/O.
ACTUAL_PINS = {
  "schema": "heptakernel.linux-percpu-counter-compare-saved-actual-pins.v1",
  "run_id": 50062842565,
  "job_id": 154337855690,
  "source_commit": "d4128f288f4be9fa0cad981fafe18a7062bed661",
  "run_attempt": 1,
  "workflow_path": ".github/workflows/linux-percpu-counter-compare-source-model.yml",
  "evidence_files": {
    "api-run.json": {
      "bytes": 13838,
      "sha256": "f644c639689852f024065937a525e2a2608c1ba2afa001d3118206ab044c2bbe",
      "git_blob": "f0c8e6ff994e5186b6fdf0cea8fe40fc43c3f1a0"
    },
    "api-jobs.json": {
      "bytes": 2968,
      "sha256": "17453325fa1b79cbf161e3c00eb5b258fa2bf08db053eeb36688a242d6bf1d00",
      "git_blob": "7c0985506902bfdc31895339464831ef612cef19"
    },
    "api-artifacts.json": {
      "bytes": 793,
      "sha256": "d5eded3292379e300d8e1fe0bc83aa837191d5272de1c246f809b1a6a7ca4493",
      "git_blob": "e22d1cb0bcd67df56e7920ddced64b63979a5975"
    },
    "job.log": {
      "bytes": 1637911,
      "sha256": "35e1b810813307a80e10d06cdc3e8eb2652d9add745c884afe9fbb9705d58e82",
      "git_blob": "ec22af4b3300f72d5bc1ec1b7ac2ba6ac3b4bc3c"
    },
    "archive-manifest.json": {
      "bytes": 18388,
      "sha256": "ada4b6a74a4d3d6ed042c2bc8964769ba9cf8ec894a4c263a80e72d95754b612",
      "git_blob": "ed837d318f475a025c590c710060330b86971d91"
    },
    "evidence.tar.gz.b64": {
      "bytes": 1441369,
      "sha256": "f666c519f7be8e679cacfbbe92263fbbeb2f293375becec890ed9adcb07f8be6",
      "git_blob": "2b00f503138c6ace7e3142533fa825dc67828284"
    }
  },
  "archive": {
    "bytes": 1081026,
    "git_blob": "fa7181e8b9d52cba885237e367fb4284b62326fd",
    "sha256": "99183f6e27b30043cec9b89d208fb30d8452202444a264f0bc9eb5094c5b7c9c"
  },
  "members": {
    "driver.stderr": {
      "bytes": 0,
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
      "mode": 384,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "driver.stdout": {
      "bytes": 6395,
      "git_blob": "597ffffe549540f553bba0579c2d970335dbcf18",
      "mode": 384,
      "sha256": "3c224c4e683760db52c811615a640e7cbb3766a7fc6879a10209bad83a459019"
    },
    "inputs/.github/workflows/linux-percpu-counter-compare-source-model.yml": {
      "bytes": 5595,
      "git_blob": "6c10b9a1c8bbfa3a01011179c36fa2636d4a9981",
      "mode": 384,
      "sha256": "9c959197bdb89d3fe347e88274bf0caaf80221586a20c3291ebbf7219ec1c6b4"
    },
    "inputs/compatibility/linux-percpu-counter-compare-abi.json": {
      "bytes": 9603,
      "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce",
      "mode": 384,
      "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697"
    },
    "inputs/compatibility/linux-percpu-counter-compare-config-map.json": {
      "bytes": 4069,
      "git_blob": "02be3657ee89c693091f4635bb062144b58913af",
      "mode": 384,
      "sha256": "1f26e96c5398a53c27a85e2ca50c0e322dcb6ed14b56d63d60b7f7809653e103"
    },
    "inputs/compatibility/linux-percpu-counter-compare-source-relation.json": {
      "bytes": 15789,
      "git_blob": "0d5fc98515bafbdef6d73b84b42d5a62df5f870b",
      "mode": 384,
      "sha256": "207f0e4518d2b02ca81529d887170af00e629c3d3accacb3eccf8992ebe0a6c5"
    },
    "inputs/docs/linux-percpu-counter-compare.md": {
      "bytes": 8274,
      "git_blob": "e20f4b9ba83d9c23b42fa0584a999895ddb177eb",
      "mode": 384,
      "sha256": "924a6507a09267ebb8f25d08f0f50962e8cb8bcdd60fe44898741920b718cb58"
    },
    "inputs/src/linux_percpu_counter_compare.hepta": {
      "bytes": 9517,
      "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7",
      "mode": 384,
      "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5"
    },
    "inputs/tools/check_linux_percpu_counter_compare_source.py": {
      "bytes": 64084,
      "git_blob": "041c1b1e5fc370d2d3848a24a3bf88fed916edcb",
      "mode": 384,
      "sha256": "f042df5304c709c413c97b404e33b21e15ff428b9c54cd1bb17006c47f1d41b8"
    },
    "inputs/tools/check_linux_percpu_counter_compare_source_ci.py": {
      "bytes": 39256,
      "git_blob": "f2c7605912a4041630156b04667073ba6c54a5eb",
      "mode": 384,
      "sha256": "45c50c55429cbf799e4b7b0fe5d4909fd6e287e0eba6550d31019951bdc6eb75"
    },
    "inputs/tools/check_linux_percpu_counter_read_source.py": {
      "bytes": 54095,
      "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa",
      "mode": 384,
      "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe"
    },
    "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "inputs/validation/linux-percpu-counter-compare-model-source-8180/independent-review.json": {
      "bytes": 14118,
      "git_blob": "4efb924e41ccc715eb9caff63db4d911de98c102",
      "mode": 384,
      "sha256": "fc3b16ed9d0352366721f27f3559fd4d52d5ab829e279681dc493140f6d35e8d"
    },
    "inputs/validation/linux-percpu-counter-compare-model-source-8180/root-review.json": {
      "bytes": 21688,
      "git_blob": "58f6662a86119ac6bbb9fd1e845fd35c2213c8f9",
      "mode": 384,
      "sha256": "ae3dc792b0bbf08aae7b9c66e7bbeca878ca925040483efc724d871142592598"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/delivery-manifest.json": {
      "bytes": 9288,
      "git_blob": "504358f453c09d83cbb1abc7fa513b8080a54e6c",
      "mode": 384,
      "sha256": "a188f0058dd08476814dfcb9b43db1453abfe37f00b5d57e11b288fe0c1ce579"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
      "bytes": 86483,
      "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
      "mode": 384,
      "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-sum-abi.json": {
      "bytes": 14206,
      "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903",
      "mode": 384,
      "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
      "bytes": 10249,
      "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a",
      "mode": 384,
      "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
      "bytes": 5192,
      "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c",
      "mode": 384,
      "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_sum.hepta": {
      "bytes": 7509,
      "git_blob": "e28872288d33fec8e39065e8949f563e14586c33",
      "mode": 384,
      "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/cpumask.h": {
      "bytes": 41066,
      "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2",
      "mode": 384,
      "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/math.h": {
      "bytes": 6091,
      "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
      "mode": 384,
      "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "inputs/validation/linux-percpu-counter-compare-source-8180/repository-source-inventory.json": {
      "bytes": 1286,
      "git_blob": "f46feb525204a124df507c5a6f1a7243faca5130",
      "mode": 384,
      "sha256": "2aaf5fad2a848533da4527e47d998225a570f39af6d635e62cb92f2d7c2abb56"
    },
    "inputs/validation/linux-percpu-counter-compare-source-review-8180/independent-review.json": {
      "bytes": 19883,
      "git_blob": "3ecb61eb29571effffc7573f657ab7feaa6f58ef",
      "mode": 384,
      "sha256": "1e7033d61a8d5d60688ad26e2f15a311a4fd227827b356c93af5a734c46be01f"
    },
    "invocation-result.json": {
      "bytes": 1168,
      "git_blob": "a990b328c58d64c4445b7814fb0fc5aa97290d1e",
      "mode": 384,
      "sha256": "17670f66a0894a18e4a45b517196720a98b0badf40fa3725da83ac3cebd7bcda"
    },
    "invocation-start.json": {
      "bytes": 915,
      "git_blob": "33309a2f174802debb264cb2bf80746b862937a0",
      "mode": 384,
      "sha256": "40339230c16f48f16b05321bfe2d9794efa6d66b503cdaf3fd6a742c172a783e"
    },
    "model/attempt-ledger.jsonl": {
      "bytes": 626061,
      "git_blob": "ebdf181d85227b89bad16bbf4f8def722ba51dec",
      "mode": 384,
      "sha256": "8f21d4dca5b1c4dc50430cc011a948007fe655eb406388df67b55798ea46d2ec"
    },
    "model/case-inventory.json": {
      "bytes": 2151954,
      "git_blob": "07e0fc089f98ad9c88c4ec11a7ed98bfd50f5693",
      "mode": 384,
      "sha256": "bf53592c7b75abbc6a6195ac25ee2d336a1a37b96c7e565fb4289d436d1726f3"
    },
    "model/cases.jsonl.gz": {
      "bytes": 455899,
      "git_blob": "3a3f2405386cc5dff5664a8a05bf905125749d52",
      "mode": 384,
      "sha256": "b2b6ed9ff4693f3efc9bbd88070d5bca36c02c584a66fb4da2a26d995a9e994b"
    },
    "model/inputs/compatibility/linux-percpu-counter-compare-abi.json": {
      "bytes": 9603,
      "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce",
      "mode": 384,
      "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697"
    },
    "model/inputs/compatibility/linux-percpu-counter-compare-config-map.json": {
      "bytes": 4069,
      "git_blob": "02be3657ee89c693091f4635bb062144b58913af",
      "mode": 384,
      "sha256": "1f26e96c5398a53c27a85e2ca50c0e322dcb6ed14b56d63d60b7f7809653e103"
    },
    "model/inputs/compatibility/linux-percpu-counter-compare-source-relation.json": {
      "bytes": 15789,
      "git_blob": "0d5fc98515bafbdef6d73b84b42d5a62df5f870b",
      "mode": 384,
      "sha256": "207f0e4518d2b02ca81529d887170af00e629c3d3accacb3eccf8992ebe0a6c5"
    },
    "model/inputs/docs/linux-percpu-counter-compare.md": {
      "bytes": 8274,
      "git_blob": "e20f4b9ba83d9c23b42fa0584a999895ddb177eb",
      "mode": 384,
      "sha256": "924a6507a09267ebb8f25d08f0f50962e8cb8bcdd60fe44898741920b718cb58"
    },
    "model/inputs/src/linux_percpu_counter_compare.hepta": {
      "bytes": 9517,
      "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7",
      "mode": 384,
      "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5"
    },
    "model/inputs/tools/check_linux_percpu_counter_compare_source.py": {
      "bytes": 64084,
      "git_blob": "041c1b1e5fc370d2d3848a24a3bf88fed916edcb",
      "mode": 384,
      "sha256": "f042df5304c709c413c97b404e33b21e15ff428b9c54cd1bb17006c47f1d41b8"
    },
    "model/inputs/tools/check_linux_percpu_counter_read_source.py": {
      "bytes": 54095,
      "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa",
      "mode": 384,
      "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe"
    },
    "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/delivery-manifest.json": {
      "bytes": 9288,
      "git_blob": "504358f453c09d83cbb1abc7fa513b8080a54e6c",
      "mode": 384,
      "sha256": "a188f0058dd08476814dfcb9b43db1453abfe37f00b5d57e11b288fe0c1ce579"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
      "bytes": 86483,
      "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
      "mode": 384,
      "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-sum-abi.json": {
      "bytes": 14206,
      "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903",
      "mode": 384,
      "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
      "bytes": 10249,
      "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a",
      "mode": 384,
      "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
      "bytes": 5192,
      "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c",
      "mode": 384,
      "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/src/linux_percpu_counter_sum.hepta": {
      "bytes": 7509,
      "git_blob": "e28872288d33fec8e39065e8949f563e14586c33",
      "mode": 384,
      "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/cpumask.h": {
      "bytes": 41066,
      "git_blob": "4c8bb6953107d195916eaaa9c6b975298ffb51f2",
      "mode": 384,
      "sha256": "8cd3a731ac294cc140f922420180cbd553b1f5a77b8cd0fba5004e6d2cbc19ce"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/math.h": {
      "bytes": 6091,
      "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
      "mode": 384,
      "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-8180/repository-source-inventory.json": {
      "bytes": 1286,
      "git_blob": "f46feb525204a124df507c5a6f1a7243faca5130",
      "mode": 384,
      "sha256": "2aaf5fad2a848533da4527e47d998225a570f39af6d635e62cb92f2d7c2abb56"
    },
    "model/inputs/validation/linux-percpu-counter-compare-source-review-8180/independent-review.json": {
      "bytes": 19883,
      "git_blob": "3ecb61eb29571effffc7573f657ab7feaa6f58ef",
      "mode": 384,
      "sha256": "1e7033d61a8d5d60688ad26e2f15a311a4fd227827b356c93af5a734c46be01f"
    },
    "model/report.json": {
      "bytes": 22354,
      "git_blob": "82350c2e82440dd573066391075e0c0031d6b589",
      "mode": 384,
      "sha256": "654bcb69d8f6bf79a12d018ce168c211c048e721f3220c8c71e2e4a4f9d633ca"
    },
    "model/trace-record-index.json": {
      "bytes": 396206,
      "git_blob": "dd1045227807802a6d9a191791c3274dc9d22538",
      "mode": 384,
      "sha256": "6efea21bf0aadb4d199a10881625b9d5308ad4c5fbdfb2ee509b4f7051e92fa3"
    },
    "report.json": {
      "bytes": 36945,
      "git_blob": "cf2c1c3114d3a18776b450a36f68e064fce57036",
      "mode": 384,
      "sha256": "f7a651a15d5dec20037d868819e4c3a789193c2f4deaf667faa275e763913252"
    }
  },
  "ordinary_case_count": 2207,
  "raw_trace_identity": {
    "bytes": 10396263,
    "sha256": "127604f58f4f3aed923a99b2724cea35aa7889a93dd0d108c739d472b3852e7f"
  },
  "saved_statistics": {
    "HIA_calls_during_readback": 0,
    "all_original_row_bytes_reread": True,
    "all_roots_oracle_and_receipts_rechecked": True,
    "counters": {
      "alias_allocation_bytes_compared": 1536,
      "alias_rows": 6,
      "complete_postcall_allocation_bytes_compared": 369256,
      "maximum_depth": 2,
      "maximum_steps": 872,
      "ordinary_rows": 2207,
      "projection_calls": 2084,
      "steps": 1492725
    },
    "decisions": {
      "exact-equal": 41,
      "exact-greater": 472,
      "exact-lesser": 230,
      "precise-sum-required": 278,
      "rough-greater": 846,
      "rough-lesser": 217,
      "shape-refusal": 123
    },
    "phases": {
      "exact-complete-output": 12,
      "exact-mixed-full-width": 128,
      "exact-paired-shape-cases": 6,
      "exact-same-low32-full-high32-significance": 72,
      "exact-shape-before-compare-arithmetic": 12,
      "exact-shape-input": 20,
      "exact-shape-output": 12,
      "exact-signed-pairs": 225,
      "exact-signed-width-neighbors": 50,
      "exact-walking-input-bits": 256,
      "plan-complete-output": 16,
      "plan-ignored-upper32-batch-and-cpus": 144,
      "plan-mixed-full-width": 128,
      "plan-paired-shape-cases": 6,
      "plan-shape-before-compare-arithmetic": 12,
      "plan-shape-input": 36,
      "plan-shape-output": 19,
      "plan-signed-pairs": 225,
      "plan-strict-threshold": 216,
      "plan-unsigned32-product": 64,
      "plan-walking-input-bits": 512,
      "plan-wrapped-difference-minimum-and-C-open": 36
    },
    "rows": 2213,
    "sha256": "127604f58f4f3aed923a99b2724cea35aa7889a93dd0d108c739d472b3852e7f",
    "statuses": {
      "0": 2084,
      "1": 123
    },
    "uncompressed_bytes": 10396263
  }
}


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
    need(p["schema"] == "heptakernel.linux-percpu-counter-compare-saved-actual-pins.v1", "actual pins schema")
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
    need(type(p["members"]) is dict and len(p["members"]) == 64, "exact original CI archive membership")
    ci_inputs = {**FROZEN, REVIEW_PATH: FROZEN_REVIEW,
                 MODEL_ROOT_REVIEW_PATH: FROZEN_MODEL_ROOT_REVIEW, **CI_SOURCE_PINS}
    need(len(FROZEN) == 25 and len(ci_inputs) == 29, "twenty-five model and twenty-nine CI inputs")
    model_names = {"inputs/" + name for name in FROZEN} | set(MODEL_NAMES)
    expected_names = {"model/" + name for name in model_names}
    expected_names |= {"inputs/" + name for name in ci_inputs}
    expected_names |= {"driver.stdout", "driver.stderr", "invocation-start.json", "invocation-result.json", "report.json"}
    need(set(p["members"]) == expected_names, "exact sixty-four names; no extra source or executable")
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
    """Independent integer relation; no HIA xor ordering or instruction dispatch."""
    need(export in EXPORTS, "only the fixed comparison plan and exact snapshots")
    planner = export == PLAN_EXPORT
    required_input, required_output = (32, 16) if planner else (16, 8)
    if (len(payload), len(initial)) != (required_input, required_output):
        return {"status": 1, "output": initial, "reads": [],
                "decision": "shape-refusal", "projection": False}
    observed = little_words(payload)
    left_bits, right_bits = observed[:2]
    left = left_bits if left_bits < SIGN else left_bits - WORD
    right = right_bits if right_bits < SIGN else right_bits - WORD
    comparison = 1 if left > right else (-1 if left < right else 0)
    if not planner:
        return {"status": 0, "output": words_bytes((comparison,)), "reads": [0, 8],
                "decision": ("exact-greater" if comparison == 1 else
                             "exact-lesser" if comparison == -1 else "exact-equal"),
                "projection": True, "comparison": comparison}
    # Compute the modular bit-pattern first, then interpret the represented
    # signed result. Negation is also modulo64, so MIN remains negative.
    difference_bits = (left_bits - right_bits) % WORD
    difference = difference_bits if difference_bits < SIGN else difference_bits - WORD
    negative = difference < 0
    magnitude_bits = (-difference_bits) % WORD if negative else difference_bits
    magnitude = magnitude_bits if magnitude_bits < SIGN else magnitude_bits - WORD
    batch_bits = observed[2] & 0xFFFFFFFF
    online_bits = observed[3] & 0xFFFFFFFF
    product = (batch_bits * online_bits) & 0xFFFFFFFF
    fast = magnitude > product
    need(not fast or comparison != 0, "strict rough branch cannot report equality")
    result_words = (0, comparison) if fast else (1, 0)
    return {"status": 0, "output": words_bytes(result_words),
            "reads": [0, 8, 16, 24], "projection": True,
            "decision": (("rough-greater" if comparison == 1 else "rough-lesser")
                         if fast else "precise-sum-required"),
            "comparison": comparison, "difference_negative": negative,
            "strict_fast": fast, "signed_wrapped_difference": difference,
            "signed_wrapped_magnitude": magnitude, "unsigned32_product": product,
            "defined_C_arithmetic_domain": -SIGN < left - right < SIGN,
            "minimum_difference": difference == -SIGN}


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
    """Finite packed-number recipes only; no HIA or live capture during enumeration."""
    result, used = [], set()

    def add(export, phase, name, words=None, *, payload=None, output_bytes=None, output=None):
        need(export in EXPORTS, "one of the two fixed public compare projections")
        phase = ("plan-" if export == PLAN_EXPORT else "exact-") + phase
        key = phase + ":" + name
        need(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        need((words is None) != (payload is None), "one input representation")
        data = words_bytes(words) if words is not None else payload
        if output_bytes is None:
            output_bytes = 16 if export == PLAN_EXPORT else 8
        need(type(data) is bytes and 0 <= len(data) <= 256
                and type(output_bytes) is int and 0 <= output_bytes <= 64,
                "fully allocated small payloads")
        before = pattern(output_bytes, 0xA9) if output is None else output
        need(type(before) is bytes and len(before) == output_bytes, "exact initial output bytes")
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": before})

    edges = (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000,
             SIGN - 2, SIGN - 1, SIGN, SIGN + 1, MASK - 1, MASK,
             0x0123456789ABCDEF, 0xFEDCBA9876543210)
    for export in EXPORTS:
        for count in edges:
            for rhs in edges:
                words = (count, rhs, 32, 4) if export == PLAN_EXPORT else (count, rhs)
                add(export, "signed-pairs", f"c-{count}-r-{rhs}", words)

    products = ((0, 0), (1, 1), (1, 2), (32, 1), (32, 4),
                (0xFFFF, 0xFFFF), (0x10000, 0x10000), (0x7FFFFFFF, 2),
                (0x80000000, 2), (0xFFFFFFFF, 1), (0xFFFFFFFF, 2),
                (0xFFFFFFFF, 0xFFFFFFFF))
    for pair_index, (batch, cpus) in enumerate(products):
        threshold = (batch * cpus) % (1 << 32)
        for delta in (-1, 0, 1):
            for direction in (-1, 1):
                for center in (0, 1 << 32, -(1 << 32)):
                    count = center + direction * (threshold + delta)
                    add(PLAN_EXPORT, "strict-threshold",
                        f"p-{pair_index}-d-{delta}-s-{direction}-c-{center}",
                        (count, center, batch, cpus))

    differences = ((SIGN, 0), (0, SIGN), (SIGN - 1, MASK),
                   (MASK, SIGN - 1), (SIGN, MASK), (SIGN - 1, SIGN),
                   (SIGN, 1), (SIGN + 1, SIGN - 1),
                   (MASK, 1), (0, MASK), (1, MASK), (SIGN - 1, SIGN + 1))
    for index, (count, rhs) in enumerate(differences):
        for batch, cpus in ((0, 0), (32, 4), (0xFFFFFFFF, 0xFFFFFFFF)):
            add(PLAN_EXPORT, "wrapped-difference-minimum-and-C-open",
                f"i-{index}-b-{batch}-n-{cpus}", (count, rhs, batch, cpus))

    lows = (0, 1, 2, 31, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
    for batch in lows:
        for cpus in lows:
            add(PLAN_EXPORT, "unsigned32-product", f"b-{batch}-n-{cpus}",
                (127, MASK, batch, cpus))
    highs = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
    for high_batch in highs:
        for high_cpus in highs:
            for low_batch, low_cpus in ((0, 0), (1, 0xFFFFFFFF),
                                       (0x80000000, 2), (0xFFFFFFFF, 0xFFFFFFFF)):
                add(PLAN_EXPORT, "ignored-upper32-batch-and-cpus",
                    f"hb-{high_batch}-hn-{high_cpus}-b-{low_batch}-n-{low_cpus}",
                    (9, (-9) & MASK, (high_batch << 32) | low_batch,
                     (high_cpus << 32) | low_cpus))

    for export in EXPORTS:
        baseline = (0x0123456789ABCDEF, 0xFEDCBA9876543210, 32, 4) if export == PLAN_EXPORT else (
                    0x0123456789ABCDEF, 0xFEDCBA9876543210)
        for word_index in range(len(baseline)):
            for bit in range(64):
                for inverted in (False, True):
                    words = list(baseline)
                    words[word_index] = MASK ^ (1 << bit) if inverted else 1 << bit
                    add(export, "walking-input-bits", f"w-{word_index}-b-{bit}-i-{int(inverted)}",
                        tuple(words))

    for high_count in highs:
        for high_rhs in highs:
            for low in (0, 0xFFFFFFFF):
                add(EXACT_EXPORT, "same-low32-full-high32-significance",
                    f"hc-{high_count}-hr-{high_rhs}-l-{low}",
                    ((high_count << 32) | low, (high_rhs << 32) | low))
    for boundary in (0, 1 << 31, 1 << 32, SIGN, MASK):
        for delta in (-2, -1, 0, 1, 2):
            value = (boundary + delta) & MASK
            for slot in (0, 1):
                words = (value, boundary) if slot == 0 else (boundary, value)
                add(EXACT_EXPORT, "signed-width-neighbors",
                    f"b-{boundary}-d-{delta}-s-{slot}", words)

    complete = {
        PLAN_EXPORT: ((0, 0, 32, 4), (129, 0, 32, 4), (MASK, 0, 0, 0), (SIGN, 0, 1, 1)),
        EXACT_EXPORT: ((0, 0), (SIGN - 1, SIGN), (SIGN, SIGN - 1))}
    for export in EXPORTS:
        size = 16 if export == PLAN_EXPORT else 8
        for index, words in enumerate(complete[export]):
            for octet in (0, 0xFF, 0x39, 0xA6):
                add(export, "complete-output", f"i-{index}-p-{octet}",
                    words, output=bytes([octet]) * size)

    state = 0xC0A17EAD8180F01D
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        return state
    for export in EXPORTS:
        for index in range(128):
            width = 4 if export == PLAN_EXPORT else 2
            add(export, "mixed-full-width", str(index),
                tuple(random_word() for unused in range(width)))

    for export in EXPORTS:
        wanted_input, wanted_output = (32, 16) if export == PLAN_EXPORT else (16, 8)
        input_sizes = tuple(range(wanted_input + 2)) + (64, 128, 256) if export == PLAN_EXPORT else (
                      tuple(range(wanted_input + 2)) + (32, 64, 256))
        output_sizes = tuple(range(wanted_output + 2)) + (32, 64) if export == PLAN_EXPORT else (
                       tuple(range(wanted_output + 2)) + (16, 32, 64))
        for size in input_sizes:
            if size != wanted_input:
                add(export, "shape-input", str(size), payload=pattern(size, 0x62))
        initial_words = (SIGN, 0, 0xFFFFFFFF, 0xFFFFFFFF) if export == PLAN_EXPORT else (SIGN, 0)
        for size in output_sizes:
            if size != wanted_output:
                add(export, "shape-output", str(size), initial_words, output_bytes=size)
        paired = ((0, 0), (wanted_input - 1, wanted_output), (wanted_input, 0),
                  (wanted_input + 1, wanted_output - 1), (wanted_input, wanted_output + 1),
                  (wanted_input * 2, wanted_output * 2))
        for in_size, out_size in paired:
            add(export, "paired-shape-cases", f"{in_size}-{out_size}",
                payload=pattern(in_size, 0x71), output_bytes=out_size)
        for count in (0, SIGN - 1, SIGN, MASK):
            words = (count, MASK, 0x10000, 0x10000) if export == PLAN_EXPORT else (count, MASK)
            for out_size in (0, wanted_output - 1, wanted_output + 1):
                add(export, "shape-before-compare-arithmetic", f"v-{count}-out-{out_size}",
                    words, output_bytes=out_size)
    return result


def case_plan(case):
    expected = numeric_expectation(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"], "expected_read_word_offsets": expected["reads"],
            "projection_used": expected["projection"]}


RECEIPT_KEYS = {
    "steps", "step_limit", "maximum_call_depth", "call_depth_limit",
    "function_entries", "block_entries", "operation_counts", "branch_counts",
    "buffer_byte_reads", "buffer_byte_writes", "written_positions",
    "loans_created", "loans_ended", "access_event_sha256",
}
SOURCE_FUNCTIONS = {PLAN_EXPORT, EXACT_EXPORT, "data_rlimit_read_word", "data_rlimit_write_word"}
SOURCE_OPERATIONS = {
    "buffer.len", "buffer.load", "buffer.store", "const", "compare.eq", "compare.lt",
    "compare.ge", "bool.and", "call", "int.cast", "int.add.wrap", "int.sub.wrap",
    "int.mul.wrap", "int.shr.checked", "int.shl.checked", "bit.or", "bit.xor",
}



def positive_counter(value, label):
    need(type(value) is dict and all(type(k) is str for k in value), label + " map")
    for count in value.values():
        natural(count, 2000000, label + " count")
        need(count > 0, label + " positive canonical count")
    return value


def saved_receipt(receipt, export, payload, initial, expected, alias=False):
    # Fixed-source count identities on saved data, never instruction dispatch.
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
         "saved roles belong to the fixed four-function ordinary source")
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
    need(export in EXPORTS, "one of the two original comparison entries")
    observed_access = access_expectation(payload, expected)
    for key, value in observed_access.items():
        need(receipt[key] == value, "whole original ordered access projection: " + key)
    need(ops.get("buffer.load", 0) == sum(observed_access["buffer_byte_reads"].values())
         and ops.get("buffer.store", 0) == sum(observed_access["buffer_byte_writes"].values()),
         "byte operations equal saved read/write events")
    wanted_functions = {export: 1}
    wanted_blocks = {export + ".shape": 1}
    wanted_branches = {}
    if expected["status"] == 1:
        need(expected["projection"] is False, "no payload access on shape refusal")
        wanted_blocks[export + ".refused"] = 1
        wanted_branches[export + ".shape:false"] = 1
        wanted_ops = {"buffer.len": 2, "const": 3, "compare.eq": 2, "bool.and": 1}
        depth, steps = 1, 13
    else:
        need(expected["status"] == 0 and expected["projection"] is True,
             "only admitted-shape success or shape refusal")
        planner = export == PLAN_EXPORT
        read_calls, write_calls = (4, 2) if planner else (2, 1)
        wanted_functions.update({"data_rlimit_read_word": read_calls,
                                 "data_rlimit_write_word": write_calls})
        wanted_blocks.update({export + ".capture": 1, export + ".publish": 1})
        wanted_branches[export + ".shape:true"] = 1
        # These are the complete original byte-helper operation multiplicities:
        # read_word contributes100 body operations/19 blocks/139 ticks;
        # write_word contributes92 body operations/19 blocks/131 ticks.
        read_body = {
            "const": 27, "compare.lt": 9, "int.add.wrap": 16, "int.cast": 16,
            "int.mul.wrap": 8, "buffer.load": 8, "int.shl.checked": 8, "bit.or": 8}
        write_body = {
            "const": 27, "compare.lt": 9, "int.add.wrap": 16, "int.cast": 16,
            "int.mul.wrap": 8, "int.shr.checked": 8, "buffer.store": 8}
        wanted_ops = {}
        for body, calls in ((read_body, read_calls), (write_body, write_calls)):
            for operation, count in body.items():
                wanted_ops[operation] = wanted_ops.get(operation, 0) + calls * count
        if planner:
            negative = expected["difference_negative"]
            fast = expected["strict_fast"]
            wanted_blocks[export + (".negative_difference" if negative else ".nonnegative_difference")] = 1
            wanted_blocks[export + ".threshold"] = 1
            wanted_branches[export + (".capture:true" if negative else ".capture:false")] = 1
            wanted_branches[export + (".threshold:true" if fast else ".threshold:false")] = 1
            if fast:
                greater = expected["comparison"] > 0
                wanted_blocks[export + ".rough_compare"] = 1
                wanted_blocks[export + (".greater" if greater else ".lesser")] = 1
                wanted_branches[export + (".rough_compare:true" if greater else ".rough_compare:false")] = 1
            else:
                wanted_blocks[export + ".exact_required"] = 1
            public_body = {
                "const": 13 + int(negative) + int(fast), "buffer.len": 2,
                "compare.eq": 2, "bool.and": 1, "call": 6, "int.cast": 3,
                "int.mul.wrap": 1, "int.sub.wrap": 1 + int(negative), "compare.ge": 1,
                "bit.xor": 2 + 2 * int(fast), "compare.lt": 1 + int(fast)}
            steps = 864 + 2 * int(negative) + 6 * int(fast)
        else:
            greater, lesser = expected["comparison"] > 0, expected["comparison"] < 0
            wanted_branches[export + (".capture:true" if greater else ".capture:false")] = 1
            if greater:
                wanted_blocks[export + ".greater"] = 1
            else:
                wanted_blocks[export + ".not_greater"] = 1
                wanted_blocks[export + (".lesser" if lesser else ".equal")] = 1
                wanted_branches[export + (".not_greater:true" if lesser else ".not_greater:false")] = 1
            public_body = {
                "const": 8, "buffer.len": 2, "compare.eq": 2, "bool.and": 1,
                "call": 3, "bit.xor": 2, "compare.lt": 1 + int(not greater)}
            steps = 437 if greater else 440
        for operation, count in public_body.items():
            wanted_ops[operation] = wanted_ops.get(operation, 0) + count
        depth = 2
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
         and row["projection_used"] is expected["projection"], "saved original prediction agrees with independent math")
    need(row["readonly_input_unchanged"] is True and row["all_actual_guards_retained"] is True
         and row["separate_python_allocations"] is True, "saved declared ordinary-root scope")
    compared = len(before[0]) + len(before[1])
    need(row["complete_postcall_allocation_bytes_compared"] == compared, "complete saved byte count")
    saved_receipt(row["source_model_receipt"], case["export"], payload, initial, expected)
    return expected, compared


def alias_row(row, offset, index):
    export = EXPORTS[offset // 3]
    variant = ("same-start", "one-byte-tail", "one-byte-head")[offset % 3]
    name = ("plan:" if export == PLAN_EXPORT else "exact:") + variant
    input_bytes, output_bytes = (32, 16) if export == PLAN_EXPORT else (16, 8)
    output_at = {"same-start": 64, "one-byte-tail": 64 + input_bytes - 1,
                 "one-byte-head": 64 - output_bytes + 1}[variant]
    before = pattern(256, 0xB7)
    need(row["kind"] == "preentry-alias" and row["index"] == index
         and row["name"] == name and row["export"] == export
         and row["variant"] == variant and row["status"] == "PREENTRY_CONTRACT_REFUSAL",
         "fixed six alias records")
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
            name = ("plan:" if export == PLAN_EXPORT else "exact:") + variant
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
        need(len(members) < 64 and header[257:263] == b"ustar\0"
             and header[263:265] == b"00" and header[156:157] in (b"0", b"\0"),
             "only the sixty-four expected USTAR regular members")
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
         and artifact["name"] == "linux-percpu-counter-compare-source-model-ci", "original artifact belongs to exact run")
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
    need(report["schema"] == "heptakernel.linux-percpu-counter-compare-source-model.v1"
         and report["status"] == "SOURCE_MODEL_NUMERIC_PASS", "original positive model report")
    n = pins["ordinary_case_count"]
    need(report["ordinary_case_count"] == n and report["actual_invocations"] == {
        "attempts": n + 6, "returns": n, "source_entries": n, "preentry_refusals": 6},
        "actual ordinary returns and pre-entry refusals remain distinct")
    need(report["source"] == FROZEN[SUBJECT_PATH] and report["source_input_count"] == 25
         and report["source_inputs"] == FROZEN, "complete fixed original model source set")
    core = report["original_source_model"]
    need(core == {"path": CORE_PATH, **FROZEN[CORE_PATH],
                  "loaded_from_same_verified_raw_bytes": True, "cached_project_code_loaded": False,
                  "modified": False, "step_limit": 2000000, "call_depth_limit": 32},
         "unchanged original source model identity and limits")
    structure = report["source_structure_from_original_parser"]
    for key, count in {"functions": 4, "blocks": 27, "statements": 121,
                       "internal_call_sites": 9, "imports": 0}.items():
        need(structure[key] == count, "saved original parser observation, without rerunning parser")
    need(report["source_parser_calls"] == 1 and report["private_export_calls"] == 0,
         "historical one parser and no private export calls")
    for key in ("source_model_access_event_replaced", "source_model_subclassed",
                "source_model_profile_hook_used", "original_source_or_limits_changed",
                "runtime_activation", "genuine_accounting_observed",
                 "live_CPU_or_lock_authority_authenticated", "live_SMP_or_atomicity_qualified",
                 "actual_percpu_or_vm_committed_as_publication",
                 "actual_READ_ONCE_or_atomic_read_qualified",
                 "actual_count_producer_authenticated", "actual_configuration_authenticated",
                 "actual_caller_export_selection_qualified", "live_lock_IRQ_migration_qualified",
                 "actual_counter_update", "actual_precise_sum_fallback_performed",
                 "actual_sum_capture_authority_authenticated", "actual_batch_observation_authenticated",
                 "actual_num_online_cpus_authenticated", "actual_C_abs_MIN_equivalence",
                 "actual_C_signed_overflow_equivalence"):
        need(report[key] is False, "original unmodified numeric-only boundary: " + key)
    for key in ("complete_input_and_output_byte_transcript", "preentry_alias_refusals_are_not_HIA_returns",
                "complete_input_readback", "complete_artifact_readback", "route1_placeholder_is_not_equality"):
        need(report[key] is True, "original complete-data observation: " + key)
    for key in ("compiler_invocations", "linker_invocations", "native_subject_entries",
                "native_libraries_loaded", "native_prelink_entries", "provider_entries", "guest_entries"):
        need(type(report[key]) is int and report[key] == 0, "original zero execution boundary: " + key)
    need(report["full_linux_acceptance"] == "HOLD"
         and report["complete_original_receipts_saved"] == n + 6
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
    need(ci["schema"] == "heptakernel.linux-percpu-counter-compare-source-model-ci.v1"
         and ci["status"] == "PASS", "positive original CI wrapper receipt")
    need(ci["repository"] == REPOSITORY and ci["source_commit"] == pins["source_commit"]
         and ci["source_ref"] == "refs/heads/" + BRANCH, "original CI source relation")
    need(ci["source_input_count"] == 29 and ci["inputs"] == ci_sources, "all twenty-nine CI input identities")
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
    need(ci["artifacts_excluding_ci_report"] == all_other and len(all_other) == 63,
         "all sixty-three original CI artifacts excluding its report")
    for member, key in (("driver.stdout", "stdout"), ("driver.stderr", "stderr"),
                        ("invocation-start.json", "invocation_start"),
                        ("invocation-result.json", "invocation_result")):
        need(ci[key] == identity(members[member]), "original command or invocation identity")
    need(members["driver.stderr"] == b"", "original successful driver stderr is empty")
    start = exact_json(members["invocation-start.json"])
    result = exact_json(members["invocation-result.json"])
    need(start["schema"] == "heptakernel.percpu-counter-compare-model-invocation-start.v1"
         and start["driver"] == FROZEN[DRIVER_PATH] and start["process_start_not_yet_observed"] is True,
         "actual pre-spawn observation is not falsely promoted")
    need(result["schema"] == "heptakernel.percpu-counter-compare-model-invocation-result.v1"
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
         and argv[8] == root + "/build/linux-percpu-counter-compare-source-model-ci/run/model",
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
            "event": "percpu-counter-compare-source-progress", "completed_ordinary_returns": completed,
            "observed_source_entries": completed, "recorded_rows": completed},
            "real cumulative original progress only")
    final = exact_json(stdout[-1].encode("ascii"))
    need(final == {"status": model["status"], "report": argv[8] + "/report.json",
                   "report_identity": identity(members["model/report.json"]),
                   "actual_invocations": model["actual_invocations"]},
         "final original driver stdout belongs to the complete model report")
    return {"driver_starts": 1, "driver_exit_code": 0,
            "original_model_ordinary_returns": model["ordinary_case_count"],
            "original_preentry_alias_refusals": 6, "all_64_original_members_bound": True}



def inspect_saved_trace(members, model, pins, cases, checked_stream):
    inventory_raw = members["model/case-inventory.json"]
    inventory = exact_json(inventory_raw)
    n = len(cases)
    need(n == pins["ordinary_case_count"] and 0 < n <= MAX_CASES,
         "exact future bound count versus mechanically retained pure fixture enumeration")
    public_cases = [case_plan(case) for case in cases]
    expected_inventory = {"schema": "heptakernel.linux-percpu-counter-compare-source-inputs.v1",
                          "ordinary_case_count": n, "preentry_alias_attempts": 6,
                          "cases": public_cases, "subject_execution_during_enumeration": 0}
    need(inventory == expected_inventory and inventory_raw == pretty(expected_inventory),
         "entire saved fixture inventory equals the original pure arithmetic input recipe")
    index = exact_json(members["model/trace-record-index.json"])
    need(type(index) is dict and set(index) == {"schema", "rows"}
         and index["schema"] == "heptakernel.complete-trace-row-identities.v1"
         and type(index["rows"]) is list and len(index["rows"]) == n + 6,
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
        for index_number in range(n + 6):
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
                stats["projection_calls"] += int(expected["projection"])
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
                print(json.dumps({"event": "saved-percpu-counter-compare-records-reviewed",
                                  "completed_saved_records": checked_rows, "new_HIA_entries": 0},
                                 sort_keys=True), flush=True)
        need(stream.read(1) == b"", "no omitted or extra original trace records")
    observed_summary = {
        "rows": n + 6, "uncompressed_bytes": len(plain),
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
    ledger = {"events": 2 * (n + 6), "identity": identity(ledger_raw), "complete_raw_equality": True}
    need(model["attempt_ledger_readback"] == ledger, "independent exact attempt ledger projection")
    return {"ordinary_records": n, "preentry_alias_records": 6,
            "all_saved_records": n + 6, "original_summary_recomputed": observed_summary,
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
                "archive": identity(packed), "original_member_count": 64,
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
        need(len(source_raw) == 29, "complete original CI source closure")
        review = exact_json(source_raw[REVIEW_PATH])
        need(review["schema"] == "heptakernel.linux-percpu-counter-compare-campaign-independent-review.v1"
             and review["status"] == "STATIC_SOURCE_REVIEW_PASS" and review["blocking_findings"] == [],
             "fixed complete source review")
        need({key: review["candidate"][key] for key in ("bytes", "sha256", "git_blob")}
             == FROZEN[DRIVER_PATH], "source review covers exact original model driver")
        model_root_review = exact_json(source_raw[MODEL_ROOT_REVIEW_PATH])
        need(model_root_review["schema"] == "heptakernel.linux-percpu-counter-compare-campaign-root-review.v1"
             and model_root_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
             and model_root_review["blocking_findings"] == []
             and {key: model_root_review["candidate"][key] for key in ("bytes", "sha256", "git_blob")}
                 == FROZEN[DRIVER_PATH],
             "exact original model root review remains one of the twenty-nine CI sources")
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
        need(manifest == {"schema": "heptakernel.linux-percpu-counter-compare-model-ci-archive.v1",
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
            "schema": "heptakernel.linux-percpu-counter-compare-saved-data-review.v1",
            "status": "SAVED_DATA_NUMERIC_REVIEW_PASS",
            "official_success": official, "original_CI_receipt": identity(members["report.json"]),
            "original_model_receipt": identity(members["model/report.json"]),
            "archive": archive, "log_exports": log_headers, "final_original_log_summary": final_log,
            "original_source_inputs": original_source_ids, "original_source_input_count": 29,
            "original_model_root_review": identity(source_raw[MODEL_ROOT_REVIEW_PATH]),
            "raw_evidence_inputs": evidence_ids, "reviewer_source": identity(own_raw),
            "original_CI_wrapper_summary": ci_summary, "saved_data": completed,
            "checked_records": identity(checked_raw),
            "all_original_source_and_evidence_bytes_reread": True,
            "original_JSON_or_trace_bytes_modified": False,
            "source_fixture_recipe": "Exact finite input recipe under five transparent textual substitutions; no dynamic extraction or original module loading.",
            "independent_integer_oracle": "Independently interpret full signed64 left/right; compute low32 unsigned product modulo2^32, modular difference and modular magnitude interpreted as signed64, then strict greater-than threshold and direct signed three-way comparison. No HIA XOR-ordering helper or dispatcher.",
            "access_review_scope": "Saved original SHA256 receipt compared with an independently derived ordered byte schedule and complete pre/post roots. No physical access observation is claimed.",
            "receipt_review_scope": "Independently combine complete original read/write helper multiplicities with each fixed public path; shape13, plan864+2*negative+6*fast, exact437 if greater else440, and full function/block/body/terminator tick identity. No HIA parser, dispatcher or new language validator.",
            "new_HIA_parser_calls": 0, "new_HIA_source_model_calls": 0, "original_driver_calls": 0,
            "author_calls": 0, "compiler_calls": 0, "linker_calls": 0, "native_subject_entries": 0,
            "native_libraries_loaded": 0, "provider_entries": 0, "guest_entries": 0,
            "runtime_activation": False, "genuine_accounting_observed": False,
            "live_CPU_or_lock_authority_authenticated": False,
            "live_SMP_or_atomicity_qualified": False,
            "actual_percpu_or_vm_committed_as_publication": False,
            "actual_READ_ONCE_or_atomic_read_qualified": False,
            "actual_count_producer_authenticated": False,
            "actual_configuration_authenticated": False,
            "actual_caller_export_selection_qualified": False,
            "live_lock_IRQ_migration_qualified": False,
            "actual_counter_update": False,
            "actual_precise_sum_fallback_performed": False,
            "actual_sum_capture_authority_authenticated": False,
            "actual_batch_observation_authenticated": False,
            "actual_num_online_cpus_authenticated": False,
            "actual_C_abs_MIN_equivalence": False,
            "actual_C_signed_overflow_equivalence": False,
            "route1_placeholder_is_not_equality": True,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Only the saved finite ordinary source-model transcript is rechecked.",
                "A successful saved-data review is not original compiler, machine-code, live MM, authority or runtime qualification.",
                "The plan and exact exports are closed snapshot components, tested separately in the retained original finite campaign.",
                "Plan route1 requests an actual raw precise sum; its zero placeholder is not evidence of equality.",
                "No actual precise-sum capture or fallback caller is performed or proved; a positive-clamped sum is not a substitute.",
                "The UP caller selects exact directly; neither UP/SMP configuration nor caller selection is authenticated.",
                "Low32 batch and online-CPU bits multiply as unsigned32 with modulo2^32; all64 signed count/rhs bits remain significant.",
                "Wrapping signed subtraction and S64_MIN magnitude remain defined HIA extensions; original C overflow/abs-MIN target equivalence is OPEN.",
                "Bytewise saved captures do not authenticate READ_ONCE, a momentary CPU count, locks, migration guards or live count producers.",
                "No actual CPU, task/MM lifetime, atomic read, live counter update, publication or source runtime activation is established.",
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
            "schema": "heptakernel.linux-percpu-counter-compare-saved-data-review-failure.v1",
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
