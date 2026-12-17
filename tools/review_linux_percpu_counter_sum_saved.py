#!/usr/bin/env python3
"""Read only frozen saved per-CPU captured-sum evidence.

SOURCE-ONLY ACTUAL-BOUND CANDIDATE: the completed original CI evidence is fixed.
No original source model, parser, campaign, author, compiler, linker, library or
target entry is imported or run. This candidate has not been executed. The exact
original evidence is checked before creating outputs or building numeric cases.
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

OWN_PATH = "tools/review_linux_percpu_counter_sum_saved.py"
DRIVER_PATH = "tools/check_linux_percpu_counter_sum_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_percpu_counter_sum.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-sum-abi.json"
RELATION_PATH = "compatibility/linux-percpu-counter-sum-source-relation.json"
REVIEW_PATH = "validation/linux-percpu-counter-sum-model-source-8180/independent-review.json"
MODEL_ROOT_REVIEW_PATH = "validation/linux-percpu-counter-sum-model-source-8180/root-review.json"
CI_ROOT_REVIEW_PATH = "validation/linux-percpu-counter-sum-source-model-ci-8180/root-source-review.json"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
SUM_EXPORT = "native_linux_percpu_counter_sum_smp_snapshot"
POSITIVE_EXPORT = "native_linux_percpu_counter_sum_positive_smp_snapshot"
EXPORTS = (SUM_EXPORT, POSITIVE_EXPORT)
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
FILE_MARK = "HEPTAKERNEL_PERCPU_COUNTER_SUM_MODEL_FILE_V1 "
PART_MARK = "HEPTAKERNEL_PERCPU_COUNTER_SUM_MODEL_PART_V1 "

# All ordinary source inputs are data only; neither Python nor HIA is loaded.
FROZEN = json.loads(r'''{
  "src/linux_percpu_counter_sum.hepta": {
    "bytes": 7509,
    "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be",
    "git_blob": "e28872288d33fec8e39065e8949f563e14586c33"
  },
  "compatibility/linux-percpu-counter-sum-abi.json": {
    "bytes": 14206,
    "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869",
    "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903"
  },
  "compatibility/linux-percpu-counter-sum-config-map.json": {
    "bytes": 11469,
    "sha256": "edeefc8f38c8f2aee2fbb8129ec9b15f1e85c2d71678d7dc4deb92f95631f025",
    "git_blob": "51aee56e0b6290568d334038a07977bf3a7cbb59"
  },
  "compatibility/linux-percpu-counter-sum-source-relation.json": {
    "bytes": 36224,
    "sha256": "245efd1a86ec4707659b0aecb055fd8c51fa0451112f0d1a5c15b578773547f9",
    "git_blob": "f01aa7e259a29974f6fa75762b0dd973e7854896"
  },
  "validation/linux-percpu-counter-sum-source-8180/repository-source-inventory.json": {
    "bytes": 76866,
    "sha256": "1b35d519c80478aa79a3f372343dd23df5ff40279b59f810a999702712dfb97a",
    "git_blob": "9cc35ffa63cb57d3371f487eed8dc1b5bc44b883"
  },
  "docs/linux-percpu-counter-sum.md": {
    "bytes": 9860,
    "sha256": "b902f6e17b92347bd8accc0e3baf3eabb213a59c66a2d425e4e5d0206ab3440d",
    "git_blob": "ad2843901cec13346b651686000525afd00ddf21"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
    "bytes": 5192,
    "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
    "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-read-abi.json": {
    "bytes": 9810,
    "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee",
    "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_commit_policy.hepta": {
    "bytes": 17426,
    "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a",
    "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "validation/linux-percpu-counter-sum-source-8180/delivery-manifest.json": {
    "bytes": 15757,
    "sha256": "dd89a4fefc3ca89ee3fd236f13097ef00bd1466a32381ff499acf5bd53d38e00",
    "git_blob": "7bffe89746064b2c055e0dbc5712101484dc2bb3"
  },
  "validation/linux-percpu-counter-sum-source-review-8180/independent-review.json": {
    "bytes": 14719,
    "sha256": "f2ebc0f2a3775cd851ee426b973f089ba507bddd11815150a0bf8ac1f3668e5f",
    "git_blob": "5dd03f5aad19a71bcde4ca589b5eb709c572935a"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "tools/check_linux_percpu_counter_read_source.py": {
    "bytes": 54095,
    "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe",
    "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa"
  },
  "tools/check_linux_percpu_counter_fold_source.py": {
    "bytes": 50948,
    "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3",
    "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd"
  },
  "tools/check_linux_percpu_counter_sum_source.py": {
    "bytes": 63921,
    "sha256": "a810f93c6497195b1bea244055d0168448fb79cafe392617258fea3a32acc222",
    "git_blob": "184b9bd32ad4343f103474485833dc3b8ec57ec9"
  }
}''')
FROZEN_REVIEW = {
    "bytes": 10216,
    "sha256": "77ad2aa87eb447b562ca1a1e165f7856dbc29627232d63042d42de823b1a34b1",
    "git_blob": "ab1ed48331472d691e55f11dba463f6326526f2b"
}
FROZEN_MODEL_ROOT_REVIEW = {
    "bytes": 24656,
    "sha256": "814d8c421d16e08eb6d2a2484437b734edf8424cbd2f493185b10094ab3e39ae",
    "git_blob": "8bcc916074d77f1a6580ed421907fa34208047da"
}
FROZEN_CI_ROOT_REVIEW = {
    "bytes": 21916,
    "sha256": "ba7c40b466fa410951a26e26eb28a92d6510515c32a6d2ee0a9c387e81894c58",
    "git_blob": "aa9cb48101236ad678238cda14e97d97ce424557"
}

# Exact CI bytes and their static root review are data only. The additional
# root review is not retroactively claimed as a member of the original CI run.
CI_SOURCE_PINS = {
    "tools/check_linux_percpu_counter_sum_source_ci.py": {
        "bytes": 39227,
        "sha256": "8449e037dbf5edf1c41503ea9a4832d86deb779f4b81b8373e97bc366f1c284a",
        "git_blob": "2b15298406db1105531f08a0c908d7da1f78dceb"
    },
    ".github/workflows/linux-percpu-counter-sum-source-model.yml": {
        "bytes": 5562,
        "sha256": "bb40f3df10fe23f900cceb2cbbb7ea86034795ff4e36e46ac9ce6ceaa1714e08",
        "git_blob": "8807a70b036602cb97269dd2a1aa0cdd39b8926c"
    }
}

# Set only in a later independently reviewed revision after the real run.
# Required schema and exact keys are checked by actual_pins() before I/O.
ACTUAL_PINS = json.loads(r'''{
  "schema": "heptakernel.linux-percpu-counter-sum-saved-actual-pins.v1",
  "run_id": 50045657577,
  "job_id": 154278893260,
  "source_commit": "cec6cd5f23ccb27dede82e4f2da8c19f35630b81",
  "run_attempt": 1,
  "workflow_path": ".github/workflows/linux-percpu-counter-sum-source-model.yml",
  "evidence_files": {
    "api-run.json": {
      "bytes": 13813,
      "sha256": "d07c3bd0f82ad86543a69dd44fc6ab806f74a8d6b19f722aaad7196247115855",
      "git_blob": "580cb6e3e17187864b6b84bb91531d7fdaec9339"
    },
    "api-jobs.json": {
      "bytes": 2970,
      "sha256": "808dad8ab159522483f01fb9af195a5b80669c806c0f8194afe3f19df9f2c97a",
      "git_blob": "a20f83e1b08c4848d1393b1ff075abc80680b126"
    },
    "api-artifacts.json": {
      "bytes": 789,
      "sha256": "bc7b0319e0bb92ae11768ed86e159ebe6cda3aebab16ff27114cb1d8b332baba",
      "git_blob": "f3437476d2755e1f264f03d9447b642afc0d3117"
    },
    "job.log": {
      "bytes": 2054085,
      "sha256": "3b5a6a79fbfdbaf5cc4c07297fbe922b858bb54aeccc9e6f518480431365ffd7",
      "git_blob": "d5af9a2f094b32eeefcbcce0429ff402751c8c1c"
    },
    "archive-manifest.json": {
      "bytes": 18792,
      "sha256": "0c5e552e12df948e16de6c48022ce9517f7c38d6664e3ed4496d0252ba3e4aea",
      "git_blob": "fb4527fb748a8e908584244ed926f513a4cd0bdc"
    },
    "evidence.tar.gz.b64": {
      "bytes": 1842465,
      "sha256": "e99d675adea5659f6e1605cee1eec872b59e093edd8a24b1f119a50cf5a7a91c",
      "git_blob": "214cef4fca275e3ff09df949166ed5e8c89cafa9"
    }
  },
  "archive": {
    "bytes": 1381848,
    "git_blob": "9ede5df25d4e70042e521191c672f0ddfba8f403",
    "sha256": "ddf70adbe52734bb31c22d66140738fa722bc40e77ada3c3d13905e80c49cede"
  },
  "members": {
    "driver.stderr": {
      "bytes": 0,
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
      "mode": 384,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "driver.stdout": {
      "bytes": 5683,
      "git_blob": "7edc8a9c260b84c3cb6341db8079c6ae334f76e5",
      "mode": 384,
      "sha256": "a58662d30863ce1a2462676242437e491ac05dfd3e41b0a8a8a0813e7a4ba85d"
    },
    "inputs/.github/workflows/linux-percpu-counter-sum-source-model.yml": {
      "bytes": 5562,
      "git_blob": "8807a70b036602cb97269dd2a1aa0cdd39b8926c",
      "mode": 384,
      "sha256": "bb40f3df10fe23f900cceb2cbbb7ea86034795ff4e36e46ac9ce6ceaa1714e08"
    },
    "inputs/compatibility/linux-percpu-counter-sum-abi.json": {
      "bytes": 14206,
      "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903",
      "mode": 384,
      "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869"
    },
    "inputs/compatibility/linux-percpu-counter-sum-config-map.json": {
      "bytes": 11469,
      "git_blob": "51aee56e0b6290568d334038a07977bf3a7cbb59",
      "mode": 384,
      "sha256": "edeefc8f38c8f2aee2fbb8129ec9b15f1e85c2d71678d7dc4deb92f95631f025"
    },
    "inputs/compatibility/linux-percpu-counter-sum-source-relation.json": {
      "bytes": 36224,
      "git_blob": "f01aa7e259a29974f6fa75762b0dd973e7854896",
      "mode": 384,
      "sha256": "245efd1a86ec4707659b0aecb055fd8c51fa0451112f0d1a5c15b578773547f9"
    },
    "inputs/docs/linux-percpu-counter-sum.md": {
      "bytes": 9860,
      "git_blob": "ad2843901cec13346b651686000525afd00ddf21",
      "mode": 384,
      "sha256": "b902f6e17b92347bd8accc0e3baf3eabb213a59c66a2d425e4e5d0206ab3440d"
    },
    "inputs/src/linux_percpu_counter_sum.hepta": {
      "bytes": 7509,
      "git_blob": "e28872288d33fec8e39065e8949f563e14586c33",
      "mode": 384,
      "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be"
    },
    "inputs/tools/check_linux_percpu_counter_fold_source.py": {
      "bytes": 50948,
      "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd",
      "mode": 384,
      "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3"
    },
    "inputs/tools/check_linux_percpu_counter_read_source.py": {
      "bytes": 54095,
      "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa",
      "mode": 384,
      "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe"
    },
    "inputs/tools/check_linux_percpu_counter_sum_source.py": {
      "bytes": 63921,
      "git_blob": "184b9bd32ad4343f103474485833dc3b8ec57ec9",
      "mode": 384,
      "sha256": "a810f93c6497195b1bea244055d0168448fb79cafe392617258fea3a32acc222"
    },
    "inputs/tools/check_linux_percpu_counter_sum_source_ci.py": {
      "bytes": 39227,
      "git_blob": "2b15298406db1105531f08a0c908d7da1f78dceb",
      "mode": 384,
      "sha256": "8449e037dbf5edf1c41503ea9a4832d86deb779f4b81b8373e97bc366f1c284a"
    },
    "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "inputs/validation/linux-percpu-counter-sum-model-source-8180/independent-review.json": {
      "bytes": 10216,
      "git_blob": "ab1ed48331472d691e55f11dba463f6326526f2b",
      "mode": 384,
      "sha256": "77ad2aa87eb447b562ca1a1e165f7856dbc29627232d63042d42de823b1a34b1"
    },
    "inputs/validation/linux-percpu-counter-sum-model-source-8180/root-review.json": {
      "bytes": 24656,
      "git_blob": "8bcc916074d77f1a6580ed421907fa34208047da",
      "mode": 384,
      "sha256": "814d8c421d16e08eb6d2a2484437b734edf8424cbd2f493185b10094ab3e39ae"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/delivery-manifest.json": {
      "bytes": 15757,
      "git_blob": "7bffe89746064b2c055e0dbc5712101484dc2bb3",
      "mode": 384,
      "sha256": "dd89a4fefc3ca89ee3fd236f13097ef00bd1466a32381ff499acf5bd53d38e00"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
      "bytes": 86483,
      "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
      "mode": 384,
      "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-read-abi.json": {
      "bytes": 9810,
      "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4",
      "mode": 384,
      "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
      "bytes": 10249,
      "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a",
      "mode": 384,
      "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
      "bytes": 5300,
      "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7",
      "mode": 384,
      "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
      "bytes": 5192,
      "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c",
      "mode": 384,
      "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_commit_policy.hepta": {
      "bytes": 17426,
      "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5",
      "mode": 384,
      "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
    },
    "inputs/validation/linux-percpu-counter-sum-source-8180/repository-source-inventory.json": {
      "bytes": 76866,
      "git_blob": "9cc35ffa63cb57d3371f487eed8dc1b5bc44b883",
      "mode": 384,
      "sha256": "1b35d519c80478aa79a3f372343dd23df5ff40279b59f810a999702712dfb97a"
    },
    "inputs/validation/linux-percpu-counter-sum-source-review-8180/independent-review.json": {
      "bytes": 14719,
      "git_blob": "5dd03f5aad19a71bcde4ca589b5eb709c572935a",
      "mode": 384,
      "sha256": "f2ebc0f2a3775cd851ee426b973f089ba507bddd11815150a0bf8ac1f3668e5f"
    },
    "invocation-result.json": {
      "bytes": 1157,
      "git_blob": "71424e3b0270bd36e822b3c57bb1768d05148066",
      "mode": 384,
      "sha256": "844af244ef85f6f66b7372fc999b0e568147d05fc1c281235cc203137dd64289"
    },
    "invocation-start.json": {
      "bytes": 903,
      "git_blob": "0ff0c8a2f654c45d467e6b0cf07089cbd46774f2",
      "mode": 384,
      "sha256": "45e5a54d399fe70aa60cc7e1ca87a10bd784cf8768059e4b7702f897eff5628f"
    },
    "model/attempt-ledger.jsonl": {
      "bytes": 600789,
      "git_blob": "66b0dc000badb3c4e55ec1d838b52fb6a8c2e286",
      "mode": 384,
      "sha256": "7f8fb2afabc1625727a872373ee42ce74d4a16125fc82b8b7a14a063fca59160"
    },
    "model/case-inventory.json": {
      "bytes": 2692898,
      "git_blob": "a6973e45f4bd015bcc4eb0d6c64cedcb4eb4b2c4",
      "mode": 384,
      "sha256": "edc86fc58e4fb65df75e3aa6a226d5ad127433b4a1589acf86d461e4d198128a"
    },
    "model/cases.jsonl.gz": {
      "bytes": 688312,
      "git_blob": "e2ceb736337a401aaad363f717f4d5498e010b20",
      "mode": 384,
      "sha256": "403f7860c411adb65ba835445e20db9130abff6060f05f208c3c1ced7d434641"
    },
    "model/inputs/compatibility/linux-percpu-counter-sum-abi.json": {
      "bytes": 14206,
      "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903",
      "mode": 384,
      "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869"
    },
    "model/inputs/compatibility/linux-percpu-counter-sum-config-map.json": {
      "bytes": 11469,
      "git_blob": "51aee56e0b6290568d334038a07977bf3a7cbb59",
      "mode": 384,
      "sha256": "edeefc8f38c8f2aee2fbb8129ec9b15f1e85c2d71678d7dc4deb92f95631f025"
    },
    "model/inputs/compatibility/linux-percpu-counter-sum-source-relation.json": {
      "bytes": 36224,
      "git_blob": "f01aa7e259a29974f6fa75762b0dd973e7854896",
      "mode": 384,
      "sha256": "245efd1a86ec4707659b0aecb055fd8c51fa0451112f0d1a5c15b578773547f9"
    },
    "model/inputs/docs/linux-percpu-counter-sum.md": {
      "bytes": 9860,
      "git_blob": "ad2843901cec13346b651686000525afd00ddf21",
      "mode": 384,
      "sha256": "b902f6e17b92347bd8accc0e3baf3eabb213a59c66a2d425e4e5d0206ab3440d"
    },
    "model/inputs/src/linux_percpu_counter_sum.hepta": {
      "bytes": 7509,
      "git_blob": "e28872288d33fec8e39065e8949f563e14586c33",
      "mode": 384,
      "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be"
    },
    "model/inputs/tools/check_linux_percpu_counter_fold_source.py": {
      "bytes": 50948,
      "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd",
      "mode": 384,
      "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3"
    },
    "model/inputs/tools/check_linux_percpu_counter_read_source.py": {
      "bytes": 54095,
      "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa",
      "mode": 384,
      "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe"
    },
    "model/inputs/tools/check_linux_percpu_counter_sum_source.py": {
      "bytes": 63921,
      "git_blob": "184b9bd32ad4343f103474485833dc3b8ec57ec9",
      "mode": 384,
      "sha256": "a810f93c6497195b1bea244055d0168448fb79cafe392617258fea3a32acc222"
    },
    "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/delivery-manifest.json": {
      "bytes": 15757,
      "git_blob": "7bffe89746064b2c055e0dbc5712101484dc2bb3",
      "mode": 384,
      "sha256": "dd89a4fefc3ca89ee3fd236f13097ef00bd1466a32381ff499acf5bd53d38e00"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/generate_hia_selfhost.py": {
      "bytes": 86483,
      "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
      "mode": 384,
      "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-read-abi.json": {
      "bytes": 9810,
      "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4",
      "mode": 384,
      "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_add_batch.hepta": {
      "bytes": 10249,
      "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a",
      "mode": 384,
      "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
      "bytes": 5300,
      "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7",
      "mode": 384,
      "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_percpu_counter_read.hepta": {
      "bytes": 5192,
      "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c",
      "mode": 384,
      "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_commit_policy.hepta": {
      "bytes": 17426,
      "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5",
      "mode": 384,
      "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-8180/repository-source-inventory.json": {
      "bytes": 76866,
      "git_blob": "9cc35ffa63cb57d3371f487eed8dc1b5bc44b883",
      "mode": 384,
      "sha256": "1b35d519c80478aa79a3f372343dd23df5ff40279b59f810a999702712dfb97a"
    },
    "model/inputs/validation/linux-percpu-counter-sum-source-review-8180/independent-review.json": {
      "bytes": 14719,
      "git_blob": "5dd03f5aad19a71bcde4ca589b5eb709c572935a",
      "mode": 384,
      "sha256": "f2ebc0f2a3775cd851ee426b973f089ba507bddd11815150a0bf8ac1f3668e5f"
    },
    "model/report.json": {
      "bytes": 23400,
      "git_blob": "4e18189eda1ad7ecd692f49a266e2b016362a556",
      "mode": 384,
      "sha256": "45baba5a6c89eeb37a2e29e8970e9054e60c3244adb39cc2805a817e8f397bbe"
    },
    "model/trace-record-index.json": {
      "bytes": 364351,
      "git_blob": "20e475b6538399b207b2fad99158e069781276b1",
      "mode": 384,
      "sha256": "fe1d4ec80d13ddbf3d1e62e5985295c5dd0034e7faae5656797977e0bd0cbf12"
    },
    "report.json": {
      "bytes": 37718,
      "git_blob": "25cdfe37ed129b9a99314a4476dd7f184ca60a54",
      "mode": 384,
      "sha256": "14ea9040c826ad8143ae0f8cfb79e2485b13c493ca88cadb6ad3ac72cca71f87"
    }
  },
  "ordinary_case_count": 2028,
  "raw_trace_identity": {
    "bytes": 12438956,
    "sha256": "d58c7351146d70d443e0ed37b196521cb95761762ffe2faa2d1668ee3a38c60f"
  },
  "saved_statistics": {
    "HIA_calls_during_readback": 0,
    "all_original_row_bytes_reread": true,
    "all_roots_oracle_and_receipts_rechecked": true,
    "counters": {
      "C_representable_success_rows": 1568,
      "HIA_modulo_extension_success_rows": 164,
      "alias_allocation_bytes_compared": 1536,
      "alias_rows": 6,
      "captured_local_words": 32376,
      "complete_postcall_allocation_bytes_compared": 687496,
      "maximum_depth": 3,
      "maximum_local_words": 256,
      "maximum_steps": 40755,
      "negative_local_words": 14080,
      "ordinary_rows": 2028,
      "projection_calls": 1732,
      "steps": 5577000
    },
    "decisions": {
      "shape-refusal": 296,
      "smp-final-negative-to-zero": 396,
      "smp-final-nonnegative-preserved": 470,
      "sum-final-negative-preserved": 381,
      "sum-final-nonnegative-preserved": 485
    },
    "phases": {
      "positive-smp-complete-output": 16,
      "positive-smp-empty-local-list": 18,
      "positive-smp-global-walking-bits": 128,
      "positive-smp-ignored-local-high32": 128,
      "positive-smp-list-length-and-wrap": 136,
      "positive-smp-local-carrier-walking-bits": 128,
      "positive-smp-mixed-full-width-lists": 128,
      "positive-smp-one-local-signed-boundaries": 120,
      "positive-smp-ordered-cancellation-final-sign": 64,
      "positive-smp-paired-shape-cases": 6,
      "positive-smp-shape-before-fold-or-clamp": 36,
      "positive-smp-shape-input": 34,
      "positive-smp-shape-output": 72,
      "sum-complete-output": 16,
      "sum-empty-local-list": 18,
      "sum-global-walking-bits": 128,
      "sum-ignored-local-high32": 128,
      "sum-list-length-and-wrap": 136,
      "sum-local-carrier-walking-bits": 128,
      "sum-mixed-full-width-lists": 128,
      "sum-one-local-signed-boundaries": 120,
      "sum-ordered-cancellation-final-sign": 64,
      "sum-paired-shape-cases": 6,
      "sum-shape-before-fold-or-clamp": 36,
      "sum-shape-input": 34,
      "sum-shape-output": 72
    },
    "rows": 2034,
    "sha256": "d58c7351146d70d443e0ed37b196521cb95761762ffe2faa2d1668ee3a38c60f",
    "statuses": {
      "0": 1732,
      "1": 296
    },
    "uncompressed_bytes": 12438956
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
    need(p["schema"] == "heptakernel.linux-percpu-counter-sum-saved-actual-pins.v1", "actual pins schema")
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
    need(type(p["members"]) is dict and len(p["members"]) == 66, "exact original CI archive membership")
    ci_inputs = {**FROZEN, REVIEW_PATH: FROZEN_REVIEW,
                 MODEL_ROOT_REVIEW_PATH: FROZEN_MODEL_ROOT_REVIEW, **CI_SOURCE_PINS}
    need(len(FROZEN) == 26 and len(ci_inputs) == 30, "twenty-six model and thirty original CI inputs")
    need(relative(CI_ROOT_REVIEW_PATH) not in ci_inputs, "additional static CI review is not an original CI member")
    id_spec(FROZEN_CI_ROOT_REVIEW)
    model_names = {"inputs/" + name for name in FROZEN} | set(MODEL_NAMES)
    expected_names = {"model/" + name for name in model_names}
    expected_names |= {"inputs/" + name for name in ci_inputs}
    expected_names |= {"driver.stdout", "driver.stderr", "invocation-start.json", "invocation-result.json", "report.json"}
    need(set(p["members"]) == expected_names, "exact sixty-six names; no extra source or executable")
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
    """Unbounded signed sum from saved byte slices, then one final modulo64."""
    need(export in EXPORTS, "the fixed SMP sum and final-positive public snapshots")
    if len(payload) < 8 or len(payload) % 8 or len(initial) != 8:
        return {"status": 1, "output": initial, "reads": [],
                "decision": "shape-refusal", "projection": False,
                "local_count": None, "negative_local_count": None,
                "C_intermediates_representable": None, "negative": None}
    global_value = int.from_bytes(payload[:8], "little", signed=True)
    local_values = tuple(int.from_bytes(payload[at:at + 4], "little", signed=True)
                         for at in range(8, len(payload), 8))
    total = global_value + sum(local_values)
    final_bits = total % WORD
    negative = final_bits >= SIGN
    positive = export == POSITIVE_EXPORT
    output_bits = 0 if positive and negative else final_bits
    prefix, representable = global_value, True
    for contribution in local_values:
        prefix += contribution
        representable = representable and -SIGN <= prefix < SIGN
    decision = (("smp-final-negative-to-zero" if negative else "smp-final-nonnegative-preserved")
                if positive else
                ("sum-final-negative-preserved" if negative else "sum-final-nonnegative-preserved"))
    return {"status": 0, "output": words_bytes((output_bits,)),
            "reads": list(range(0, len(payload), 8)),
            "decision": decision, "projection": True,
            "local_count": len(local_values),
            "negative_local_count": sum(value < 0 for value in local_values),
            "C_intermediates_representable": representable, "negative": negative}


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
    """Finite synthetic list fixtures; no HIA or live CPU selection occurs here."""
    result, used = [], set()

    def add(export, phase, name, words=None, *, payload=None, output_bytes=8, output=None):
        need(export in EXPORTS, "one of the two fixed public sum projections")
        phase = ("sum-" if export == SUM_EXPORT else "positive-smp-") + phase
        key = phase + ":" + name
        need(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        need((words is None) != (payload is None), "one input representation")
        data = words_bytes(words) if words is not None else payload
        need(type(data) is bytes and 0 <= len(data) <= 2056
                and type(output_bytes) is int and 0 <= output_bytes <= 64,
                "finite fully allocated fixtures; this is not an HIA list-length limit")
        before = pattern(output_bytes, 0xA9) if output is None else output
        need(type(before) is bytes and len(before) == output_bytes, "exact initial output bytes")
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": before})

    baselines = (0, 1, 2, 0x7FFFFFFE, 0x7FFFFFFF, 0x80000000,
                 0xFFFFFFFE, 0xFFFFFFFF, 0x100000000, 0x100000001,
                 SIGN - 2, SIGN - 1, SIGN, SIGN + 1,
                 MASK - 1, MASK, 0x0123456789ABCDEF, 0xFEDCBA9876543210)
    globals_at_edges = (0, 1, MASK, SIGN - 1, SIGN, SIGN + 1,
                        (-0x80000000) & MASK, 0x80000000, 0x100000000,
                        (-0x100000000) & MASK, 0x0123456789ABCDEF, 0xFEDCBA9876543210)
    local_edges = (0, 1, 2, 0x7FFFFFFE, 0x7FFFFFFF,
                   0x80000000, 0x80000001, 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF)
    halves = (0, 1, 0x7FFFFFFE, 0x7FFFFFFF,
              0x80000000, 0x80000001, 0xFFFFFFFE, 0xFFFFFFFF)
    uppers = (0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF, 0x89ABCDEF)
    length_cases = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256)
    sequences = ((-1, 1), (1, -1), (-5, 10), (5, -10),
                 (-0x80000000, 0x7FFFFFFF, 1),
                 (0x7FFFFFFF, 1, -0x80000000), (-1, -1, 3), (1, 1, -3))
    cancellation_globals = (0, 1, 5, MASK, MASK - 4, SIGN - 1, SIGN, SIGN + 1)
    for export in EXPORTS:
        for index, global_bits in enumerate(baselines):
            add(export, "empty-local-list", str(index), (global_bits,))
        for global_bits in globals_at_edges:
            for local in local_edges:
                add(export, "one-local-signed-boundaries", f"g-{global_bits}-l-{local}",
                    (global_bits, local))
        for global_bits in ((-17) & MASK, 17):
            for high in uppers:
                for low in halves:
                    add(export, "ignored-local-high32", f"g-{global_bits}-h-{high}-l-{low}",
                        (global_bits, (high << 32) | low))
        for bit in range(64):
            for complemented in (False, True):
                global_bits = (MASK ^ (1 << bit)) if complemented else (1 << bit)
                add(export, "global-walking-bits", f"bit-{bit}-not-{int(complemented)}",
                    (global_bits, 0x80000000, 0x7FFFFFFF, 1))
                carrier = (MASK ^ (1 << bit)) if complemented else (1 << bit)
                add(export, "local-carrier-walking-bits", f"bit-{bit}-not-{int(complemented)}",
                    (5, carrier))
        for global_bits in cancellation_globals:
            for index, contributions in enumerate(sequences):
                add(export, "ordered-cancellation-final-sign", f"g-{global_bits}-s-{index}",
                    (global_bits,) + tuple(value & 0xFFFFFFFF for value in contributions))
        for count in length_cases:
            for flavor in range(4):
                if flavor == 0:
                    contributions = (0,) * count
                elif flavor == 1:
                    contributions = (1,) * count
                elif flavor == 2:
                    contributions = (0xFFFFFFFF,) * count
                else:
                    contributions = tuple((0xA5A5A5A5 << 32) |
                                          (0xFFFFFFFF if index % 2 == 0 else 1)
                                          for index in range(count))
                for global_bits in (SIGN - 1, SIGN):
                    add(export, "list-length-and-wrap", f"n-{count}-f-{flavor}-g-{global_bits}",
                        (global_bits,) + contributions)
        for global_bits in (0, SIGN - 1, SIGN, MASK):
            for octet in (0, 0xFF, 0x39, 0xA6):
                add(export, "complete-output", f"g-{global_bits}-p-{octet}",
                    (global_bits, 0xFFFFFFFF, 1), output=bytes([octet]) * 8)

    state = 0xC0A17EAD8180F01D
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        return state
    for export in EXPORTS:
        for index in range(128):
            count = length_cases[index % len(length_cases)]
            global_bits = random_word()
            contributions = tuple(random_word() for _ in range(count))
            add(export, "mixed-full-width-lists", str(index), (global_bits,) + contributions)

    for export in EXPORTS:
        for size in tuple(range(26)) + (31, 33, 63, 65, 127, 129, 255, 257, 1023, 1025, 2055):
            if size < 8 or size % 8:
                add(export, "shape-input", str(size), payload=pattern(size, 0x62))
        for count in (0, 1, 8, 256):
            for size in tuple(range(17)) + (32, 64):
                if size != 8:
                    add(export, "shape-output", f"n-{count}-out-{size}",
                        (0xFEDCBA9876543210,) + (0xFFFFFFFF,) * count, output_bytes=size)
        for in_size, out_size in ((0, 0), (7, 8), (8, 0), (9, 7), (16, 9), (24, 16)):
            add(export, "paired-shape-cases", f"{in_size}-{out_size}",
                payload=pattern(in_size, 0x71), output_bytes=out_size)
        for global_bits in (0, SIGN - 1, SIGN, MASK):
            for count in (0, 2, 256):
                for out_size in (0, 7, 9):
                    add(export, "shape-before-fold-or-clamp",
                        f"g-{global_bits}-n-{count}-out-{out_size}",
                        (global_bits,) + (0x80000000,) * count, output_bytes=out_size)
    return result


def case_plan(case):
    expected = numeric_expectation(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"], "expected_read_word_offsets": expected["reads"],
            "projection_used": expected["projection"],
            "captured_local_words": expected["local_count"],
            "negative_local_words": expected["negative_local_count"],
            "final_sum_negative": expected["negative"],
            "C_intermediates_representable": expected["C_intermediates_representable"]}


RECEIPT_KEYS = {
    "steps", "step_limit", "maximum_call_depth", "call_depth_limit",
    "function_entries", "block_entries", "operation_counts", "branch_counts",
    "buffer_byte_reads", "buffer_byte_writes", "written_positions",
    "loans_created", "loans_ended", "access_event_sha256",
}
SOURCE_FUNCTIONS = {SUM_EXPORT, POSITIVE_EXPORT, "percpu_sum_capture",
                    "data_rlimit_read_word", "data_rlimit_write_word"}
SOURCE_OPERATIONS = {
    "buffer.len", "buffer.load", "buffer.store", "const", "compare.eq", "compare.lt",
    "compare.ge", "bool.and", "call", "int.cast", "int.add.wrap", "int.sub.wrap",
    "int.mul.wrap", "int.shr.checked", "int.shl.checked", "bit.or", "bit.and",
}


def positive_counter(value, label):
    need(type(value) is dict and all(type(k) is str for k in value), label + " map")
    for count in value.values():
        natural(count, 2000000, label + " count")
        need(count > 0, label + " positive canonical count")
    return value


def saved_receipt(receipt, export, payload, initial, expected, alias=False):
    # Fixed-source algebra on saved counts, not instruction dispatch, a parser
    # or a new HIA interpreter. The result comes from an unbounded signed sum.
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
    need(export in EXPORTS, "one of the two original public captured-sum entries")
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
        need(expected["projection"] is False, "no private access on shape refusal")
        wanted_blocks[export + ".refused"] = 1
        wanted_branches[export + ".shape:false"] = 1
        wanted_ops = {"buffer.len": 2, "const": 5, "compare.eq": 2,
                      "compare.ge": 1, "bit.and": 1, "bool.and": 2}
        depth, steps = 1, 18
    else:
        need(expected["status"] == 0 and expected["projection"] is True, "fixed admitted-shape success")
        n, m = expected["local_count"], expected["negative_local_count"]
        need(type(n) is int and type(m) is int and 0 <= m <= n
             and len(payload) == 8 * (n + 1), "whole local count and independent signed32 count")
        words = n + 1
        positive = export == POSITIVE_EXPORT
        need(type(expected["negative"]) is bool, "final modulo64 sign")
        clamped = positive and expected["negative"]
        wanted_functions.update({"percpu_sum_capture": 1,
                                 "data_rlimit_read_word": words,
                                 "data_rlimit_write_word": 1})
        wanted_blocks.update({
            export + ".capture": 1, "percpu_sum_capture.start": 1,
            "percpu_sum_capture.loop": words, "percpu_sum_capture.done": 1})
        wanted_branches.update({export + ".shape:true": 1, "percpu_sum_capture.loop:false": 1})
        if n:
            wanted_blocks["percpu_sum_capture.local"] = n
            wanted_blocks["percpu_sum_capture.add"] = n
            wanted_branches["percpu_sum_capture.loop:true"] = n
        if m:
            wanted_blocks["percpu_sum_capture.negative"] = m
            wanted_branches["percpu_sum_capture.local:true"] = m
        if n > m:
            wanted_branches["percpu_sum_capture.local:false"] = n - m
        # Closed affine counts: one global reader, n local readers, one
        # writer, and m low32 sign-extension branches. No instruction runs.
        wanted_ops = {
            "bit.and": 1, "bit.or": 8 + 8 * n, "bool.and": 2, "buffer.len": 3,
            "buffer.load": 8 + 8 * n, "buffer.store": 8, "call": n + 3,
            "compare.eq": 2, "compare.ge": n + 1, "compare.lt": 19 + 10 * n,
            "const": 62 + 29 * n + m,
            "int.add.wrap": 32 + 18 * n, "int.cast": 32 + 18 * n,
            "int.mul.wrap": 16 + 8 * n, "int.shl.checked": 8 + 8 * n,
            "int.shr.checked": 8}
        if m:
            wanted_ops["int.sub.wrap"] = m
        if positive:
            wanted_blocks[export + ".publish"] = 1
            wanted_branches[export + (".capture:true" if clamped else ".capture:false")] = 1
            wanted_ops["compare.ge"] += 1
            wanted_ops["const"] += 1
            if clamped:
                wanted_blocks[export + ".negative"] = 1
                wanted_ops["const"] += 1
        depth = 3
        steps = 303 + 154 * n + 4 * m + (4 if positive else 0) + (3 if clamped else 0)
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
         "complete fixed public/aggregate/helper,operation,loop,branch and depth observations")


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
    for field, expected_key in (("captured_local_words", "local_count"),
                                ("negative_local_words", "negative_local_count"),
                                ("final_sum_negative", "negative"),
                                ("C_intermediates_representable", "C_intermediates_representable")):
        wanted = expected[expected_key]
        need(type(row[field]) is type(wanted) and row[field] == wanted,
             "independent sum-domain and sign projection: " + field)
    need(row["readonly_input_unchanged"] is True and row["all_actual_guards_retained"] is True
         and row["separate_python_allocations"] is True, "saved declared ordinary-root scope")
    compared = len(before[0]) + len(before[1])
    need(row["complete_postcall_allocation_bytes_compared"] == compared, "complete saved byte count")
    saved_receipt(row["source_model_receipt"], case["export"], payload, initial, expected)
    return expected, compared


def alias_row(row, offset, index):
    export = EXPORTS[offset // 3]
    variant = ("same-start", "one-byte-tail", "one-byte-head")[offset % 3]
    name = ("sum:" if export == SUM_EXPORT else "positive-smp:") + variant
    input_bytes, output_bytes = 24, 8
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
            name = ("sum:" if export == SUM_EXPORT else "positive-smp:") + variant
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
        need(len(members) < 66 and header[257:263] == b"ustar\0"
             and header[263:265] == b"00" and header[156:157] in (b"0", b"\0"),
             "only the sixty-six expected USTAR regular members")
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
         and artifact["name"] == "linux-percpu-counter-sum-source-model-ci", "original artifact belongs to exact run")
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
    need(report["schema"] == "heptakernel.linux-percpu-counter-sum-source-model.v1"
         and report["status"] == "SOURCE_MODEL_NUMERIC_PASS", "original positive model report")
    n = pins["ordinary_case_count"]
    need(report["ordinary_case_count"] == n and report["actual_invocations"] == {
        "attempts": n + 6, "returns": n, "source_entries": n, "preentry_refusals": 6},
        "actual ordinary returns and pre-entry refusals remain distinct")
    need(report["source"] == FROZEN[SUBJECT_PATH] and report["source_input_count"] == 26
         and report["source_inputs"] == FROZEN, "complete fixed original model source set")
    core = report["original_source_model"]
    need(core == {"path": CORE_PATH, **FROZEN[CORE_PATH],
                  "loaded_from_same_verified_raw_bytes": True, "cached_project_code_loaded": False,
                  "modified": False, "step_limit": 2000000, "call_depth_limit": 32},
         "unchanged original source model identity and limits")
    structure = report["source_structure_from_original_parser"]
    for key, count in {"functions": 5, "blocks": 22, "statements": 101,
                       "internal_call_sites": 6, "imports": 0}.items():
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
                 "actual_counter_update", "actual_CPU_mask_selection",
                 "actual_sum_capture_authority_authenticated", "actual_vm_memory_committed_integration"):
        need(report[key] is False, "original unmodified numeric-only boundary: " + key)
    for key in ("complete_input_and_output_byte_transcript", "preentry_alias_refusals_are_not_HIA_returns",
                "complete_input_readback", "complete_artifact_readback"):
        need(report[key] is True, "original complete-data observation: " + key)
    for key in ("compiler_invocations", "linker_invocations", "native_subject_entries",
                "native_libraries_loaded", "native_prelink_entries", "provider_entries", "guest_entries"):
        need(type(report[key]) is int and report[key] == 0, "original zero execution boundary: " + key)
    need(report["full_linux_acceptance"] == "HOLD"
         and report["complete_original_receipts_saved"] == n + 6
         and report["raw_trace_identity"] == pins["raw_trace_identity"],
         "finite source-model qualification boundary")
    need(report["C_signed_overflow_equivalence"] == "OPEN_OUTSIDE_REPRESENTABLE_INTERMEDIATES"
         and report["synthetic_fixture_maximum_local_words"] == 256
         and report["component_has_local_count_cap"] is False,
         "finite captured sequence and HIA modulo extension do not grant C overflow or live capture equivalence")
    expected_inventory = {}
    for name, raw in members.items():
        if name.startswith("model/") and name != "model/report.json":
            expected_inventory[name[6:]] = {**identity(raw), "mode": pins["members"][name]["mode"]}
    need(len(expected_inventory) == 30 and report["artifact_inventory"] == expected_inventory,
         "all thirty original model artifacts and modes")
    for member, report_key in (("case-inventory.json", "finite_expected_inventory"),
                               ("trace-record-index.json", "trace_row_index")):
        need(identity(members["model/" + member]) == report[report_key], "whole raw model plan/index identity")
    need(identity(members["model/attempt-ledger.jsonl"]) == report["attempt_ledger_readback"]["identity"],
         "whole original ledger identity")
    return n


def verify_ci_report(ci, model, members, pins, ci_sources):
    need(ci["schema"] == "heptakernel.linux-percpu-counter-sum-source-model-ci.v1"
         and ci["status"] == "PASS", "positive original CI wrapper receipt")
    need(ci["repository"] == REPOSITORY and ci["source_commit"] == pins["source_commit"]
         and ci["source_ref"] == "refs/heads/" + BRANCH, "original CI source relation")
    need(ci["source_input_count"] == 30 and ci["inputs"] == ci_sources, "all thirty CI input identities")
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
    need(ci["original_model_source_input_count"] == 26 and ci["original_model_regular_files"] == 31
         and ci["original_model_report"] == identity(members["model/report.json"]), "original model report binding")
    model_inventory = {name[6:]: {**identity(raw), "mode": pins["members"][name]["mode"]}
                       for name, raw in members.items() if name.startswith("model/")}
    need(ci["original_model_artifacts"] == model_inventory and len(model_inventory) == 31,
         "complete original thirty-one-file model custody")
    all_other = {name: {**identity(raw), "mode": pins["members"][name]["mode"]}
                 for name, raw in members.items() if name != "report.json"}
    need(ci["artifacts_excluding_ci_report"] == all_other and len(all_other) == 65,
         "all sixty-five original CI artifacts excluding its report")
    for member, key in (("driver.stdout", "stdout"), ("driver.stderr", "stderr"),
                        ("invocation-start.json", "invocation_start"),
                        ("invocation-result.json", "invocation_result")):
        need(ci[key] == identity(members[member]), "original command or invocation identity")
    need(members["driver.stderr"] == b"", "original successful driver stderr is empty")
    start = exact_json(members["invocation-start.json"])
    result = exact_json(members["invocation-result.json"])
    need(start["schema"] == "heptakernel.percpu-counter-sum-model-invocation-start.v1"
         and start["driver"] == FROZEN[DRIVER_PATH] and start["process_start_not_yet_observed"] is True,
         "actual pre-spawn observation is not falsely promoted")
    need(result["schema"] == "heptakernel.percpu-counter-sum-model-invocation-result.v1"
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
         and argv[8] == root + "/build/linux-percpu-counter-sum-source-model-ci/run/model",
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
            "event": "percpu-counter-sum-source-progress", "completed_ordinary_returns": completed,
            "observed_source_entries": completed, "recorded_rows": completed},
            "real cumulative original progress only")
    final = exact_json(stdout[-1].encode("ascii"))
    need(final == {"status": model["status"], "report": argv[8] + "/report.json",
                   "report_identity": identity(members["model/report.json"]),
                   "actual_invocations": model["actual_invocations"]},
         "final original driver stdout belongs to the complete model report")
    return {"driver_starts": 1, "driver_exit_code": 0,
            "original_model_ordinary_returns": model["ordinary_case_count"],
            "original_preentry_alias_refusals": 6, "all_66_original_members_bound": True}



def inspect_saved_trace(members, model, pins, cases, checked_stream):
    inventory_raw = members["model/case-inventory.json"]
    inventory = exact_json(inventory_raw)
    n = len(cases)
    need(n == pins["ordinary_case_count"] and 0 < n <= MAX_CASES,
         "exact future bound count versus mechanically retained pure fixture enumeration")
    public_cases = [case_plan(case) for case in cases]
    expected_inventory = {"schema": "heptakernel.linux-percpu-counter-sum-source-inputs.v1",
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
                if expected["projection"]:
                    stats["captured_local_words"] += expected["local_count"]
                    stats["negative_local_words"] += expected["negative_local_count"]
                    stats["maximum_local_words"] = max(stats["maximum_local_words"], expected["local_count"])
                    stats["C_representable_success_rows"] += int(expected["C_intermediates_representable"])
                    stats["HIA_modulo_extension_success_rows"] += int(not expected["C_intermediates_representable"])
                stats["maximum_steps"] = max(stats["maximum_steps"], receipt["steps"])
                stats["maximum_depth"] = max(stats["maximum_depth"], receipt["maximum_call_depth"])
                phases[case["phase"]] += 1
                decisions[expected["decision"]] += 1
                statuses[str(expected["status"])] += 1
                checked = {"index": index_number, "kind": "ordinary", "name": case["name"],
                           "original_row": identity(raw), "status": "SAVED_DATA_CHECK_PASS",
                           "expected_component_status": expected["status"],
                           "expected_output": identity(expected["output"]),
                           "captured_local_words": expected["local_count"],
                           "negative_local_words": expected["negative_local_count"],
                           "final_sum_negative": expected["negative"],
                           "C_intermediates_representable": expected["C_intermediates_representable"],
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
                print(json.dumps({"event": "saved-percpu-counter-sum-records-reviewed",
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
                "archive": identity(packed), "original_member_count": 66,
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
        need(len(source_raw) == 30, "complete original thirty-file CI source closure")
        review = exact_json(source_raw[REVIEW_PATH])
        need(review["schema"] == "heptakernel.linux-percpu-counter-sum-campaign-independent-review.v1"
             and review["status"] == "STATIC_SOURCE_REVIEW_PASS" and review["blocking_findings"] == [],
             "fixed complete source review")
        need({key: review["candidate"][key] for key in ("bytes", "sha256", "git_blob")}
             == FROZEN[DRIVER_PATH], "source review covers exact original model driver")
        model_root_review = exact_json(source_raw[MODEL_ROOT_REVIEW_PATH])
        need(model_root_review["schema"] == "heptakernel.linux-percpu-counter-sum-campaign-root-review.v1"
             and model_root_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
             and model_root_review["blocking_findings"] == []
             and {key: model_root_review["candidate"][key] for key in ("bytes", "sha256", "git_blob")}
                 == FROZEN[DRIVER_PATH],
             "same original model driver root review is one of the thirty actual CI source files")
        ci_root_raw = bound_file(root, CI_ROOT_REVIEW_PATH, FROZEN_CI_ROOT_REVIEW, retained)
        ci_root_review = exact_json(ci_root_raw)
        need(ci_root_review["schema"] == "heptakernel.linux-percpu-counter-sum-model-ci-root-source-review.v1"
             and ci_root_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
             and ci_root_review["blocking_findings"] == []
             and {key: ci_root_review["candidate"][key] for key in ("bytes", "sha256", "git_blob")}
                 == CI_SOURCE_PINS["tools/check_linux_percpu_counter_sum_source_ci.py"]
             and {key: ci_root_review["workflow"][key] for key in ("bytes", "sha256", "git_blob")}
                 == CI_SOURCE_PINS[".github/workflows/linux-percpu-counter-sum-source-model.yml"],
             "correct additional fixed CI root review; not retroactively an original archive member")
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
        need(manifest == {"schema": "heptakernel.linux-percpu-counter-sum-model-ci-archive.v1",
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
            "schema": "heptakernel.linux-percpu-counter-sum-saved-data-review.v1",
            "status": "SAVED_DATA_NUMERIC_REVIEW_PASS",
            "official_success": official, "original_CI_receipt": identity(members["report.json"]),
            "original_model_receipt": identity(members["model/report.json"]),
            "archive": archive, "log_exports": log_headers, "final_original_log_summary": final_log,
            "original_source_inputs": original_source_ids, "original_source_input_count": 30,
            "additional_static_source_inputs": {CI_ROOT_REVIEW_PATH: identity(ci_root_raw)},
            "additional_static_source_input_count": 1,
            "additional_static_CI_review_is_not_an_original_archive_member": True,
            "original_model_root_review": identity(source_raw[MODEL_ROOT_REVIEW_PATH]),
            "additional_static_CI_root_review": identity(ci_root_raw),
            "raw_evidence_inputs": evidence_ids, "reviewer_source": identity(own_raw),
            "original_CI_wrapper_summary": ci_summary, "saved_data": completed,
            "checked_records": identity(checked_raw),
            "all_original_source_and_evidence_bytes_reread": True,
            "original_JSON_or_trace_bytes_modified": False,
            "source_fixture_recipe": "Exact finite input recipe under five transparent textual substitutions; no dynamic extraction or original module loading.",
            "independent_integer_oracle": "Independently decode signed64 global and each signed32 low local carrier, sum unbounded integers, encode once modulo2^64, then clamp only a negative final signed sum for the SMP-positive export.",
            "access_review_scope": "Saved original SHA256 receipt compared with an independently derived ordered byte schedule and complete pre/post roots. No physical access observation is claimed.",
            "receipt_review_scope": "Fixed five-function call/block/branch/operation/byte counts and 18/303+154*N+4*M/307+154*N+4*M+3*C bookkeeping relations; N is captured locals, M is negative locals, C is final positive-export clamp; no HIA parser, dispatcher, source interpreter or new language validator.",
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
            "actual_CPU_mask_selection": False,
            "actual_sum_capture_authority_authenticated": False,
            "actual_vm_memory_committed_integration": False,
            "C_signed_overflow_equivalence": "OPEN_OUTSIDE_REPRESENTABLE_INTERMEDIATES",
            "synthetic_fixture_maximum_local_words": 256,
            "component_has_local_count_cap": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Only the saved finite ordinary source-model transcript is rechecked.",
                "A successful saved-data review is not original compiler, machine-code, live MM, authority or runtime qualification.",
                "Only the two supplied-capture SMP sum roles are reviewed; UP sum roles continue to reuse the existing identity component.",
                "All signed local carriers are added before the sole final modulo64 encoding and optional final signed-negative clamp.",
                "High32 local-carrier bits are read in full but do not contribute numerically; intermediate negative totals are not clamped.",
                "Per-row representable signed C intermediate sums are recorded separately. Out-of-domain cases qualify only the explicit HIA modulo extension.",
                "C signed-overflow target equivalence remains OPEN outside representable intermediate sums.",
                "At most 256 locals bounds the finite original recipe only; the source component has no added local-count or CPU-count cap.",
                "No fixture authenticates CONFIG_SMP, export selection, cpu_online_mask OR cpu_dying_mask, CPU identities, capture ordering or a live counter producer.",
                "Complete saved byte reads are not a simultaneous snapshot, live atomic s32/s64 loads or an atomic READ_ONCE memory-ordering guarantee.",
                "No live CPU mask, lock, IRQ/migration guard, hotplug protocol, SMP synchronization, counter update or publication is accessed.",
                "The additional corrected static CI root review is a separate input and is never claimed as an original run archive member.",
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
            "schema": "heptakernel.linux-percpu-counter-sum-saved-data-review-failure.v1",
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
