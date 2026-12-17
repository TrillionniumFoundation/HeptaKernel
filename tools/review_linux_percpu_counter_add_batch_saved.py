#!/usr/bin/env python3
"""Read only frozen saved per-CPU counter add_batch plan/retry source-model evidence.

SOURCE-ONLY TEMPLATE: ACTUAL_PINS is None. No original source model, parser,
campaign, author, compiler, linker, library or target entry is imported or run.
A later reviewed revision must bind a completed successful CI run and every raw
evidence identity before even creating an output directory or building cases.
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

OWN_PATH = "tools/review_linux_percpu_counter_add_batch_saved.py"
DRIVER_PATH = "tools/check_linux_percpu_counter_add_batch_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_percpu_counter_add_batch.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-add-batch-abi.json"
RELATION_PATH = "compatibility/linux-percpu-counter-add-batch-source-relation.json"
REVIEW_PATH = "validation/linux-percpu-counter-add-batch-source-model-8180/independent-review.json"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
PLAN_EXPORT = "native_linux_percpu_counter_add_batch_plan_snapshot"
RETRY_EXPORT = "native_linux_percpu_counter_add_batch_retry_snapshot"
EXPORTS = (PLAN_EXPORT, RETRY_EXPORT)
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
FILE_MARK = "HEPTAKERNEL_PERCPU_COUNTER_ADD_BATCH_MODEL_FILE_V1 "
PART_MARK = "HEPTAKERNEL_PERCPU_COUNTER_ADD_BATCH_MODEL_PART_V1 "

# All ordinary source inputs are data only; neither Python nor HIA is loaded.
FROZEN = json.loads(r'''{
  "src/linux_percpu_counter_add_batch.hepta": {
    "bytes": 10249,
    "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
    "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
  },
  "compatibility/linux-percpu-counter-add-batch-abi.json": {
    "bytes": 12768,
    "sha256": "e18fae61aa943cbdf8026ebcc0a11f7587cd7fa79429ce668e981a199d2107ca",
    "git_blob": "ab16fa0a3c08e52c821df4b54dadccc92eae6dd6"
  },
  "compatibility/linux-percpu-counter-add-batch-source-relation.json": {
    "bytes": 23056,
    "sha256": "89e34c84a85f5f7327b6fa4b67b47513a21ad6401e6f33f84fe530625d4075a3",
    "git_blob": "4f34030e52f0ef42b7eb89baed5c15d6452748ae"
  },
  "docs/linux-percpu-counter-add-batch.md": {
    "bytes": 11762,
    "sha256": "17e2b958af2d6352fac1c36721f6e93d0610e7d53326a4e208e06b59f9ecb373",
    "git_blob": "168baeaf77030f5ceded97c5093a81fa15631f96"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu-defs.h": {
    "bytes": 17604,
    "sha256": "1b96ffe3e7e278df731f9a8596ac7c85d0652b4cd3cbfb1cbd92f6351a4164a3",
    "git_blob": "dbe3267a0a1379ea5afe53ef4f2be0577bbd1684"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/arch/x86/include/asm/percpu.h": {
    "bytes": 23054,
    "sha256": "17a57f05a43017d4e54de47f30cc4a391a88aca4339739c92e33cfc72577aec4",
    "git_blob": "cef9a4ca984140b97e81bbb1a9b143d0bfa30a77"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/math.h": {
    "bytes": 6091,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1",
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/compiler.h": {
    "bytes": 13352,
    "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7",
    "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-fold-abi.json": {
    "bytes": 5882,
    "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61",
    "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
    "bytes": 9090,
    "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981",
    "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-vm-committed-as-batch-abi.json": {
    "bytes": 4933,
    "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021",
    "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-percpu-counter-add-batch-source-review-8180/independent-review.json": {
    "bytes": 7776,
    "sha256": "2fb67936e43388f5c8b079c9847f93ca6a7bc0e9bc120cfa3a648c69cd3395e6",
    "git_blob": "a268cd20b69fd3c01b6bbf797f585bef8790025f"
  },
  "tools/check_linux_percpu_counter_fold_source.py": {
    "bytes": 50948,
    "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3",
    "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd"
  },
  "tools/check_linux_percpu_counter_add_batch_source.py": {
    "bytes": 59071,
    "sha256": "e77d90e049885a1a98ee944adc072c950cb144ded8f604ddc91f8f352906ba92",
    "git_blob": "a2cc6067424a9c5b299002a22133f69cc2dea5bf"
  }
}''')
FROZEN_REVIEW = {
    "bytes": 16193,
    "sha256": "5086c6ecb26ee4e4c392cc6538c5b90dbe6493a7fa2c4d1c7e269cb8c8e5980b",
    "git_blob": "3382d9e159a905ba4af6a6880056f93909532725"
}

# Exact independently reviewed CI sources are data only. Their archive layout
# is a source-derived expectation, not an observed successful run or model result.
# Any source change requires a separately reviewed revision of these identities.
CI_SOURCE_PINS = {
    "tools/check_linux_percpu_counter_add_batch_source_ci.py": {
        "bytes": 36065,
        "sha256": "7e0c92714619952f95eef488aabd2fd401453d4550ab31ad58cd77ff3019024e",
        "git_blob": "ada7d1883fdc4fa34d93490bb75a37c48ec4dea9"
    },
    ".github/workflows/linux-percpu-counter-add-batch-source-model.yml": {
        "bytes": 5458,
        "sha256": "5cc69a9acc2e9cfa2474e67a65cf31ec8141e0bebe33ba58ad1d0f470fb41656",
        "git_blob": "5dbf6e9692b3f575780057e323f7cde73c6ede64"
    }
}

# Set only in a later independently reviewed revision after the real run.
# Required schema and exact keys are checked by actual_pins() before I/O.
ACTUAL_PINS = json.loads(r'''{
  "schema": "heptakernel.linux-percpu-counter-add-batch-saved-actual-pins.v1",
  "run_id": 50021174663,
  "job_id": 154194763929,
  "source_commit": "920dfa96c961ca8e824b09c854e153947b3db988",
  "run_attempt": 1,
  "workflow_path": ".github/workflows/linux-percpu-counter-add-batch-source-model.yml",
  "evidence_files": {
    "api-run.json": {
      "bytes": 13862,
      "sha256": "8d66dc00e76411b8f0b5cf3a2bc7da6e44bd8f9d3e61509d612e50bbdc45c483",
      "git_blob": "9b584d0fd9d1889a7d0770aa0d462c207a70db89"
    },
    "api-jobs.json": {
      "bytes": 2982,
      "sha256": "1a31bafe7b8a1b2277971224dc81f2eacbb8cd18b82e33698cc896ba4178e30e",
      "git_blob": "8811562a6009bf8419b96e15db1649961ac9fdb4"
    },
    "api-artifacts.json": {
      "bytes": 795,
      "sha256": "95caa623713e4a76e6ffdb3737c0db8af9ccc711733a5e3f754b27e8c25377c3",
      "git_blob": "7bd1c0be4530438bf309f00a000bd9ce21ddd648"
    },
    "job.log": {
      "bytes": 2051277,
      "sha256": "faaf1ba5a7d7da02fd35f82556bf4468879ae6ae72c9906d33ff70c5ed99a25b",
      "git_blob": "f9d8ac6044ea703c2212f3d5b7c0028b24d7648c"
    },
    "archive-manifest.json": {
      "bytes": 17130,
      "sha256": "332e77679b4bef0dc813095c9360857ff759b860c361a86316634ef3194b0676",
      "git_blob": "888c6d954b6be64b0288d224af528589660a3618"
    },
    "evidence.tar.gz.b64": {
      "bytes": 1844793,
      "sha256": "a03ab9c6994a3043998112fb851be84bb2dd7354694097466bb28bba44e4fd4c",
      "git_blob": "a2b428c622070b09111278dda6495a2dabf7457f"
    }
  },
  "archive": {
    "bytes": 1383594,
    "git_blob": "9ee76f3e4b7d1e6d86abcb8eab4270e736f51ce7",
    "sha256": "0a69895e9d890bdd77a2ba2c9d9b9a035cc47e06ddfb2ea75b2ff771dbac0441"
  },
  "members": {
    "driver.stderr": {
      "bytes": 0,
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
      "mode": 384,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "driver.stdout": {
      "bytes": 8014,
      "git_blob": "da9e88ef36ab2e2fb0e903b600358ae1bb5dd0c8",
      "mode": 384,
      "sha256": "2403114aeaba3b83099b33e1b35afd08a361e54d45acb0a1efe633f358e3a24c"
    },
    "inputs/.github/workflows/linux-percpu-counter-add-batch-source-model.yml": {
      "bytes": 5458,
      "git_blob": "5dbf6e9692b3f575780057e323f7cde73c6ede64",
      "mode": 384,
      "sha256": "5cc69a9acc2e9cfa2474e67a65cf31ec8141e0bebe33ba58ad1d0f470fb41656"
    },
    "inputs/compatibility/linux-percpu-counter-add-batch-abi.json": {
      "bytes": 12768,
      "git_blob": "ab16fa0a3c08e52c821df4b54dadccc92eae6dd6",
      "mode": 384,
      "sha256": "e18fae61aa943cbdf8026ebcc0a11f7587cd7fa79429ce668e981a199d2107ca"
    },
    "inputs/compatibility/linux-percpu-counter-add-batch-source-relation.json": {
      "bytes": 23056,
      "git_blob": "4f34030e52f0ef42b7eb89baed5c15d6452748ae",
      "mode": 384,
      "sha256": "89e34c84a85f5f7327b6fa4b67b47513a21ad6401e6f33f84fe530625d4075a3"
    },
    "inputs/docs/linux-percpu-counter-add-batch.md": {
      "bytes": 11762,
      "git_blob": "168baeaf77030f5ceded97c5093a81fa15631f96",
      "mode": 384,
      "sha256": "17e2b958af2d6352fac1c36721f6e93d0610e7d53326a4e208e06b59f9ecb373"
    },
    "inputs/src/linux_percpu_counter_add_batch.hepta": {
      "bytes": 10249,
      "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a",
      "mode": 384,
      "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1"
    },
    "inputs/tools/check_linux_percpu_counter_add_batch_source.py": {
      "bytes": 59071,
      "git_blob": "a2cc6067424a9c5b299002a22133f69cc2dea5bf",
      "mode": 384,
      "sha256": "e77d90e049885a1a98ee944adc072c950cb144ded8f604ddc91f8f352906ba92"
    },
    "inputs/tools/check_linux_percpu_counter_add_batch_source_ci.py": {
      "bytes": 36065,
      "git_blob": "ada7d1883fdc4fa34d93490bb75a37c48ec4dea9",
      "mode": 384,
      "sha256": "7e0c92714619952f95eef488aabd2fd401453d4550ab31ad58cd77ff3019024e"
    },
    "inputs/tools/check_linux_percpu_counter_fold_source.py": {
      "bytes": 50948,
      "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd",
      "mode": 384,
      "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3"
    },
    "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-fold-abi.json": {
      "bytes": 5882,
      "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29",
      "mode": 384,
      "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-vm-committed-as-batch-abi.json": {
      "bytes": 4933,
      "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
      "mode": 384,
      "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
      "bytes": 5300,
      "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7",
      "mode": 384,
      "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/arch/x86/include/asm/percpu.h": {
      "bytes": 23054,
      "git_blob": "cef9a4ca984140b97e81bbb1a9b143d0bfa30a77",
      "mode": 384,
      "sha256": "17a57f05a43017d4e54de47f30cc4a391a88aca4339739c92e33cfc72577aec4"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/compiler.h": {
      "bytes": 13352,
      "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
      "mode": 384,
      "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/math.h": {
      "bytes": 6091,
      "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
      "mode": 384,
      "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu-defs.h": {
      "bytes": 17604,
      "git_blob": "dbe3267a0a1379ea5afe53ef4f2be0577bbd1684",
      "mode": 384,
      "sha256": "1b96ffe3e7e278df731f9a8596ac7c85d0652b4cd3cbfb1cbd92f6351a4164a3"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-model-8180/independent-review.json": {
      "bytes": 16193,
      "git_blob": "3382d9e159a905ba4af6a6880056f93909532725",
      "mode": 384,
      "sha256": "5086c6ecb26ee4e4c392cc6538c5b90dbe6493a7fa2c4d1c7e269cb8c8e5980b"
    },
    "inputs/validation/linux-percpu-counter-add-batch-source-review-8180/independent-review.json": {
      "bytes": 7776,
      "git_blob": "a268cd20b69fd3c01b6bbf797f585bef8790025f",
      "mode": 384,
      "sha256": "2fb67936e43388f5c8b079c9847f93ca6a7bc0e9bc120cfa3a648c69cd3395e6"
    },
    "invocation-result.json": {
      "bytes": 1174,
      "git_blob": "5e9642fb27b7163ad8687cd5d9bf8f6008125577",
      "mode": 384,
      "sha256": "c3777aa0547c4d1e7757a6ab709d70b062814fe3cd2428034a6c775eb3142f33"
    },
    "invocation-start.json": {
      "bytes": 921,
      "git_blob": "55b3e9acc7dad1fe0be012251eb98b951b9c1506",
      "mode": 384,
      "sha256": "4a111da71bc3e539b38a26dfac76fc060cfc8f9e6f87a5bdf3c825c0527ca8b5"
    },
    "model/attempt-ledger.jsonl": {
      "bytes": 839520,
      "git_blob": "3c0679951dbbb05835d247d16e1fc113e9103443",
      "mode": 384,
      "sha256": "c2229186c8d78ca2408f96e805731cc2bfc967336be75201f50524a2771413ec"
    },
    "model/case-inventory.json": {
      "bytes": 2759726,
      "git_blob": "5e8da214b1a57f0f1bf3c36c8d9391c921160e92",
      "mode": 384,
      "sha256": "8f3d3049179521f407b70860251ee49ef94aa1529fceb4f728753e981de08918"
    },
    "model/cases.jsonl.gz": {
      "bytes": 656015,
      "git_blob": "ed762d74b537ec47b03eb91f5c3641adf41da660",
      "mode": 384,
      "sha256": "87e1e46ac71e06bad3d3239ccf9fcdb19cb220c88a8f120440a246426d2b838e"
    },
    "model/inputs/compatibility/linux-percpu-counter-add-batch-abi.json": {
      "bytes": 12768,
      "git_blob": "ab16fa0a3c08e52c821df4b54dadccc92eae6dd6",
      "mode": 384,
      "sha256": "e18fae61aa943cbdf8026ebcc0a11f7587cd7fa79429ce668e981a199d2107ca"
    },
    "model/inputs/compatibility/linux-percpu-counter-add-batch-source-relation.json": {
      "bytes": 23056,
      "git_blob": "4f34030e52f0ef42b7eb89baed5c15d6452748ae",
      "mode": 384,
      "sha256": "89e34c84a85f5f7327b6fa4b67b47513a21ad6401e6f33f84fe530625d4075a3"
    },
    "model/inputs/docs/linux-percpu-counter-add-batch.md": {
      "bytes": 11762,
      "git_blob": "168baeaf77030f5ceded97c5093a81fa15631f96",
      "mode": 384,
      "sha256": "17e2b958af2d6352fac1c36721f6e93d0610e7d53326a4e208e06b59f9ecb373"
    },
    "model/inputs/src/linux_percpu_counter_add_batch.hepta": {
      "bytes": 10249,
      "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a",
      "mode": 384,
      "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1"
    },
    "model/inputs/tools/check_linux_percpu_counter_add_batch_source.py": {
      "bytes": 59071,
      "git_blob": "a2cc6067424a9c5b299002a22133f69cc2dea5bf",
      "mode": 384,
      "sha256": "e77d90e049885a1a98ee944adc072c950cb144ded8f604ddc91f8f352906ba92"
    },
    "model/inputs/tools/check_linux_percpu_counter_fold_source.py": {
      "bytes": 50948,
      "git_blob": "ca17ac609dc193062e2bd3777a63704019a557fd",
      "mode": 384,
      "sha256": "cb6dc34b5ad795349db4eaa46344d1ebaaf068d1b82aeaa5e1112e60bcdd76f3"
    },
    "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "mode": 384,
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-fold-abi.json": {
      "bytes": 5882,
      "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29",
      "mode": 384,
      "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/compatibility/linux-vm-committed-as-batch-abi.json": {
      "bytes": 4933,
      "git_blob": "fee55e93d13d4cc925b67927df5a7eb27d45e4b6",
      "mode": 384,
      "sha256": "8c5cdbdf973dca9b175e46baf24022aa0212da804e39e1783c9422bdd2f4c021"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
      "bytes": 5300,
      "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7",
      "mode": 384,
      "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/src/linux_vm_committed_as_batch.hepta": {
      "bytes": 9090,
      "git_blob": "ef5b80a8861c05dd3da110f24e3698f73291370f",
      "mode": 384,
      "sha256": "ec45d4e46d6b513e7d397551a5e942a4fcf21dd3bc15a879546784fc153f1981"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/arch/x86/include/asm/percpu.h": {
      "bytes": 23054,
      "git_blob": "cef9a4ca984140b97e81bbb1a9b143d0bfa30a77",
      "mode": 384,
      "sha256": "17a57f05a43017d4e54de47f30cc4a391a88aca4339739c92e33cfc72577aec4"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/compiler.h": {
      "bytes": 13352,
      "git_blob": "cb2f6050bdf7dcada93e394d3c5a06f3f666126c",
      "mode": 384,
      "sha256": "7eeaa0a6fcc1839428b69ffb78b87d9580a5d2b2c81f0ee6b0797054b2ca72b7"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/math.h": {
      "bytes": 6091,
      "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
      "mode": 384,
      "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu-defs.h": {
      "bytes": 17604,
      "git_blob": "dbe3267a0a1379ea5afe53ef4f2be0577bbd1684",
      "mode": 384,
      "sha256": "1b96ffe3e7e278df731f9a8596ac7c85d0652b4cd3cbfb1cbd92f6351a4164a3"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-8180/inputs/linux/lib/percpu_counter.c": {
      "bytes": 10932,
      "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c",
      "mode": 384,
      "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d"
    },
    "model/inputs/validation/linux-percpu-counter-add-batch-source-review-8180/independent-review.json": {
      "bytes": 7776,
      "git_blob": "a268cd20b69fd3c01b6bbf797f585bef8790025f",
      "mode": 384,
      "sha256": "2fb67936e43388f5c8b079c9847f93ca6a7bc0e9bc120cfa3a648c69cd3395e6"
    },
    "model/report.json": {
      "bytes": 20822,
      "git_blob": "43f1ca895e82129f5e41a34c6a310174484ccaaa",
      "mode": 384,
      "sha256": "59e483ecbb70a74fe4086e3b374c6db496386dd957bab27919133890b914fa48"
    },
    "model/trace-record-index.json": {
      "bytes": 495909,
      "git_blob": "86ccc9b86f84377bb6d60aa20a1240d91556334c",
      "mode": 384,
      "sha256": "2ca7a723f7ce61e0502a372b0fd2a55260b77ed5e06620d8a9897a84dcefcba9"
    },
    "report.json": {
      "bytes": 34521,
      "git_blob": "13366f601dd54e3e7d2800daa9b868a16a950c3d",
      "mode": 384,
      "sha256": "94d370fa9c3792d3c816a12c7a68f47cddf7d5c425f7e94f822427739c0310a8"
    }
  },
  "ordinary_case_count": 2764,
  "raw_trace_identity": {
    "bytes": 14256476,
    "sha256": "dc3e7fa58add867e53e7e292522fe9d327305281b5a17d077bfb60998bfb5f9b"
  },
  "saved_statistics": {
    "HIA_calls_during_readback": 0,
    "all_original_row_bytes_reread": true,
    "all_roots_oracle_and_receipts_rechecked": true,
    "counters": {
      "alias_allocation_bytes_compared": 1536,
      "alias_rows": 6,
      "complete_postcall_allocation_bytes_compared": 541006,
      "maximum_depth": 3,
      "maximum_steps": 1283,
      "ordinary_rows": 2764,
      "planning_calls": 2556,
      "steps": 3113686
    },
    "decisions": {
      "local-CAS-attempt": 389,
      "protected-slow-required": 2167,
      "shape-refusal": 208
    },
    "phases": {
      "plan-all-field-bits": 192,
      "plan-baseline": 16,
      "plan-complete-output": 3,
      "plan-ignored-batch-upper32": 204,
      "plan-initial-s32-conversion": 120,
      "plan-mixed-full-width": 128,
      "plan-shape-before-numeric-content": 9,
      "plan-shape-both": 4,
      "plan-shape-input": 42,
      "plan-shape-output": 49,
      "plan-synthetic-full64-boundaries": 384,
      "plan-threshold-neighbors": 60,
      "retry-all-field-bits": 256,
      "retry-baseline": 12,
      "retry-complete-output": 3,
      "retry-ignored-batch-upper32": 204,
      "retry-ignored-observed-upper32": 204,
      "retry-mixed-full-width": 128,
      "retry-retained-cursor-upper32": 102,
      "retry-shape-before-numeric-content": 9,
      "retry-shape-both": 4,
      "retry-shape-input": 42,
      "retry-shape-output": 49,
      "retry-synthetic-high-half-boundaries": 480,
      "retry-threshold-neighbors": 60
    },
    "rows": 2770,
    "sha256": "dc3e7fa58add867e53e7e292522fe9d327305281b5a17d077bfb60998bfb5f9b",
    "statuses": {
      "0": 2556,
      "1": 208
    },
    "uncompressed_bytes": 14256476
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
    need(p["schema"] == "heptakernel.linux-percpu-counter-add-batch-saved-actual-pins.v1", "actual pins schema")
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
    need(type(p["members"]) is dict and len(p["members"]) == 59, "exact original CI archive membership")
    ci_inputs = {**FROZEN, REVIEW_PATH: FROZEN_REVIEW, **CI_SOURCE_PINS}
    need(len(FROZEN) == 23 and len(ci_inputs) == 26, "twenty-three model and twenty-six CI inputs")
    model_names = {"inputs/" + name for name in FROZEN} | set(MODEL_NAMES)
    expected_names = {"model/" + name for name in model_names}
    expected_names |= {"inputs/" + name for name in ci_inputs}
    expected_names |= {"driver.stdout", "driver.stderr", "invocation-start.json", "invocation-result.json", "report.json"}
    need(set(p["members"]) == expected_names, "exact fifty-nine names; no extra source or executable")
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
    """Saved unsigned words, explicit signed threshold and modulo arithmetic."""
    need(export in EXPORTS, "one of the two fixed public plan/retry snapshots")
    required = 24 if export == PLAN_EXPORT else 32
    if (len(payload), len(initial)) != (required, 40):
        return {"status": 1, "output": initial, "reads": [],
                "decision": "shape-refusal", "planning": False}
    observed = little_words(payload)
    cursor, amount, batch_word = observed[:3]
    if export == RETRY_EXPORT:
        # The size4 failed-CAS observation supplies only the new low half.
        # Subtracting the old remainder preserves every old upper bit.
        cursor = cursor - cursor % (1 << 32) + observed[3] % (1 << 32)
    total_bits = (cursor + amount) % WORD
    negative_sum = total_bits >= SIGN
    total_signed = total_bits - WORD if negative_sum else total_bits
    magnitude_bits = (-total_signed if negative_sum else total_signed) % WORD
    magnitude_signed = magnitude_bits - WORD if magnitude_bits >= SIGN else magnitude_bits
    batch_low = batch_word % (1 << 32)
    negative_batch = batch_low >= (1 << 31)
    batch_signed = batch_low - (1 << 32) if negative_batch else batch_low
    slow = int(magnitude_signed >= batch_signed)
    result = (slow, cursor, total_bits, cursor % (1 << 32), total_bits % (1 << 32))
    return {"status": 0, "output": words_bytes(result),
            "reads": [0, 8, 16] if export == PLAN_EXPORT else [0, 8, 16, 24],
            "decision": "protected-slow-required" if slow else "local-CAS-attempt",
            "planning": True, "batch_negative": negative_batch,
            "sum_negative": negative_sum, "route": slow}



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
    """A finite packed-number recipe; enumeration does not run HIA or CAS."""
    result, used = [], set()
    bases = {
        PLAN_EXPORT: (0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xFFFFFFFF00000020),
        RETRY_EXPORT: (0xFEDCBA9876543210, 0x0123456789ABCDEF,
                       0x0000000100000020, 0xA5A5A5A580000001)}

    def add(export, phase, name, values=None, *, payload=None, output_bytes=40, output=None):
        need(export in EXPORTS, "one of two fixed public exports")
        phase = ("plan-" if export == PLAN_EXPORT else "retry-") + phase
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
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": before})

    plan_baselines = (
        (0, 0, 32), (31, 0, 32), (32, 0, 32),
        ((-31) & MASK, 0, 32), ((-32) & MASK, 0, 32),
        (0, 0, 0), (0, 0, 0xFFFFFFFF), (0, 0, 0x80000000),
        (0, SIGN, 32), (SIGN, 0, 32), (SIGN - 1, 1, 32),
        (SIGN, MASK, 32), (MASK, 1, 32), (10, 1, 32),
        (0xFFFFFFFF00000001, 0, 32), (0x7FFFFFFF, 1, 0x7FFFFFFF))
    # Plan baseline13 (10,1,32) chooses route0. Retry baselines4 and5
    # reuse that cursor/amount/batch with fresh lows11 and31: the numeric
    # recheck selects route0 and route1 respectively, without executing CAS.
    retry_baselines = (
        (1, 0, 32, 0xFFFFFFFF),
        (1, 0xFFFFFFFF00000001, 32, 0xFFFFFFFF),
        (MASK, 0, 32, 1), (MASK, 0xFFFFFFFF, 32, 1),
        (10, 1, 32, 11), (10, 1, 32, 31),
        (0, SIGN, 32, 0), (0, SIGN - 1, 32, 0),
        (MASK, 1, 32, MASK),
        (0x0123456789ABCDEF, 0, 32, 0xFEDCBA98FFFFFFFF),
        (0, 0, 0xFFFFFFFF, 0), (0, SIGN, 0x80000000, 0))
    for index, values in enumerate(plan_baselines):
        add(PLAN_EXPORT, "baseline", str(index), values)
    for index, values in enumerate(retry_baselines):
        add(RETRY_EXPORT, "baseline", str(index), values)

    # These target sums exercise either side of >= for positive batch values.
    # A retry is conditional numeric data, never a claimed live CAS failure.
    for batch in (1, 2, 32, 1024, 0x7FFFFFFF):
        for negative in (False, True):
            for delta in (-1, 0, 1):
                target = (batch + delta) * (-1 if negative else 1)
                for placement in (0, 1):
                    label = f"b-{batch}-s-{int(negative)}-d-{delta}-p-{placement}"
                    values = ((target & MASK, 0, batch) if placement == 0
                              else (0, target & MASK, batch))
                    add(PLAN_EXPORT, "threshold-neighbors", label, values)
                    if placement == 0:
                        old, observed, next_cursor = 0xDEADBEEF, 0xFFFFFFFF, 0xFFFFFFFF
                    else:
                        old, observed, next_cursor = MASK, 1, 0xFFFFFFFF00000001
                    add(RETRY_EXPORT, "threshold-neighbors", label,
                        (old, (target - next_cursor) & MASK, batch, observed))

    for export in EXPORTS:
        for field in range(len(bases[export])):
            for bit in range(64):
                values = list(bases[export])
                values[field] ^= 1 << bit
                add(export, "all-field-bits", f"field-{field}-bit-{bit}", values)

    cursors64 = (0, 1, 0x7FFFFFFF, 0x80000000, SIGN - 1, SIGN, MASK - 1, MASK)
    amounts64 = (0, 1, 0xFFFFFFFF, SIGN - 1, SIGN, SIGN + 1, MASK - 1, MASK)
    batches32 = (0, 1, 32, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    for cursor in cursors64:
        for amount in amounts64:
            for batch in batches32:
                add(PLAN_EXPORT, "synthetic-full64-boundaries",
                    f"c-{cursor}-a-{amount}-b-{batch}", (cursor, amount, batch))

    observed_lows = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFE, 0xFFFFFFFF)
    retry_highs = (0, 0xFFFFFFFF00000000, 0x0123456700000000, 0x8000000000000000)
    retry_amounts = (0, 1, SIGN - 1, SIGN, MASK)
    for high in retry_highs:
        for observed in observed_lows:
            for amount in retry_amounts:
                for batch in (0, 32, 0x80000000, 0xFFFFFFFF):
                    add(RETRY_EXPORT, "synthetic-high-half-boundaries",
                        f"h-{high}-o-{observed}-a-{amount}-b-{batch}",
                        (high | 0xABCDEF01, amount, batch, observed))

    # A source-level initial-cursor relation, not an authentic CPU read.
    initial_lows = (0, 1, 0x7FFFFFFE, 0x7FFFFFFF,
                    0x80000000, 0x80000001, 0xFFFFFFFE, 0xFFFFFFFF)
    for low in initial_lows:
        cursor = (low - (1 << 32) if low >= (1 << 31) else low) & MASK
        for amount in retry_amounts:
            for batch in (1, 32, 0x7FFFFFFF):
                add(PLAN_EXPORT, "initial-s32-conversion",
                    f"l-{low}-a-{amount}-b-{batch}", (cursor, amount, batch))

    upper32 = (0, 0xFFFFFFFF) + tuple(1 << bit for bit in range(32))
    for export in EXPORTS:
        for low in batches32:
            for high in upper32:
                values = list(bases[export])
                values[2] = (high << 32) | low
                add(export, "ignored-batch-upper32", f"l-{low}-h-{high}", values)
    for low in observed_lows:
        for high in upper32:
            values = list(bases[RETRY_EXPORT])
            values[3] = (high << 32) | low
            add(RETRY_EXPORT, "ignored-observed-upper32", f"l-{low}-h-{high}", values)
    for high in upper32:
        for observed in (0, 0x80000000, 0xFFFFFFFF):
            add(RETRY_EXPORT, "retained-cursor-upper32", f"h-{high}-o-{observed}",
                ((high << 32) | 0x5A5A5A5A, 0, 32, 0x1122334400000000 | observed))

    state = 0xADDBA7C8180F01D5
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        return state
    for export in EXPORTS:
        for index in range(128):
            values = tuple(random_word() for _ in range(3 if export == PLAN_EXPORT else 4))
            add(export, "mixed-full-width", str(index), values)

    for export in EXPORTS:
        base = bases[export]
        required = 24 if export == PLAN_EXPORT else 32
        for octet in (0, 0xFF, 0x39):
            add(export, "complete-output", str(octet), base, output=bytes([octet]) * 40)
        for size in tuple(range(41)) + (64, 256):
            if size != required:
                add(export, "shape-input", str(size), payload=pattern(size, 0x62))
        for size in tuple(range(49)) + (64,):
            if size != 40:
                add(export, "shape-output", str(size), base, output_bytes=size)
        for in_size, out_size in ((0, 0), (required - 1, 40), (required, 0), (required + 1, 39)):
            add(export, "shape-both", f"{in_size}-{out_size}",
                payload=pattern(in_size, 0x71), output_bytes=out_size)
        for cursor in (0, SIGN, MASK):
            for out_size in (0, 39, 41):
                values = list(base)
                values[0] = cursor
                add(export, "shape-before-numeric-content",
                    f"c-{cursor}-out-{out_size}", values, output_bytes=out_size)
    return result



def case_plan(case):
    expected = numeric_expectation(case["export"], case["payload"], case["output"])
    return {"name": case["name"], "phase": case["phase"], "export": case["export"],
            "input": identity(case["payload"]), "initial_output": identity(case["output"]),
            "expected_status": expected["status"], "expected_output": identity(expected["output"]),
            "expected_decision": expected["decision"], "expected_read_word_offsets": expected["reads"],
            "planning_used": expected["planning"]}


RECEIPT_KEYS = {
    "steps", "step_limit", "maximum_call_depth", "call_depth_limit",
    "function_entries", "block_entries", "operation_counts", "branch_counts",
    "buffer_byte_reads", "buffer_byte_writes", "written_positions",
    "loans_created", "loans_ended", "access_event_sha256",
}
SOURCE_FUNCTIONS = {PLAN_EXPORT, RETRY_EXPORT, "percpu_add_batch_publish_plan",
                    "data_rlimit_read_word", "data_rlimit_write_word"}
SOURCE_OPERATIONS = {
    "buffer.len", "buffer.load", "buffer.store", "const", "compare.eq", "compare.lt",
    "compare.ge", "bool.and", "call", "int.cast", "int.add.wrap", "int.sub.wrap",
    "int.mul.wrap", "int.shr.checked", "int.shl.checked", "bit.or", "bit.and", "bit.xor",
}



def positive_counter(value, label):
    need(type(value) is dict and all(type(k) is str for k in value), label + " map")
    for count in value.values():
        natural(count, 2000000, label + " count")
        need(count > 0, label + " positive canonical count")
    return value


def saved_receipt(receipt, export, payload, initial, expected, alias=False):
    # Fixed numeric bookkeeping on saved counts; no HIA dispatch or new parser.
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
    need(export in EXPORTS, "one original public plan or retry entry")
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
        need(expected["planning"] is False, "no private plan on shape refusal")
        wanted_blocks[export + ".refused"] = 1
        wanted_branches[export + ".shape:false"] = 1
        wanted_ops = {"buffer.len": 2, "const": 3, "compare.eq": 2, "bool.and": 1}
        depth, steps = 1, 13
    else:
        need(expected["status"] == 0 and expected["planning"] is True, "fixed admitted-shape success")
        retry = export == RETRY_EXPORT
        reads = 4 if retry else 3
        batch_negative, sum_negative = expected["batch_negative"], expected["sum_negative"]
        slow = bool(expected["route"])
        signs = int(batch_negative) + int(sum_negative)
        private = "percpu_add_batch_publish_plan"
        wanted_functions.update({private: 1, "data_rlimit_read_word": reads,
                                 "data_rlimit_write_word": 5})
        wanted_blocks.update({
            export + ".capture": 1, private + ".start": 1,
            private + (".negative_batch" if batch_negative else ".nonnegative_batch"): 1,
            private + ".absolute": 1,
            private + (".negative_sum" if sum_negative else ".nonnegative_sum"): 1,
            private + ".threshold": 1,
            private + (".slow" if slow else ".fast"): 1, private + ".publish": 1})
        wanted_branches.update({
            export + ".shape:true": 1,
            private + (".start:true" if batch_negative else ".start:false"): 1,
            private + (".absolute:true" if sum_negative else ".absolute:false"): 1,
            private + (".threshold:true" if slow else ".threshold:false"): 1})
        # A word reader contributes 100 body operations; a writer contributes 92.
        # Public plan/retry contribute 14/21 and the private nonnegative plan 27.
        # Each negative branch adds one const and one wrapping subtraction.
        wanted_ops = {
            "const": 27 * (reads + 5) + 15 + 2 * int(retry) + signs,
            "buffer.len": 2, "compare.eq": 2, "bool.and": 1,
            "call": reads + 6, "int.cast": 16 * (reads + 5) + 6,
            "compare.ge": 3, "int.add.wrap": 16 * (reads + 5) + 1,
            "compare.lt": 9 * (reads + 5), "int.mul.wrap": 8 * (reads + 5),
            "buffer.load": 8 * reads, "int.shl.checked": 8 * reads,
            "bit.or": 8 * reads + int(retry), "bit.xor": 2,
            "int.shr.checked": 40, "buffer.store": 40}
        if retry:
            wanted_ops["bit.and"] = 2
        if signs + int(retry):
            wanted_ops["int.sub.wrap"] = signs + int(retry)
        depth, steps = 3, (1279 if retry else 1133) + 2 * signs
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
         "complete fixed public/private/helper,operation,loop,branch and depth observations")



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
         and row["planning_used"] is expected["planning"], "saved original prediction agrees with independent math")
    need(row["readonly_input_unchanged"] is True and row["all_actual_guards_retained"] is True
         and row["separate_python_allocations"] is True, "saved declared ordinary-root scope")
    compared = len(before[0]) + len(before[1])
    need(row["complete_postcall_allocation_bytes_compared"] == compared, "complete saved byte count")
    saved_receipt(row["source_model_receipt"], case["export"], payload, initial, expected)
    return expected, compared


def alias_row(row, offset, index):
    export = EXPORTS[offset // 3]
    variant = ("same-start", "one-byte-tail", "one-byte-head")[offset % 3]
    name = ("plan:" if export == PLAN_EXPORT else "retry:") + variant
    input_bytes, output_bytes = (24 if export == PLAN_EXPORT else 32), 40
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
            name = ("plan:" if export == PLAN_EXPORT else "retry:") + variant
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
        need(len(members) < 59 and header[257:263] == b"ustar\0"
             and header[263:265] == b"00" and header[156:157] in (b"0", b"\0"),
             "only the fifty-nine expected USTAR regular members")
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
         and artifact["name"] == "linux-percpu-counter-add-batch-source-model-ci", "original artifact belongs to exact run")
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
    need(report["schema"] == "heptakernel.linux-percpu-counter-add-batch-source-model.v1"
         and report["status"] == "SOURCE_MODEL_NUMERIC_PASS", "original positive model report")
    n = pins["ordinary_case_count"]
    need(report["ordinary_case_count"] == n and report["actual_invocations"] == {
        "attempts": n + 6, "returns": n, "source_entries": n, "preentry_refusals": 6},
        "actual ordinary returns and pre-entry refusals remain distinct")
    need(report["source"] == FROZEN[SUBJECT_PATH] and report["source_input_count"] == 23
         and report["source_inputs"] == FROZEN, "complete fixed original model source set")
    core = report["original_source_model"]
    need(core == {"path": CORE_PATH, **FROZEN[CORE_PATH],
                  "loaded_from_same_verified_raw_bytes": True, "cached_project_code_loaded": False,
                  "modified": False, "step_limit": 2000000, "call_depth_limit": 32},
         "unchanged original source model identity and limits")
    structure = report["source_structure_from_original_parser"]
    for key, count in {"functions": 5, "blocks": 24, "statements": 120,
                       "internal_call_sites": 14, "imports": 0}.items():
        need(structure[key] == count, "saved original parser observation, without rerunning parser")
    need(report["source_parser_calls"] == 1 and report["private_export_calls"] == 0,
         "historical one parser and no private export calls")
    for key in ("source_model_access_event_replaced", "source_model_subclassed",
                "source_model_profile_hook_used", "original_source_or_limits_changed",
                "runtime_activation", "genuine_accounting_observed",
                 "live_CPU_or_lock_authority_authenticated", "live_SMP_or_atomicity_qualified",
                 "actual_percpu_or_vm_committed_as_publication",
                "live_CAS_or_atomicity_qualified", "live_lock_IRQ_migration_qualified",
                "actual_counter_update", "actual_C_abs_MIN_equivalence",
                "actual_C_signed_overflow_equivalence"):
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
    expected_inventory = {}
    for name, raw in members.items():
        if name.startswith("model/") and name != "model/report.json":
            expected_inventory[name[6:]] = {**identity(raw), "mode": pins["members"][name]["mode"]}
    need(len(expected_inventory) == 27 and report["artifact_inventory"] == expected_inventory,
         "all twenty-seven original model artifacts and modes")
    for member, report_key in (("case-inventory.json", "finite_expected_inventory"),
                               ("trace-record-index.json", "trace_row_index")):
        need(identity(members["model/" + member]) == report[report_key], "whole raw model plan/index identity")
    need(identity(members["model/attempt-ledger.jsonl"]) == report["attempt_ledger_readback"]["identity"],
         "whole original ledger identity")
    return n


def verify_ci_report(ci, model, members, pins, ci_sources):
    need(ci["schema"] == "heptakernel.linux-percpu-counter-add-batch-source-model-ci.v1"
         and ci["status"] == "PASS", "positive original CI wrapper receipt")
    need(ci["repository"] == REPOSITORY and ci["source_commit"] == pins["source_commit"]
         and ci["source_ref"] == "refs/heads/" + BRANCH, "original CI source relation")
    need(ci["source_input_count"] == 26 and ci["inputs"] == ci_sources, "all twenty-six CI input identities")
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
    need(ci["original_model_source_input_count"] == 23 and ci["original_model_regular_files"] == 28
         and ci["original_model_report"] == identity(members["model/report.json"]), "original model report binding")
    model_inventory = {name[6:]: {**identity(raw), "mode": pins["members"][name]["mode"]}
                       for name, raw in members.items() if name.startswith("model/")}
    need(ci["original_model_artifacts"] == model_inventory and len(model_inventory) == 28,
         "complete original twenty-eight-file model custody")
    all_other = {name: {**identity(raw), "mode": pins["members"][name]["mode"]}
                 for name, raw in members.items() if name != "report.json"}
    need(ci["artifacts_excluding_ci_report"] == all_other and len(all_other) == 58,
         "all fifty-eight original CI artifacts excluding its report")
    for member, key in (("driver.stdout", "stdout"), ("driver.stderr", "stderr"),
                        ("invocation-start.json", "invocation_start"),
                        ("invocation-result.json", "invocation_result")):
        need(ci[key] == identity(members[member]), "original command or invocation identity")
    need(members["driver.stderr"] == b"", "original successful driver stderr is empty")
    start = exact_json(members["invocation-start.json"])
    result = exact_json(members["invocation-result.json"])
    need(start["schema"] == "heptakernel.percpu-counter-add-batch-model-invocation-start.v1"
         and start["driver"] == FROZEN[DRIVER_PATH] and start["process_start_not_yet_observed"] is True,
         "actual pre-spawn observation is not falsely promoted")
    need(result["schema"] == "heptakernel.percpu-counter-add-batch-model-invocation-result.v1"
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
         and argv[8] == root + "/build/linux-percpu-counter-add-batch-source-model-ci/run/model",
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
            "event": "percpu-counter-add-batch-source-progress", "completed_ordinary_returns": completed,
            "observed_source_entries": completed, "recorded_rows": completed},
            "real cumulative original progress only")
    final = exact_json(stdout[-1].encode("ascii"))
    need(final == {"status": model["status"], "report": argv[8] + "/report.json",
                   "report_identity": identity(members["model/report.json"]),
                   "actual_invocations": model["actual_invocations"]},
         "final original driver stdout belongs to the complete model report")
    return {"driver_starts": 1, "driver_exit_code": 0,
            "original_model_ordinary_returns": model["ordinary_case_count"],
            "original_preentry_alias_refusals": 6, "all_59_original_members_bound": True}



def inspect_saved_trace(members, model, pins, cases, checked_stream):
    inventory_raw = members["model/case-inventory.json"]
    inventory = exact_json(inventory_raw)
    n = len(cases)
    need(n == pins["ordinary_case_count"] and 0 < n <= MAX_CASES,
         "exact future bound count versus mechanically retained pure fixture enumeration")
    public_cases = [case_plan(case) for case in cases]
    expected_inventory = {"schema": "heptakernel.linux-percpu-counter-add-batch-source-inputs.v1",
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
                stats["planning_calls"] += int(expected["planning"])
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
                print(json.dumps({"event": "saved-percpu-counter-add-batch-records-reviewed",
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
                "archive": identity(packed), "original_member_count": 59,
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
        need(len(source_raw) == 26, "complete original CI source closure")
        review = exact_json(source_raw[REVIEW_PATH])
        need(review["schema"] == "heptakernel.linux-percpu-counter-add-batch-campaign-independent-review.v1"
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
        need(manifest == {"schema": "heptakernel.linux-percpu-counter-add-batch-model-ci-archive.v1",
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
            "schema": "heptakernel.linux-percpu-counter-add-batch-saved-data-review.v1",
            "status": "SAVED_DATA_NUMERIC_REVIEW_PASS",
            "official_success": official, "original_CI_receipt": identity(members["report.json"]),
            "original_model_receipt": identity(members["model/report.json"]),
            "archive": archive, "log_exports": log_headers, "final_original_log_summary": final_log,
            "original_source_inputs": original_source_ids, "original_source_input_count": 26,
            "raw_evidence_inputs": evidence_ids, "reviewer_source": identity(own_raw),
            "original_CI_wrapper_summary": ci_summary, "saved_data": completed,
            "checked_records": identity(checked_raw),
            "all_original_source_and_evidence_bytes_reread": True,
            "original_JSON_or_trace_bytes_modified": False,
            "source_fixture_recipe": "Frozen two-export finite input recipe with an explicit initial signed-low32 conversion; no dynamic extraction or original module loading.",
            "independent_integer_oracle": "Modulo64 cursor+amount, explicitly signed wrapped magnitude and signed-low32 threshold; retry subtracts the old low remainder and adds only the fresh low32, retaining old high32.",
            "access_review_scope": "Saved original SHA256 receipt compared with an independently derived ordered byte schedule and complete pre/post roots. No physical access observation is claimed.",
            "receipt_review_scope": "Fixed five-function call/block/branch/operation/byte counts; shape13, plan1133+2*signs and retry1279+2*signs tick bookkeeping; no HIA parser, dispatcher, source interpreter or new language validator.",
            "new_HIA_parser_calls": 0, "new_HIA_source_model_calls": 0, "original_driver_calls": 0,
            "author_calls": 0, "compiler_calls": 0, "linker_calls": 0, "native_subject_entries": 0,
            "native_libraries_loaded": 0, "provider_entries": 0, "guest_entries": 0,
            "runtime_activation": False, "genuine_accounting_observed": False,
            "live_CPU_or_lock_authority_authenticated": False,
            "live_SMP_or_atomicity_qualified": False,
            "actual_percpu_or_vm_committed_as_publication": False,
            "live_CAS_or_atomicity_qualified": False,
            "live_lock_IRQ_migration_qualified": False,
            "actual_counter_update": False,
            "actual_C_abs_MIN_equivalence": False,
            "actual_C_signed_overflow_equivalence": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Only the saved finite ordinary source-model transcript is rechecked.",
                "A successful saved-data review is not original compiler, machine-code, live MM, authority or runtime qualification.",
                "No live per-CPU counter, CPU mask, lock, atomic primitive, synchronized SMP observation or vm_committed_as publication is accessed.",
                "Retry evidence is conditional numeric data; no actual CAS failure or fresh low32 producer is authenticated.",
                "A local-CAS route is only an operand plan. A slow route still needs a fresh protected local observation.",
                "S64_MIN wrapped absolute and signed overflow are declared bit-vector rules; original C target equivalence remains OPEN.",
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
            "schema": "heptakernel.linux-percpu-counter-add-batch-saved-data-review-failure.v1",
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
