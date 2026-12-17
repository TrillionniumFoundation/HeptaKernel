#!/usr/bin/env python3
"""Read only frozen saved VM-commit source-model evidence.

ACTUAL-EVIDENCE BOUND SOURCE: successful run 49985890428, job 154077749115.
This bound revision has not been executed. No original source model, parser,
campaign, author, compiler, linker, library or target entry is imported or run.
The fixed successful-run evidence identities are checked before creating any
output directory or independently rebuilding the pure arithmetic input recipe.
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

OWN_PATH = "tools/review_linux_vm_commit_policy_saved.py"
DRIVER_PATH = "tools/check_linux_vm_commit_policy_source.py"
CORE_PATH = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
SUBJECT_PATH = "src/linux_vm_commit_policy.hepta"
ABI_PATH = "compatibility/linux-vm-commit-policy-abi.json"
RELATION_PATH = "compatibility/linux-vm-commit-policy-source-relation.json"
REVIEW_PATH = "validation/linux-vm-commit-policy-source-model-8180/independent-source-review.json"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
LIMIT = "native_linux_vm_commit_limit_snapshot"
ENOUGH = "native_linux_vm_enough_memory_snapshot"
EXPORTS = (LIMIT, ENOUGH)
WORD = 1 << 64
MASK = WORD - 1
SIGN = 1 << 63
GUARD = 32
MAX_CASES = 6000
MAX_TRACE = 64 * 1024 * 1024
MAX_LINE = 65536
MAX_EVIDENCE_FILE = 128 * 1024 * 1024
MAX_TAR = 160 * 1024 * 1024
MODEL_NAMES = ("case-inventory.json", "cases.jsonl.gz", "attempt-ledger.jsonl",
               "trace-record-index.json", "report.json")
FILE_MARK = "HEPTAKERNEL_COMMIT_POLICY_MODEL_FILE_V1 "
PART_MARK = "HEPTAKERNEL_COMMIT_POLICY_MODEL_PART_V1 "

# All ordinary source inputs are data only; neither Python nor HIA is loaded.
FROZEN = json.loads(r'''{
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
  "compatibility/linux-vm-commit-policy-source-relation.json": {
    "bytes": 9832,
    "sha256": "0543a9b7159ef26d1f09690911b778d6bbe5fa539179dd67146e23036b70705c",
    "git_blob": "9f295ac53cc2f2a79a9b2c072b289fbb4b0caf2d"
  },
  "docs/linux-vm-commit-policy.md": {
    "bytes": 8872,
    "sha256": "b15823f132b2a35d50983f8e472c2279e837c2fea2d46cc3187363ba7d04bb35",
    "git_blob": "fd155ccfc783fffd726a95be71c486fe6ebeaa13"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/mman.h": {
    "bytes": 4265,
    "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058",
    "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/uapi/linux/mman.h": {
    "bytes": 1871,
    "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8",
    "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/Makefile": {
    "bytes": 81061,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/linux/include/vdso/page.h": {
    "bytes": 814,
    "sha256": "fa583d2a3e6097cc91c569552d971e5320f775feeeda99fb11bb9a664a014596",
    "git_blob": "bc47186c07fc9c97c6a8286256dd7e4b3b923c8f"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "tools/check_linux_vm_commit_policy_source.py": {
    "bytes": 50791,
    "sha256": "291f7ddf887cbbbd06491ac92544c0b01765f940479a24c69313c697dc888e96",
    "git_blob": "7ee499965b3cd57fc394a1210b7a4e6b98fad38d"
  }
}''')
FROZEN_REVIEW = {
    "bytes": 22013,
    "sha256": "b1a4e6029e1d66e6ba111f17daa63cb37f47690c218ffd3fb071dbf53410c47e",
    "git_blob": "bab5115d678c8d2c6b5d17d9890f8aaccfe3778b",
}

# Exact inactive CI source drafts, treated only as bytes. If integration changes
# either draft, this template must be revised and independently reviewed.
CI_SOURCE_PINS = {
    "tools/check_linux_vm_commit_policy_source_ci.py": {
        "bytes": 33095,
        "sha256": "bada26f34f755bb7b3c8e7ec45fedb1807ade254ae14bd45d2b85674fb5f6a80",
        "git_blob": "1db5420b06615d4df2b93f64a8ee132ed6ccdd5a",
    },
    ".github/workflows/linux-vm-commit-policy-source-model.yml": {
        "bytes": 4363,
        "sha256": "2f025b438728432c574bdaf4d60728110c824ed574ef454d3941b0b8c7f1f6cf",
        "git_blob": "c137d873903aa384190944c5e6f6fdeaac65a793",
    },
}

# Set only in a later independently reviewed revision after the real run.
# Required schema and exact keys are checked by actual_pins() before I/O.
ACTUAL_PINS = {
  "schema": "heptakernel.linux-vm-commit-policy-saved-actual-pins.v1",
  "run_id": 49985890428,
  "job_id": 154077749115,
  "source_commit": "be37d6e3ce356cb049d18ad4b483ad28fa23b04c",
  "run_attempt": 1,
  "workflow_path": ".github/workflows/linux-vm-commit-policy-source-model.yml",
  "evidence_files": {
    "api-run.json": {
      "bytes": 13832,
      "sha256": "b831fd9df4e1d0a2007036767476080ae6cae38ae11d64eb519748a7fc99b55a",
      "git_blob": "8abdeaeca1c4f9638a302ba1b31aa79ca8ee8ace"
    },
    "api-jobs.json": {
      "bytes": 2964,
      "sha256": "4033bff7113b456888c2958e472a0236223f1a1bcb3d441be54ba60540262817",
      "git_blob": "8651be9f3fa163757063a338401ae755c2fc113d"
    },
    "api-artifacts.json": {
      "bytes": 787,
      "sha256": "f4cdbec8125548c3ebe1312457bc0a5fcf220589e119d7671a973695ac48578d",
      "git_blob": "1438db9df53bea40d85a8288125608d1c9c16f0e"
    },
    "job.log": {
      "bytes": 2387240,
      "sha256": "98c0d8e63d8d1ff447250c9fece1aef7a16d300a63f7e3b86becd9e897462903",
      "git_blob": "183986ee54d255867011e934bc13a49cc4398283"
    },
    "archive-manifest.json": {
      "bytes": 11819,
      "sha256": "6a941dd7394c11d42cf46612d35678333525507856245278d21457d98ee700b7",
      "git_blob": "82c9c7e6b36dd8cb3df73f1cd44a6b1f2e31d692"
    },
    "evidence.tar.gz.b64": {
      "bytes": 2202309,
      "sha256": "cea6f063990a16fbd1a22e97a2ac2ab65e949e6b93a02cdf37d7b5243ea005b2",
      "git_blob": "db23437d88d72e02b218f02ad9f7186f60604987"
    }
  },
  "archive": {
    "bytes": 1651730,
    "git_blob": "71839853bacb8ea5b2151f20761adeb60962d314",
    "sha256": "3690d08b004d22208c4b3d545f99197302e3725ec693137f86de2a97e2d975d2"
  },
  "members": {
    "driver.stderr": {
      "bytes": 0,
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
      "mode": 384,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    "driver.stdout": {
      "bytes": 9833,
      "git_blob": "2693eb8d18b55f6b92223c22e1e343c4443bf9b6",
      "mode": 384,
      "sha256": "0a8cbc44a541a5b3a64e008a4a80d6104cb6b8cfe39f31757e0506ed24e8211d"
    },
    "inputs/.github/workflows/linux-vm-commit-policy-source-model.yml": {
      "bytes": 4363,
      "git_blob": "c137d873903aa384190944c5e6f6fdeaac65a793",
      "mode": 384,
      "sha256": "2f025b438728432c574bdaf4d60728110c824ed574ef454d3941b0b8c7f1f6cf"
    },
    "inputs/compatibility/linux-vm-commit-policy-abi.json": {
      "bytes": 10173,
      "git_blob": "8b524454b00fa4820efbb8c5566b87fa97aae8e3",
      "mode": 384,
      "sha256": "086493dab9e85bd30d9cd7452f2b48fbe741dfa93d14fae576c810f0ec638e57"
    },
    "inputs/compatibility/linux-vm-commit-policy-source-relation.json": {
      "bytes": 9832,
      "git_blob": "9f295ac53cc2f2a79a9b2c072b289fbb4b0caf2d",
      "mode": 384,
      "sha256": "0543a9b7159ef26d1f09690911b778d6bbe5fa539179dd67146e23036b70705c"
    },
    "inputs/docs/linux-vm-commit-policy.md": {
      "bytes": 8872,
      "git_blob": "fd155ccfc783fffd726a95be71c486fe6ebeaa13",
      "mode": 384,
      "sha256": "b15823f132b2a35d50983f8e472c2279e837c2fea2d46cc3187363ba7d04bb35"
    },
    "inputs/src/linux_vm_commit_policy.hepta": {
      "bytes": 17426,
      "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5",
      "mode": 384,
      "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a"
    },
    "inputs/tools/check_linux_vm_commit_policy_source.py": {
      "bytes": 50791,
      "git_blob": "7ee499965b3cd57fc394a1210b7a4e6b98fad38d",
      "mode": 384,
      "sha256": "291f7ddf887cbbbd06491ac92544c0b01765f940479a24c69313c697dc888e96"
    },
    "inputs/tools/check_linux_vm_commit_policy_source_ci.py": {
      "bytes": 33095,
      "git_blob": "1db5420b06615d4df2b93f64a8ee132ed6ccdd5a",
      "mode": 384,
      "sha256": "bada26f34f755bb7b3c8e7ec45fedb1807ade254ae14bd45d2b85674fb5f6a80"
    },
    "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/mman.h": {
      "bytes": 4265,
      "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
      "mode": 384,
      "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/uapi/linux/mman.h": {
      "bytes": 1871,
      "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f",
      "mode": 384,
      "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/vdso/page.h": {
      "bytes": 814,
      "git_blob": "bc47186c07fc9c97c6a8286256dd7e4b3b923c8f",
      "mode": 384,
      "sha256": "fa583d2a3e6097cc91c569552d971e5320f775feeeda99fb11bb9a664a014596"
    },
    "inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
    },
    "inputs/validation/linux-vm-commit-policy-source-model-8180/independent-source-review.json": {
      "bytes": 22013,
      "git_blob": "bab5115d678c8d2c6b5d17d9890f8aaccfe3778b",
      "mode": 384,
      "sha256": "b1a4e6029e1d66e6ba111f17daa63cb37f47690c218ffd3fb071dbf53410c47e"
    },
    "invocation-result.json": {
      "bytes": 1148,
      "git_blob": "2e1031d578149c894127736a891a40e1bcbe91db",
      "mode": 384,
      "sha256": "7747fab35766f722cc8a027e113523c271b022ef03c207d4c9f8fcf29f7202fb"
    },
    "invocation-start.json": {
      "bytes": 894,
      "git_blob": "0932351180277153ad8c2ea57652e3d757ad058b",
      "mode": 384,
      "sha256": "fe6747638acc0e4af2ca317aa6fe03a1d933230cdd62ab959a3872a78678e868"
    },
    "model/attempt-ledger.jsonl": {
      "bytes": 972156,
      "git_blob": "82ad1c6807a80294512f31b8a2a912fb793ea3cc",
      "mode": 384,
      "sha256": "d2d9f6c810a1b0351ea85bea6e84901a6a02739b45c7b5acf539bbfe7706aaa9"
    },
    "model/case-inventory.json": {
      "bytes": 3696313,
      "git_blob": "8346693d1ed3fb39ccfc54ecf4f3f64e4eca43a9",
      "mode": 384,
      "sha256": "4058229074b51fb881a42e746a3c34f6a9905669afb8b1cd45d246696c3aff57"
    },
    "model/cases.jsonl.gz": {
      "bytes": 882753,
      "git_blob": "c1c8f9253ecd13dfdb218453b26a5a0412e49e69",
      "mode": 384,
      "sha256": "5081404880c5cbdbc34210308847ddf1a350f0552e3a4d814d4153b3aff5455c"
    },
    "model/inputs/compatibility/linux-vm-commit-policy-abi.json": {
      "bytes": 10173,
      "git_blob": "8b524454b00fa4820efbb8c5566b87fa97aae8e3",
      "mode": 384,
      "sha256": "086493dab9e85bd30d9cd7452f2b48fbe741dfa93d14fae576c810f0ec638e57"
    },
    "model/inputs/compatibility/linux-vm-commit-policy-source-relation.json": {
      "bytes": 9832,
      "git_blob": "9f295ac53cc2f2a79a9b2c072b289fbb4b0caf2d",
      "mode": 384,
      "sha256": "0543a9b7159ef26d1f09690911b778d6bbe5fa539179dd67146e23036b70705c"
    },
    "model/inputs/docs/linux-vm-commit-policy.md": {
      "bytes": 8872,
      "git_blob": "fd155ccfc783fffd726a95be71c486fe6ebeaa13",
      "mode": 384,
      "sha256": "b15823f132b2a35d50983f8e472c2279e837c2fea2d46cc3187363ba7d04bb35"
    },
    "model/inputs/src/linux_vm_commit_policy.hepta": {
      "bytes": 17426,
      "git_blob": "11efcc3e6e56253c1996d1fbfa4c3f66c72429f5",
      "mode": 384,
      "sha256": "7a935c73839507bbf9aa323a592e610de8729858bfe82626eb4817464416fc0a"
    },
    "model/inputs/tools/check_linux_vm_commit_policy_source.py": {
      "bytes": 50791,
      "git_blob": "7ee499965b3cd57fc394a1210b7a4e6b98fad38d",
      "mode": 384,
      "sha256": "291f7ddf887cbbbd06491ac92544c0b01765f940479a24c69313c697dc888e96"
    },
    "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
      "bytes": 44786,
      "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
      "mode": 384,
      "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
      "bytes": 13948,
      "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
      "mode": 384,
      "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "mode": 384,
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "mode": 384,
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/Makefile": {
      "bytes": 81061,
      "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8",
      "mode": 384,
      "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/mman.h": {
      "bytes": 4265,
      "git_blob": "389521594c69c2fafcd6975434b7b2f09db35db5",
      "mode": 384,
      "sha256": "d7bf787c910d9a7cbabee3a50c512ce3aad78d63659b0c968adca16b5916b058"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/linux/percpu_counter.h": {
      "bytes": 6977,
      "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12",
      "mode": 384,
      "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/uapi/linux/mman.h": {
      "bytes": 1871,
      "git_blob": "e89d00528f2fb4de695e7fc163b3f7aadc53f72f",
      "mode": 384,
      "sha256": "52171ae3d85576f1f1bbc9cb1c7b77888fd8e4e44b71ab23a95e11bec4e460c8"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/include/vdso/page.h": {
      "bytes": 814,
      "git_blob": "bc47186c07fc9c97c6a8286256dd7e4b3b923c8f",
      "mode": 384,
      "sha256": "fa583d2a3e6097cc91c569552d971e5320f775feeeda99fb11bb9a664a014596"
    },
    "model/inputs/validation/linux-vm-commit-policy-source-8180/inputs/linux/mm/util.c": {
      "bytes": 43965,
      "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8",
      "mode": 384,
      "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2"
    },
    "model/report.json": {
      "bytes": 14423,
      "git_blob": "f3dbe14516bc0090ce7c5463145e991b6ddf2fe1",
      "mode": 384,
      "sha256": "0c00a015e6f53a001e8635f8a7db28b1eab7f9c76d60f968cab151582aca8bce"
    },
    "model/trace-record-index.json": {
      "bytes": 671508,
      "git_blob": "63cbab5b8e2ac581735369e0fbf68d022c003202",
      "mode": 384,
      "sha256": "9a6dd5f36a30e4a52f63b8c3adbd9b3e8da27f2de34ecb9f071824ea9c9af988"
    },
    "report.json": {
      "bytes": 24148,
      "git_blob": "02cb88d43da5b423622e39d2360f2d874a24e803",
      "mode": 384,
      "sha256": "7c8840e490f8154f57501da8a0dcaff16ccbfd357ea5de5d1f5caa196104d316"
    }
  },
  "ordinary_case_count": 3745,
  "raw_trace_identity": {
    "bytes": 19714666,
    "sha256": "fdebb6f9c13831fb974e831a7ca2ca80699ed253429218f5e5f9ddfb30c84b7b"
  },
  "saved_statistics": {
    "HIA_calls_during_readback": 0,
    "all_original_row_bytes_reread": True,
    "all_roots_oracle_and_receipts_rechecked": True,
    "counters": {
      "alias_allocation_bytes_compared": 1536,
      "alias_rows": 6,
      "complete_postcall_allocation_bytes_compared": 777596,
      "division_calls": 3014,
      "maximum_depth": 4,
      "maximum_steps": 3443,
      "ordinary_rows": 3745,
      "steps": 7996803
    },
    "decisions": {
      "always-accepted": 110,
      "fixed-kbytes": 201,
      "guess-accepted": 96,
      "guess-refused": 40,
      "ratio": 1922,
      "shape-refusal": 188,
      "strict-accepted": 940,
      "strict-refused": 248
    },
    "phases": {
      "admin-wrap": 96,
      "all-field-bits": 1152,
      "baseline": 3,
      "cap-int32": 16,
      "division-boundaries": 733,
      "division-remainders": 716,
      "fixed-limit": 40,
      "guess-unsigned": 39,
      "helper-return": 2,
      "ignored-fields": 105,
      "limit-wrap": 90,
      "mixed-full-width": 384,
      "mm-presence": 5,
      "policy-width": 11,
      "ratio-int32": 30,
      "reserve-units": 80,
      "rollback-argument": 5,
      "shape-both": 8,
      "shape-input": 146,
      "shape-output": 34,
      "strict-signed": 50
    },
    "rows": 3751,
    "sha256": "fdebb6f9c13831fb974e831a7ca2ca80699ed253429218f5e5f9ddfb30c84b7b",
    "statuses": {
      "0": 3557,
      "1": 188
    },
    "uncompressed_bytes": 19714666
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
    need(p["schema"] == "heptakernel.linux-vm-commit-policy-saved-actual-pins.v1", "actual pins schema")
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
    need(type(p["members"]) is dict and len(p["members"]) == 43, "exact original CI archive membership")
    ci_inputs = {**FROZEN, REVIEW_PATH: FROZEN_REVIEW, **CI_SOURCE_PINS}
    need(len(FROZEN) == 15 and len(ci_inputs) == 18, "fifteen model and eighteen CI inputs")
    model_names = {"inputs/" + name for name in FROZEN} | set(MODEL_NAMES)
    expected_names = {"model/" + name for name in model_names}
    expected_names |= {"inputs/" + name for name in ci_inputs}
    expected_names |= {"driver.stdout", "driver.stderr", "invocation-start.json", "invocation-result.json", "report.json"}
    need(set(p["members"]) == expected_names, "exact forty-three names; no extra source or executable")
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


def signed64(word):
    return word if word < SIGN else word - WORD


def c_limit(kbytes, ram, huge, ratio_word, swap):
    # The C int ratio converts to unsigned long for multiplication. Explicit
    # low32/sign conversion is independent from the HIA 64-step divide body.
    if kbytes:
        pages = kbytes // 4
    else:
        low32 = ratio_word % (1 << 32)
        ratio = low32 if low32 < (1 << 31) else low32 - (1 << 32)
        pages = (((ram - huge) % WORD) * (ratio % WORD) % WORD) // 100
    return (pages + swap) % WORD


def numeric_expectation(export, payload, initial):
    need(export in EXPORTS, "only the two public snapshot contracts")
    shape = (40, 8) if export == LIMIT else (104, 24)
    if (len(payload), len(initial)) != shape:
        return {"status": 1, "output": initial, "reads": [], "decision": "shape-refusal",
                "divide": False, "quotient": None, "strict": False}
    value = little_words(payload)
    if export == LIMIT:
        result = c_limit(*value)
        quotient = None
        if value[0] == 0:
            low = value[3] % (1 << 32)
            signed_ratio = low if low < (1 << 31) else low - (1 << 32)
            quotient = (((value[1] - value[2]) % WORD) * signed_ratio % WORD) // 100
        return {"status": 0, "output": words_bytes((result,)), "reads": [0, 8, 16, 24, 32],
                "decision": "fixed-kbytes" if value[0] else "ratio",
                "divide": value[0] == 0, "quotient": quotient, "strict": False}
    policy, pages, capability, mm, kb, ram, huge, ratio, swap, admin, user, total, counter = value
    code = policy % (1 << 32)
    reads, division, quotient = [0], False, None
    strict = code not in (0, 1)
    if code == 1:
        admit, tag = True, "always"
    elif code == 0:
        reads.extend((8, 40, 64))
        admit, tag = pages <= (ram + swap) % WORD, "guess"
    else:
        reads.extend((32, 40, 48, 56, 64, 16))
        allowance = c_limit(kb, ram, huge, ratio, swap)
        division = kb == 0
        if division:
            low = ratio % (1 << 32)
            signed_ratio = low if low < (1 << 31) else low - (1 << 32)
            quotient = (((ram - huge) % WORD) * signed_ratio % WORD) // 100
        if capability % (1 << 32) == 0:
            reads.append(72)
            allowance = (allowance - admin // 4) % WORD
        reads.append(24)
        if mm:
            reads.extend((80, 88))
            # Both right-shifted unsigned inputs fit in positive signed long;
            # therefore this integer minimum preserves the pinned min_t(long).
            allowance = (allowance - min(total // 32, user // 4)) % WORD
        reads.append(96)
        admit, tag = signed64(counter) < signed64(allowance), "strict"
    if admit:
        output = words_bytes((0, 0, 0))
    else:
        reads.append(8)
        output = words_bytes((WORD - 12, 1, pages))
    return {"status": 0, "output": output, "reads": reads,
            "decision": tag + ("-accepted" if admit else "-refused"),
            "divide": division, "quotient": quotient, "strict": strict}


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
    """Only deterministic mathematical inputs; this function never calls HIA."""
    result, used = [], set()
    base_limit = (0, 0x200000, 0x2000, 50, 0x10000)
    base_admission = (2, 1, 0, 1, 0, 0x200000, 0x2000, 50,
                      0x10000, 16384, 131072, 4096, 0)

    def add(phase, name, export, values=None, *, payload=None, output_bytes=None):
        key = phase + ":" + name
        need(key not in used and len(result) < MAX_CASES, "unique bounded finite input")
        used.add(key)
        need((values is None) != (payload is None), "one input representation")
        data = words_bytes(values) if values is not None else payload
        out_len = (8 if export == LIMIT else 24) if output_bytes is None else output_bytes
        need(type(data) is bytes and 0 <= len(data) <= 256
                and type(out_len) is int and 0 <= out_len <= 64, "fully allocated small payloads")
        result.append({"name": key, "phase": phase, "export": export,
                       "payload": data, "output": pattern(out_len, 0xA9)})

    add("baseline", "limit-ratio", LIMIT, base_limit)
    add("baseline", "limit-fixed", LIMIT, (0x400000, *base_limit[1:]))
    add("baseline", "strict", ENOUGH, base_admission)

    for export, base in ((LIMIT, base_limit), (ENOUGH, base_admission)):
        tag = "limit" if export == LIMIT else "admission"
        for field in range(len(base)):
            for bit in range(64):
                values = list(base)
                values[field] ^= 1 << bit
                add("all-field-bits", f"{tag}-field-{field}-bit-{bit}", export, values)

    numerators = {0, 1, 2, 98, 99, 100, 101, 198, 199, 200, 201,
                  SIGN - 1, SIGN, SIGN + 1, MASK - 1, MASK}
    for bit in range(64):
        for delta in (-1, 0, 1):
            value = (1 << bit) + delta
            if 0 <= value <= MASK:
                numerators.add(value)
    quotient_values = set(range(129)) | {1 << bit for bit in range(58)} | {MASK // 100 - 1, MASK // 100}
    for quotient in quotient_values:
        for delta in (-1, 0, 1):
            value = quotient * 100 + delta
            if 0 <= value <= MASK:
                numerators.add(value)
    for value in sorted(numerators):
        add("division-boundaries", "numerator-" + str(value),
            LIMIT, (0, value, 0, 1, 0))
    for quotient in (0, 1, 2, 17, 1 << 32, 1 << 56, MASK // 100 - 1, MASK // 100):
        for remainder in range(100):
            value = quotient * 100 + remainder
            if value <= MASK:
                add("division-remainders", f"q-{quotient}-r-{remainder}",
                    LIMIT, (0, value, 0, 1, 0))

    ratios = (0, 1, 2, 50, 99, 100, 101, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    for ratio in ratios:
        for high in (0, 1 << 32, 0xFFFFFFFF00000000):
            add("ratio-int32", f"low-{ratio}-upper-{high}", LIMIT,
                (0, 0x100000001, 7, high | ratio, 11))
    geometry = ((0, 0), (0, 1), (1, 0), (1, MASK), (MASK, 0),
                (MASK, MASK), (SIGN, 0), (SIGN - 1, SIGN),
                (MASK // 100 + 1, 0))
    for index, (ram, huge) in enumerate(geometry):
        for ratio in ratios:
            add("limit-wrap", f"geometry-{index}-ratio-{ratio}", LIMIT,
                (0, ram, huge, ratio, MASK))
    for kbytes in (1, 2, 3, 4, 5, 4095, 4096, 4097, SIGN, MASK):
        for swap in (0, 1, SIGN, MASK):
            add("fixed-limit", f"kbytes-{kbytes}-swap-{swap}",
                LIMIT, (kbytes, MASK, MASK - 1, MASK, swap))

    for policy in (0, 1, 2, 3, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
                   1 << 32, (1 << 32) | 1, SIGN, MASK):
        values = list(base_admission)
        values[0] = policy
        add("policy-width", str(policy), ENOUGH, values)
    for policy in (0, 1):
        indices = range(1, 13) if policy == 1 else (2, 3, 4, 6, 7, 9, 10, 11, 12)
        for field in indices:
            for replacement in (0, 1, 1 << 32, SIGN, MASK):
                values = list(base_admission)
                values[0], values[field] = policy, replacement
                add("ignored-fields", f"policy-{policy}-field-{field}-value-{replacement}",
                    ENOUGH, values)
    for cap in (0, 1, 2, 0xFFFFFFFF, 1 << 32, (1 << 32) | 1, SIGN, MASK):
        for mm in (0, 1):
            values = list(base_admission)
            values[2], values[3], values[9] = cap, mm, MASK
            add("cap-int32", f"cap-{cap}-mm-{mm}", ENOUGH, values)
    for mm in (0, 1, 2, SIGN, MASK):
        values = list(base_admission)
        values[3], values[10], values[11] = mm, MASK, MASK
        add("mm-presence", str(mm), ENOUGH, values)

    for ram, swap in ((0, 0), (1, 0), (0, MASK), (MASK, 0),
                      (MASK, 1), (SIGN, SIGN), (SIGN - 1, 1)):
        total = (ram + swap) & MASK
        pages_values = {0, 1, SIGN - 1, SIGN, MASK,
                        (total - 1) & MASK, total, (total + 1) & MASK}
        for pages in sorted(pages_values):
            values = list(base_admission)
            values[0], values[1], values[5], values[8] = 0, pages, ram, swap
            add("guess-unsigned", f"ram-{ram}-swap-{swap}-pages-{pages}",
                ENOUGH, values)

    allowed_values = (0, 1, 2, SIGN - 1, SIGN, SIGN + 1, MASK - 1, MASK)
    for allowed in allowed_values:
        counters = {0, 1, SIGN - 1, SIGN, MASK,
                    (allowed - 1) & MASK, allowed, (allowed + 1) & MASK}
        for committed in sorted(counters):
            values = (2, MASK, 1, 0, 0, 0, 0, 0, allowed, MASK, MASK, MASK, committed)
            add("strict-signed", f"allowed-{allowed}-counter-{committed}", ENOUGH, values)
    # UP negative return is preserved; a corresponding SMP-clamped observation is0.
    add("helper-return", "UP-negative-preserved", ENOUGH,
        (2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, MASK))
    add("helper-return", "SMP-supplied-zero-is-not-negative", ENOUGH,
        (2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    for total in (0, 1, 31, 32, 33, 511, 512, 1023, SIGN, MASK):
        for user in (0, 1, 3, 4, 5, 64, SIGN, MASK):
            values = list(base_admission)
            values[10], values[11] = user, total
            add("reserve-units", f"total-{total}-user-{user}", ENOUGH, values)
    for allowed in allowed_values:
        for admin in (0, 3, 4, 5, SIGN, MASK):
            for cap in (0, 1):
                values = (2, 1, cap, 0, 0, 0, 0, 0, allowed, admin, 0, 0, 0)
                add("admin-wrap", f"allowed-{allowed}-admin-{admin}-cap-{cap}",
                    ENOUGH, values)
    for requested in (0, 1, SIGN - 1, SIGN, MASK):
        add("rollback-argument", str(requested), ENOUGH,
            (2, requested, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    state = 0xD10BEEFC0FFEE123
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        return state
    for index in range(192):
        values = [random_word() for _ in range(5)]
        values[0] = 0 if index % 2 else values[0]
        add("mixed-full-width", "limit-" + str(index), LIMIT, values)
        observed = [random_word() for _ in range(13)]
        observed[0] = (observed[0] & 0xFFFFFFFF00000000) | (index % 4)
        observed[2] = (observed[2] & 0xFFFFFFFF00000000) | (index % 3)
        observed[3] = 0 if index % 2 else observed[3]
        observed[4] = 0 if index % 3 else observed[4]
        add("mixed-full-width", "admission-" + str(index), ENOUGH, observed)

    for export, base in ((LIMIT, base_limit), (ENOUGH, base_admission)):
        tag = "limit" if export == LIMIT else "admission"
        required = 40 if export == LIMIT else 104
        expected_output = 8 if export == LIMIT else 24
        for size in range(required + 2):
            if size != required:
                add("shape-input", f"{tag}-{size}", export,
                    payload=pattern(size, 0x62), output_bytes=expected_output)
        for size in range(expected_output + 2):
            if size != expected_output:
                add("shape-output", f"{tag}-{size}", export, base, output_bytes=size)
        for in_size, out_size in ((0, 0), (required - 1, 0),
                                  (0, expected_output + 1), (required + 1, expected_output - 1)):
            add("shape-both", f"{tag}-{in_size}-{out_size}", export,
                payload=pattern(in_size, 0x71), output_bytes=out_size)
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
    LIMIT, ENOUGH, "commit_limit_calculate", "commit_divide_100",
    "commit_strict_admission", "commit_admission_success", "commit_admission_failure",
    "data_rlimit_read_word", "data_rlimit_write_word",
}
SOURCE_OPERATIONS = {
    "buffer.len", "buffer.load", "buffer.store", "const", "compare.eq", "compare.ne",
    "compare.lt", "compare.gt", "compare.ge", "bool.and", "call", "int.cast",
    "int.add.wrap", "int.sub.wrap", "int.mul.wrap", "int.shr.checked", "int.shl.checked",
    "bit.and", "bit.or", "bit.xor", "select",
}


def positive_counter(value, label):
    need(type(value) is dict and all(type(k) is str for k in value), label + " map")
    for count in value.values():
        natural(count, 2000000, label + " count")
        need(count > 0, label + " positive canonical count")
    return value


def saved_receipt(receipt, export, payload, initial, expected, alias=False):
    # These are algebraic checks on saved observations. There is no dispatch of
    # HIA instructions, program parsing, branch simulation or interpreter here.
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
    for name in fn:
        need(name in SOURCE_FUNCTIONS, "saved function belongs to the fixed nine-function source")
    need(set(ops) <= SOURCE_OPERATIONS, "saved operations belong to the fixed ordinary source")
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
    observed_access = access_expectation(payload, expected)
    for key, value in observed_access.items():
        need(receipt[key] == value, "whole original ordered access projection: " + key)
    need(ops.get("buffer.load", 0) == sum(observed_access["buffer_byte_reads"].values())
         and ops.get("buffer.store", 0) == sum(observed_access["buffer_byte_writes"].values()),
         "byte operations equal saved read/write events")
    wanted = {export: 1}
    if expected["status"] == 0:
        readers = len(expected["reads"])
        writers = len(expected["output"]) // 8
        if readers:
            wanted["data_rlimit_read_word"] = readers
        wanted["data_rlimit_write_word"] = writers
        if export == LIMIT or expected["strict"]:
            wanted["commit_limit_calculate"] = 1
        if expected["divide"]:
            wanted["commit_divide_100"] = 1
        if expected["strict"]:
            wanted["commit_strict_admission"] = 1
        if export == ENOUGH:
            wanted["commit_admission_success" if expected["decision"].endswith("-accepted")
                   else "commit_admission_failure"] = 1
        depth = (3 if expected["divide"] else 2) if export == LIMIT else (4 if expected["strict"] else 3)
    else:
        depth = 1
    need(fn == wanted and receipt["maximum_call_depth"] == depth, "exact fixed public/helper call roles")
    for helper in ("data_rlimit_read_word", "data_rlimit_write_word"):
        calls = wanted.get(helper, 0)
        for suffix, times in (("start", 1), ("loop", 9), ("byte", 8), ("done", 1)):
            need(blocks.get(helper + "." + suffix, 0) == calls * times, "eight-byte helper loop counts")
    if expected["divide"]:
        quotient = natural(expected["quotient"], MASK, "independent division quotient")
        ones = quotient.bit_count()
        expected_blocks = {"start": 1, "loop": 65, "consume": 64, "reduce": ones,
                           "advance": 64 - ones, "done": 1}
        for suffix, count in expected_blocks.items():
            need(blocks.get("commit_divide_100." + suffix, 0) == count, "saved bounded division block count")
        need(branches.get("commit_divide_100.loop:true") == 64
             and branches.get("commit_divide_100.loop:false") == 1
             and branches.get("commit_divide_100.consume:true", 0) == ones
             and branches.get("commit_divide_100.consume:false", 0) == 64 - ones,
             "quotient popcount agrees with saved reduction decisions")
    else:
        need(not any(name.startswith("commit_divide_100.") for name in blocks), "unused division has no saved blocks")
    if expected["status"] == 1:
        need(blocks == {export + ".shape": 1, export + ".refused": 1}
             and branches == {export + ".shape:false": 1}
             and ops == {"buffer.len": 2, "const": 3, "compare.eq": 2, "bool.and": 1}
             and receipt["steps"] == 13, "shape refusal has no payload accesses or private calls")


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
    name = ("limit" if export == LIMIT else "admission") + ":" + variant
    input_bytes, output_bytes = (40, 8) if export == LIMIT else (104, 24)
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
            name = ("limit" if export == LIMIT else "admission") + ":" + variant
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
        need(len(members) < 43 and header[257:263] == b"ustar\0"
             and header[263:265] == b"00" and header[156:157] in (b"0", b"\0"),
             "only the forty-three expected USTAR regular members")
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
         and artifact["name"] == "linux-vm-commit-policy-source-model-ci", "original artifact belongs to exact run")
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
    need(report["schema"] == "heptakernel.linux-vm-commit-policy-source-model.v1"
         and report["status"] == "SOURCE_MODEL_NUMERIC_PASS", "original positive model report")
    n = pins["ordinary_case_count"]
    need(report["ordinary_case_count"] == n and report["actual_invocations"] == {
        "attempts": n + 6, "returns": n, "source_entries": n, "preentry_refusals": 6},
        "actual ordinary returns and pre-entry refusals remain distinct")
    need(report["source"] == FROZEN[SUBJECT_PATH] and report["source_input_count"] == 15
         and report["source_inputs"] == FROZEN, "complete fixed original model source set")
    core = report["original_source_model"]
    need(core == {"path": CORE_PATH, **FROZEN[CORE_PATH],
                  "loaded_from_same_verified_raw_bytes": True, "cached_project_code_loaded": False,
                  "modified": False, "step_limit": 2000000, "call_depth_limit": 32},
         "unchanged original source model identity and limits")
    structure = report["source_structure_from_original_parser"]
    for key, count in {"functions": 9, "blocks": 37, "statements": 208,
                       "internal_call_sites": 36, "imports": 0}.items():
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
         and report["complete_original_receipts_saved"] == n + 6
         and report["raw_trace_identity"] == pins["raw_trace_identity"],
         "finite source-model qualification boundary")
    expected_inventory = {}
    for name, raw in members.items():
        if name.startswith("model/") and name != "model/report.json":
            expected_inventory[name[6:]] = {**identity(raw), "mode": pins["members"][name]["mode"]}
    need(len(expected_inventory) == 19 and report["artifact_inventory"] == expected_inventory,
         "all nineteen original model artifacts and modes")
    for member, report_key in (("case-inventory.json", "finite_expected_inventory"),
                               ("trace-record-index.json", "trace_row_index")):
        need(identity(members["model/" + member]) == report[report_key], "whole raw model plan/index identity")
    need(identity(members["model/attempt-ledger.jsonl"]) == report["attempt_ledger_readback"]["identity"],
         "whole original ledger identity")
    return n


def verify_ci_report(ci, model, members, pins, ci_sources):
    need(ci["schema"] == "heptakernel.linux-vm-commit-policy-source-model-ci.v1"
         and ci["status"] == "PASS", "positive original CI wrapper receipt")
    need(ci["repository"] == REPOSITORY and ci["source_commit"] == pins["source_commit"]
         and ci["source_ref"] == "refs/heads/" + BRANCH, "original CI source relation")
    need(ci["source_input_count"] == 18 and ci["inputs"] == ci_sources, "all eighteen CI input identities")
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
    need(ci["original_model_source_input_count"] == 15 and ci["original_model_regular_files"] == 20
         and ci["original_model_report"] == identity(members["model/report.json"]), "original model report binding")
    model_inventory = {name[6:]: {**identity(raw), "mode": pins["members"][name]["mode"]}
                       for name, raw in members.items() if name.startswith("model/")}
    need(ci["original_model_artifacts"] == model_inventory and len(model_inventory) == 20,
         "complete original twenty-file model custody")
    all_other = {name: {**identity(raw), "mode": pins["members"][name]["mode"]}
                 for name, raw in members.items() if name != "report.json"}
    need(ci["artifacts_excluding_ci_report"] == all_other and len(all_other) == 42,
         "all forty-two original CI artifacts excluding its report")
    for member, key in (("driver.stdout", "stdout"), ("driver.stderr", "stderr"),
                        ("invocation-start.json", "invocation_start"),
                        ("invocation-result.json", "invocation_result")):
        need(ci[key] == identity(members[member]), "original command or invocation identity")
    need(members["driver.stderr"] == b"", "original successful driver stderr is empty")
    start = exact_json(members["invocation-start.json"])
    result = exact_json(members["invocation-result.json"])
    need(start["schema"] == "heptakernel.commit-policy-model-invocation-start.v1"
         and start["driver"] == FROZEN[DRIVER_PATH] and start["process_start_not_yet_observed"] is True,
         "actual pre-spawn observation is not falsely promoted")
    need(result["schema"] == "heptakernel.commit-policy-model-invocation-result.v1"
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
         and argv[8] == root + "/build/linux-vm-commit-policy-source-model-ci/run/model",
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
            "event": "commit-policy-source-progress", "completed_ordinary_returns": completed,
            "observed_source_entries": completed, "recorded_rows": completed},
            "real cumulative original progress only")
    final = exact_json(stdout[-1].encode("ascii"))
    need(final == {"status": model["status"], "report": argv[8] + "/report.json",
                   "report_identity": identity(members["model/report.json"]),
                   "actual_invocations": model["actual_invocations"]},
         "final original driver stdout belongs to the complete model report")
    return {"driver_starts": 1, "driver_exit_code": 0,
            "original_model_ordinary_returns": model["ordinary_case_count"],
            "original_preentry_alias_refusals": 6, "all_43_original_members_bound": True}



def inspect_saved_trace(members, model, pins, cases, checked_stream):
    inventory_raw = members["model/case-inventory.json"]
    inventory = exact_json(inventory_raw)
    n = len(cases)
    need(n == pins["ordinary_case_count"] and 0 < n <= MAX_CASES,
         "exact future bound count versus mechanically retained pure fixture enumeration")
    public_cases = [case_plan(case) for case in cases]
    expected_inventory = {"schema": "heptakernel.linux-vm-commit-policy-source-inputs.v1",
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
                print(json.dumps({"event": "saved-commit-policy-records-reviewed",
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
                "archive": identity(packed), "original_member_count": 43,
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
        need(len(source_raw) == 18, "complete original CI source closure")
        review = exact_json(source_raw[REVIEW_PATH])
        need(review["schema"] == "heptakernel.linux-vm-commit-policy-source-model-independent-static-review.v1"
             and review["status"] == "STATIC_SOURCE_REVIEW_PASS" and review["blocking_findings"] == [],
             "fixed complete source review")
        need({key: review["reviewed_driver"][key] for key in ("bytes", "sha256", "git_blob")}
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
        need(manifest == {"schema": "heptakernel.linux-vm-commit-policy-model-ci-archive.v1",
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
            "schema": "heptakernel.linux-vm-commit-policy-saved-data-review.v1",
            "status": "SAVED_DATA_NUMERIC_REVIEW_PASS",
            "official_success": official, "original_CI_receipt": identity(members["report.json"]),
            "original_model_receipt": identity(members["model/report.json"]),
            "archive": archive, "log_exports": log_headers, "final_original_log_summary": final_log,
            "original_source_inputs": original_source_ids, "original_source_input_count": 18,
            "raw_evidence_inputs": evidence_ids, "reviewer_source": identity(own_raw),
            "original_CI_wrapper_summary": ci_summary, "saved_data": completed,
            "checked_records": identity(checked_raw),
            "all_original_source_and_evidence_bytes_reread": True,
            "original_JSON_or_trace_bytes_modified": False,
            "source_fixture_recipe": "Literal name adaptation of the frozen driver's pure enumerate_cases only; no dynamic extraction or original module loading.",
            "independent_integer_oracle": "Low32 C int conversions, signed64 order, modulo64 arithmetic and direct Python //100; no HIA quotient recurrence.",
            "access_review_scope": "Saved original SHA256 receipt compared with an independently derived ordered byte schedule and complete pre/post roots. No physical access observation is claimed.",
            "receipt_review_scope": "Saved call/byte/loop count and tick-bookkeeping relations only; no HIA parser, instruction dispatcher, source interpreter or new language validator.",
            "new_HIA_parser_calls": 0, "new_HIA_source_model_calls": 0, "original_driver_calls": 0,
            "author_calls": 0, "compiler_calls": 0, "linker_calls": 0, "native_subject_entries": 0,
            "native_libraries_loaded": 0, "provider_entries": 0, "guest_entries": 0,
            "runtime_activation": False, "genuine_accounting_observed": False,
            "full_linux_acceptance": "HOLD",
            "limitations": [
                "Only the saved finite ordinary source-model transcript is rechecked.",
                "A successful saved-data review is not original compiler, machine-code, live MM, authority or runtime qualification.",
                "No per-CPU accounting, capability authentication, MM lifetime guard or real rollback is performed.",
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
            "schema": "heptakernel.linux-vm-commit-policy-saved-data-review-failure.v1",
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
