#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""INACTIVE SOURCE: finite native calls to four preserved per-CPU snapshot objects.

One measured Linux environment, one GCC C harness build/link, one native process.
No HIA compilation, model, solver, provider, guest or kernel invocation.
All original bytes and failed outcomes remain preserved.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import signal
import stat
import subprocess
import sys
import tarfile
import time

ENTRY = "tools/check_linux_percpu_views_native_ci.py"
WORKFLOW = ".github/workflows/linux-percpu-views-native.yml"
CONTRACT = "compatibility/linux-percpu-views-native-contract.json"
CATALOG = "compatibility/linux-percpu-views-native-inputs.json"
HARNESS = "tests/linux_percpu_views_native/harness.c"
NUMERIC_READER = "tools/review_linux_percpu_views_native.py.in"
ABI_CONFIRMATION = "validation/linux-percpu-views-native-source-8180/abi-byte-confirmation.json"
SOURCE_REVIEW = "validation/linux-percpu-views-native-source-8180/private-identifier-independent-review.json"
BASELINE_SOURCE_REVIEW = "validation/linux-percpu-views-native-source-8180/independent-source-review.json"
SOURCE_RENAME_RELATION = "validation/linux-percpu-views-native-source-8180/private-identifier-correction.json"
SOURCE_REVIEW_BINDING = {
  "bytes": 5455,
  "sha256": "1954b5a573110df0049c5fb95a34de26702547795a40eb47747e550a616a8869",
  "git_blob": "4ac968000a1ca6e7c6eba84a476dd5fb7044a637"
}
BASELINE_CONTRACT_ID = {"bytes": 11921, "sha256": "6c50e77728357ce1b49877c92bc3cfbec509c0213d4fb4c2b0cd2cfd11d86012", "git_blob": "c920ee7b5a6aa685b4d342e0f886b0ad5283ddb1"}
BASELINE_CATALOG_ID = {"bytes": 7062, "sha256": "8e07b4c20c6b9c1d8a0c05b0cf85552c4b735ba2cf06083ad3c4af0f7aa7c884", "git_blob": "47cbc9b95da662a248e6ed9c1457043a6973098b"}
GATE = "REVIEWED_ORIGINAL_PERCPU_OBJECTS_NATIVE_ONCE"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
OUTPUT_NAME = "heptakernel-percpu-views-native-validation"
SETUP_NAME = "heptakernel-percpu-views-native-environment"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
TOOL_MAX_FILE = 256 * 1024 * 1024
TOOL_MAX_TOTAL = 2 * 1024 * 1024 * 1024
TOOL_MAX_ENTRIES = 32768
TOOL_CHUNK = 1024 * 1024
COLLECTOR_SECONDS = 2400
SOURCE_COUNT = 35
RAW_FILE_COUNT = 69
PHYSICAL_FILE_COUNT = 71
GROUP_COUNTS = {"inputs": 35, "setup": 7, "objects": 4, "native": 7, "streams": 8, "environment": 4, "observations": 2}
FILE_MARKER = "HEPTAKERNEL_PERCPU_VIEWS_NATIVE_FILE_V1"
PART_MARKER = "HEPTAKERNEL_PERCPU_VIEWS_NATIVE_PART_V1"
TOOLS = {"gcc": "/usr/bin/x86_64-linux-gnu-gcc-14"}
SYSTEM_ROOTS = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/include")
CONFIG_FILES = ("/etc/os-release", "/etc/debian_version", "/etc/ld.so.cache", "/etc/ld.so.conf", "/var/lib/dpkg/status")
SETUP_FILES = ("update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt", "install.stdout", "install.stderr", "step.exit")
C_FLAGS = ["-std=c11","-m64","-O2","-fno-builtin","-fno-lto","-mno-popcnt","-Wall","-Wextra","-Werror","-fno-pie","-no-pie","-save-temps=obj","-v","-Wl,-z,noexecstack"]
ROOT = None
DEADLINE = None

PACKAGE_VERSIONS = {
  "binutils": "2.44-3",
  "binutils-common": "2.44-3",
  "binutils-x86-64-linux-gnu": "2.44-3",
  "ca-certificates": "20250419+deb13u1",
  "git": "1:2.47.3-0+deb13u1",
  "libbinutils": "2.44-3",
  "libc6": "2.41-12+deb13u6",
  "libc6-dev": "2.41-12+deb13u6",
  "libctf-nobfd0": "2.44-3",
  "libctf0": "2.44-3",
  "libjansson4": "2.14-2+b3",
  "libsframe1": "2.44-3",
  "python3": "3.13.5-1",
  "z3": "4.13.3-1",
  "gcc-14": "14.2.0-19"
}
TARGETS = json.loads(r'''{
  "read": {
    "role": "read",
    "object": {
      "path": "validation/existing-percpu-objects-recovery-50114185636/read/original.o",
      "bytes": 5000,
      "sha256": "c6acbe60f5166588e4540cb7327abfe922f478b9f5b6c9ba70412565d073856f",
      "git_blob": "e15113ddbcfabf9fa805c691fa7f6dc055e4e907"
    },
    "source": {
      "path": "src/linux_percpu_counter_read.hepta",
      "bytes": 5192,
      "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
      "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
    },
    "abi": {
      "path": "compatibility/linux-percpu-counter-read-abi.json",
      "bytes": 9810,
      "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee",
      "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4"
    },
    "exports": [
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_read_snapshot",
        "symbol_index": 2,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      },
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_read_positive_smp_snapshot",
        "symbol_index": 3,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      }
    ]
  },
  "add": {
    "role": "add",
    "object": {
      "path": "validation/existing-percpu-objects-recovery-50114185636/add/original.o",
      "bytes": 8112,
      "sha256": "3169248bc05a341e7b05837f83f6e7e0280102d9f1a779d908b513649b7045fa",
      "git_blob": "86a6ba1b2af61128eeb8b9b902f06f69a42fccb8"
    },
    "source": {
      "path": "src/linux_percpu_counter_add_batch.hepta",
      "bytes": 10249,
      "sha256": "5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1",
      "git_blob": "eac465e7da9c0ec804cbb77770ebc1e69dabf91a"
    },
    "abi": {
      "path": "compatibility/linux-percpu-counter-add-batch-abi.json",
      "bytes": 12768,
      "sha256": "e18fae61aa943cbdf8026ebcc0a11f7587cd7fa79429ce668e981a199d2107ca",
      "git_blob": "ab16fa0a3c08e52c821df4b54dadccc92eae6dd6"
    },
    "exports": [
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_add_batch_plan_snapshot",
        "symbol_index": 2,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      },
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_add_batch_retry_snapshot",
        "symbol_index": 3,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      }
    ]
  },
  "sum": {
    "role": "sum",
    "object": {
      "path": "validation/existing-percpu-objects-recovery-50114185636/sum/original.o",
      "bytes": 6704,
      "sha256": "1c099b00706da5832ad71c6b8f4ac9eecea73fe4a2e8ef9e91ccb7a35cb634e8",
      "git_blob": "b12067ef799192e4be9d15d99545d0da8dcbeb1f"
    },
    "source": {
      "path": "src/linux_percpu_counter_sum.hepta",
      "bytes": 7509,
      "sha256": "ed8f4eba9de31bfd4fd4b3dbfb06385bb86e420c2faa5bc2d22ffef37e8403be",
      "git_blob": "e28872288d33fec8e39065e8949f563e14586c33"
    },
    "abi": {
      "path": "compatibility/linux-percpu-counter-sum-abi.json",
      "bytes": 14206,
      "sha256": "0b1c70621f62512bf01b958bff152ce4466fa13ced4e3a1c5948ccbd392e6869",
      "git_blob": "0ebafe46f922d1d221ca336e6f37fda2d1f46903"
    },
    "exports": [
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_sum_smp_snapshot",
        "symbol_index": 2,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      },
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_sum_positive_smp_snapshot",
        "symbol_index": 3,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      }
    ]
  },
  "compare": {
    "role": "compare",
    "object": {
      "path": "validation/linux-percpu-counter-compare-original-compile-ci-50117654393/original/run/objects/ordinary/original.o",
      "bytes": 7824,
      "sha256": "fcf4952ffa683d6c6d642ccba173c3f7271a37362df0572031e7266bf883866c",
      "git_blob": "bee1032fa3a3f5ebbacdfd3fba8fee39a24d4aaa"
    },
    "source": {
      "path": "src/linux_percpu_counter_compare.hepta",
      "bytes": 9517,
      "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5",
      "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7"
    },
    "abi": {
      "path": "compatibility/linux-percpu-counter-compare-abi.json",
      "bytes": 9603,
      "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697",
      "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce"
    },
    "exports": [
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_compare_plan_snapshot",
        "symbol_index": 2,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      },
      {
        "kind": 2,
        "name": "native_linux_percpu_counter_compare_exact_snapshot",
        "symbol_index": 3,
        "parameters": [
          6,
          7
        ],
        "result": 3,
        "effects": 14,
        "contract": 1,
        "calls": 0
      }
    ]
  }
}''')
FIXED_INPUTS = json.loads(r'''{
  "validation/existing-percpu-objects-recovery-50114185636/read/original.o": {
    "bytes": 5000,
    "sha256": "c6acbe60f5166588e4540cb7327abfe922f478b9f5b6c9ba70412565d073856f",
    "git_blob": "e15113ddbcfabf9fa805c691fa7f6dc055e4e907"
  },
  "src/linux_percpu_counter_read.hepta": {
    "bytes": 5192,
    "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
    "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
  },
  "compatibility/linux-percpu-counter-read-abi.json": {
    "bytes": 9810,
    "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee",
    "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4"
  },
  "validation/existing-percpu-objects-recovery-50114185636/add/original.o": {
    "bytes": 8112,
    "sha256": "3169248bc05a341e7b05837f83f6e7e0280102d9f1a779d908b513649b7045fa",
    "git_blob": "86a6ba1b2af61128eeb8b9b902f06f69a42fccb8"
  },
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
  "validation/existing-percpu-objects-recovery-50114185636/sum/original.o": {
    "bytes": 6704,
    "sha256": "1c099b00706da5832ad71c6b8f4ac9eecea73fe4a2e8ef9e91ccb7a35cb634e8",
    "git_blob": "b12067ef799192e4be9d15d99545d0da8dcbeb1f"
  },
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
  "validation/linux-percpu-counter-compare-original-compile-ci-50117654393/original/run/objects/ordinary/original.o": {
    "bytes": 7824,
    "sha256": "fcf4952ffa683d6c6d642ccba173c3f7271a37362df0572031e7266bf883866c",
    "git_blob": "bee1032fa3a3f5ebbacdfd3fba8fee39a24d4aaa"
  },
  "src/linux_percpu_counter_compare.hepta": {
    "bytes": 9517,
    "sha256": "2ea59eeec2f2ab22a792083a33bfacd2321bcd59b9f120c103b84dc4674b81e5",
    "git_blob": "98ed4ffda574db32ef7db56fb673da158de340f7"
  },
  "compatibility/linux-percpu-counter-compare-abi.json": {
    "bytes": 9603,
    "sha256": "75940eacc8f20b7b4ebb27d1cac885e9776896f30c0e97e5e4404006a8373697",
    "git_blob": "b7ca0f5169ef55c31980195b1c1b729415f45bce"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "tests/hia_link_views_support.py": {
    "bytes": 10537,
    "sha256": "cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455",
    "git_blob": "877500b099b2c8a9e790ec6854316e0b62f18829"
  },
  "validation/existing-percpu-objects-recovery-50114185636/root-independent-object-review.json": {
    "bytes": 146093,
    "sha256": "e370335bdbd7ee2d3d31e36e8616394deca10950e927664c6d7dabc9a01a4433",
    "git_blob": "43f0c9c7e569a24f5bcac1fa9d6b443e93193d07"
  },
  "validation/linux-percpu-counter-compare-original-compile-ci-50117654393/root-independent-object-review.json": {
    "bytes": 34811,
    "sha256": "d1002a850a1202467e7652060bfd69277d6aca2bb482b89905392a9f7137121d",
    "git_blob": "467d5017b8f9b0e42b2808c126bd7ca1e2fe1c6f"
  },
  "validation/linux-percpu-counter-compare-arithmetic-ci-50135216510/root-result-review.json": {
    "bytes": 18053,
    "sha256": "8f2d8ec471132313f2bf8899094ef56569799102bb2b41c3f0a0645a6b539d25",
    "git_blob": "7566950e722c8df52a2da7924e6dfc9774c1cfb3"
  },
  "tools/check_linux_sw_hweight_integrated_ci.py": {
    "bytes": 90636,
    "sha256": "663f7712de4ec6d7bcf1df9ab11b00129907a7af2bd26b8ad83eff40d90a0493",
    "git_blob": "315f03a21e195a37068e34c516ddaf922032ee82"
  },
  ".github/workflows/linux-sw-hweight-integrated.yml": {
    "bytes": 18539,
    "sha256": "48ecbcfcc6c4fa1dc347f733700c2c71e0485ae7dabc93c5daa742ab8c711872",
    "git_blob": "cb3f1342a0cd0be95388dd0508bb49f4ed661d44"
  },
  "validation/linux-sw-hweight-integrated-ci-50141089579/root-result-review.json": {
    "bytes": 14870,
    "sha256": "641c9b523693543553737df04352359f77b54da00aa73c5266e46c8a8ee18b3e",
    "git_blob": "bb241b2cd00c0694fe887c02fe786dfd917fd0a7"
  },
  "validation/disk-init-stack-decomposed-sharded-object-review-8180/review_saved_elf_bytes.js": {
    "bytes": 10124,
    "sha256": "6914ed20a952ea097310f8621dc88af04c2889598c2e95780d4c29f40eb102c1",
    "git_blob": "16d27c38725a81143db89702a4b507747790c9aa"
  },
  "tests/linux_percpu_views_native/harness.c": {
    "bytes": 17180,
    "sha256": "3704058a05b1a5f07f14918408f02ebc313ffc24ecf31cc5114dab5723c0b30e",
    "git_blob": "91e972f9205dc07b801efa4ff737fc8797694e9e"
  },
  "tools/review_linux_percpu_views_native.py.in": {
    "bytes": 23324,
    "sha256": "0e4fe330efa60bfc6a0c77cf32a57b0dfd5af89475ee4c8ff8f033815da8eacc",
    "git_blob": "d44303e18cab2825f6e8114bb13b15347cb743dc"
  },
  "validation/linux-percpu-views-native-source-8180/abi-byte-confirmation.json": {
    "bytes": 37240,
    "sha256": "d1be19e4d5e25f6fd43ff1b547423d9d5a9bf3342b3405bf5599c27feda20d96",
    "git_blob": "b0ec311309188c3c600912db4c8e9c707e7881b6"
  },
  "compatibility/linux-percpu-views-native-contract.json": {
    "bytes": 12830,
    "sha256": "fef090fe543dad8f2d49913ea7b990772bede0a83739a4f148935bab67771a41",
    "git_blob": "0f8d77a7e3d6d66934fad619a9feb79f57de3dc5"
  },
  "compatibility/linux-percpu-views-native-inputs.json": {
    "bytes": 7062,
    "sha256": "40ae8d8d3bc6b53d3650c87518d4442b89bc37c50a639d58b065ba8d91e15707",
    "git_blob": "e1e52bb238aba49419d527cfea55f1b94ed978dc"
  },
  "validation/linux-percpu-views-native-source-8180/source-observations.json": {
    "bytes": 4745,
    "sha256": "b7ee61501fa327a349c3828f683c5089e65ed05d83407ba88aa6e4a2478e397d",
    "git_blob": "b82c150468178256ee5dfad12ba7d811bac5dc15"
  },
  "docs/linux-percpu-views-native.md": {
    "bytes": 5738,
    "sha256": "c85de9886ace6c7b44efffc2f9c0dcc9ced87ebb374ddc4dca1165290e6dd813",
    "git_blob": "c185533d2c55c3b4818317959feae1ed1be9577d"
  },
  "validation/linux-percpu-views-native-source-8180/delivery-manifest.json": {
    "bytes": 9108,
    "sha256": "24835164619b411cc7900818d6d140ec580c19f3d5788c745d065e400625548a",
    "git_blob": "f94bb2883a23b3b8ceca81b694bce797f3b3aad0"
  },
  "validation/linux-percpu-views-native-source-8180/private-identifier-correction.json": {
    "bytes": 38412,
    "sha256": "5d78e49d21ed73b9fbeda04e4c8edcd1160468c9e747b792cd08ad8213ef183d",
    "git_blob": "f1e5032ebe6a2e6691423cec4603d03c40998231"
  },
  "validation/linux-percpu-views-native-source-8180/independent-source-review.json": {
    "bytes": 12957,
    "sha256": "1a3478f0afabc97e05d553dfe54e6fdc461110d52415396074a495bc75a0b286",
    "git_blob": "ed98ad472426c6589eb4b47d0cb5631f48318d8b"
  }
}''')

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def serialized(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")

def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular file: " + str(path))
    need(0 <= info.st_size <= MAX_MEMBER_BYTES, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "complete read: " + str(path))
    return raw

def safe_path(root, relative):
    rel = Path(relative)
    need(not rel.is_absolute() and bool(rel.parts) and all(p not in ("", ".", "..") for p in rel.parts),
         "fixed relative path")
    current = root
    for part in rel.parts:
        current = current / part
        need(not current.is_symlink(), "path symlink refused: " + str(current))
    need(current.resolve(strict=True).is_relative_to(root), "input within fixed root")
    return current

def remove_created(path, primary, label):
    try:
        path.unlink(missing_ok=True)
        return None
    except BaseException as cleanup:
        detail = {"operation": label, "type": type(cleanup).__name__, "message": str(cleanup)}
        try:
            primary.add_note(label + ": " + repr(detail))
        except BaseException:
            pass
        return detail

def save(path, raw):
    created = False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete write")
        path.chmod(0o600)
        need(read(path) == raw, "whole saved-byte readback")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove partial newly created file")
        raise

def inventory(root):
    need(root.is_dir() and not root.is_symlink(), "regular output root")
    result, total = {}, 0
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "artifact symlink refused")
        if path.is_dir():
            continue
        raw = read(path)
        relative = path.relative_to(root).as_posix()
        total += len(raw)
        need(len(result) < MAX_ARCHIVE_FILES and total <= MAX_ARCHIVE_BYTES, "bounded complete archive inventory")
        result[relative] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result

def export_plan(named_raw):
    result, total = [], 0
    for name, raw in named_raw:
        encoded = base64.b64encode(raw).decode("ascii")
        need(base64.b64decode(encoded, validate=True) == raw, "complete export base64 roundtrip")
        total += len(encoded)
        result.append((name, raw, encoded))
    need(total <= MAX_LOG_BASE64_CHARS, "whole log export would exceed fixed bound; complete artifact retained")
    return result

def publish_original_bytes(name, raw, encoded):
    count = (len(encoded) + 4095) // 4096
    print(FILE_MARKER + " " + json.dumps({
        "name": name, **identity(raw), "encoding": "base64", "part_chars": 4096,
        "parts": count}, sort_keys=True), flush=True)
    for index in range(count):
        print(PART_MARKER + " " + json.dumps({
            "name": name, "index": index, "parts": count,
            "base64": encoded[index * 4096:(index + 1) * 4096]},
            sort_keys=True), flush=True)

def exact_id(item):
    result = {key: item[key] for key in ('bytes', 'sha256', 'git_blob')}
    need(type(result['bytes']) is int and result['bytes'] >= 0
         and re.fullmatch(r'[0-9a-f]{64}', result['sha256'])
         and re.fullmatch(r'[0-9a-f]{40}', result['git_blob']), 'complete frozen identity')
    return result


def under(root, name):
    need(isinstance(name, str) and name and '\\' not in name and '\0' not in name,
         'relative path required')
    part = PurePosixPath(name)
    need(not part.is_absolute() and part.as_posix() == name
         and all(value not in ('', '.', '..') for value in part.parts), 'safe normalized relative path')
    result = root
    for value in part.parts:
        result = result / value
        need(not result.is_symlink(), 'symlink in path: ' + str(result))
    return result


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    def reject(value):
        raise ValueError('nonfinite JSON token: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)


def checked_name(value):
    need(type(value) is str and value and "\\" not in value and "\0" not in value,
         "normalized relative member name")
    item = PurePosixPath(value)
    need(not item.is_absolute() and item.as_posix() == value
         and all(p not in ("", ".", "..") for p in item.parts), "canonical member name")
    return value

def package_inventory(raw):
    packages = {}
    for paragraph in raw.decode("utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace():
                key, sep, value = line.partition(":")
                if sep:
                    fields[key] = value.strip()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields.get("Package")
        if name:
            need(name not in packages, "unique installed package")
            packages[name] = {"version": fields.get("Version"), "architecture": fields.get("Architecture")}
    for name, expected in PACKAGE_VERSIONS.items():
        need(name in packages and packages[name]["version"] == expected,
             "explicit installed package version: " + name)
    return packages

def archive(run, output):
    before = inventory(run)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(before.items()):
            raw = read(run / name)
            need(identity(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "member changed before archive")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "bounded compressed original evidence")
    need(inventory(run) == before, "all original run files stable through archive creation")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in before and member.name not in recovered,
                 "exact regular original archive members")
            handle = source.extractfile(member)
            need(handle is not None, "member byte stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(run / member.name), "whole archive member bytes")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == before, "complete original archive names, bytes and modes")
    save(output / "evidence.tar.gz", packed)
    manifest = {"schema": "heptakernel.percpu-views-native-original-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw

def remaining_time():
    need(DEADLINE is not None and time.monotonic() < DEADLINE,
         "fixed collector deadline exceeded")
    return DEADLINE - time.monotonic()


def file_version(info):
    return {"device": info.st_dev, "inode": info.st_ino,
            "mode": stat.S_IMODE(info.st_mode), "bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def hash_tool_file(path):
    """Whole raw bytes are hashed, not copied into the result artifact."""
    remaining_time()
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink()
         and 0 <= before.st_size <= TOOL_MAX_FILE, "bounded ordinary tool dependency")
    sha256, git = hashlib.sha256(), hashlib.sha1()
    git.update(b"blob " + str(before.st_size).encode("ascii") + b"\0")
    size = 0
    with path.open("rb") as stream:
        need(file_version(os.fstat(stream.fileno())) == file_version(before),
             "same complete dependency before open")
        while True:
            remaining_time()
            part = stream.read(TOOL_CHUNK)
            if not part:
                break
            size += len(part)
            need(size <= before.st_size, "dependency cannot grow during whole read")
            sha256.update(part)
            git.update(part)
        need(file_version(os.fstat(stream.fileno())) == file_version(before),
             "same complete dependency after stream read")
    need(size == before.st_size and file_version(path.lstat()) == file_version(before),
         "whole stable dependency bytes")
    return {"bytes": size, "sha256": sha256.hexdigest(), "git_blob": git.hexdigest(),
            "version": file_version(before)}


def scan_environment():
    entries, canonical = {}, {}
    total = 0

    def retain(path):
        nonlocal total
        remaining_time()
        name = path.as_posix()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            target = os.readlink(path)
            resolved = path.resolve(strict=False).as_posix()
            row = {"type": "symlink", "mode": stat.S_IMODE(info.st_mode),
                   "target": target, "resolved_path": resolved,
                   "version": file_version(info)}
            need(os.readlink(path) == target and file_version(path.lstat()) == row["version"],
                 "complete stable symbolic-link description")
        elif stat.S_ISDIR(info.st_mode):
            row = {"type": "directory", "mode": stat.S_IMODE(info.st_mode)}
        else:
            need(stat.S_ISREG(info.st_mode), "system inventory refuses special nodes")
            real = path.resolve(strict=True)
            real_name = real.as_posix()
            if real_name not in canonical:
                item = hash_tool_file(real)
                total += item["bytes"]
                need(total <= TOOL_MAX_TOTAL, "bounded complete canonical environment scan")
                canonical[real_name] = item
            row = {"type": "file", "canonical_path": real_name, **canonical[real_name]}
        if name in entries:
            need(entries[name] == row, "overlapping system roots give identical rows")
        else:
            need(len(entries) < TOOL_MAX_ENTRIES, "bounded environment entry count")
            entries[name] = row

    walked = set()
    for name in SYSTEM_ROOTS + ("/etc/ld.so.conf.d",):
        root = Path(name)
        if not root.exists() and not root.is_symlink():
            entries[name] = {"type": "absent"}
            continue
        retain(root)
        real = root.resolve(strict=True)
        need(real.is_dir(), "fixed system inventory root must be a directory")
        if real.as_posix() in walked:
            continue
        walked.add(real.as_posix())
        for directory, directories, files in os.walk(real, topdown=True, followlinks=False):
            directories.sort()
            files.sort()
            retain(Path(directory))
            for leaf in directories + files:
                retain(Path(directory) / leaf)
    for name in CONFIG_FILES:
        path = Path(name)
        need(path.exists(), "required complete package/loader configuration: " + name)
        retain(path)
        real = path.resolve(strict=True)
        retain(real)
    dpkg = read(Path("/var/lib/dpkg/status"))
    need(identity(dpkg) == exact_id(canonical["/var/lib/dpkg/status"]),
         "raw dpkg snapshot equals fully hashed version")
    packages = package_inventory(dpkg)
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64",
         "fixed Linux x86-64 measured-toolchain profile")
    tools = {}
    selected = {**TOOLS, "python": sys.executable,
                "loader": "/lib64/ld-linux-x86-64.so.2"}
    for name, spelling in selected.items():
        real = Path(spelling).resolve(strict=True)
        need(real.as_posix() in canonical, "selected executable/loader fully scanned")
        item = canonical[real.as_posix()]
        need(item["version"]["mode"] & 0o111, "selected tool must be executable")
        tools[name] = {"requested_path": spelling, "canonical_path": real.as_posix(),
                       **item}
    result = {
        "schema": "heptakernel.percpu-views-measured-system-whole-file-inventory.v1",
        "container_declared": CONTAINER,
        "explicit_package_versions": PACKAGE_VERSIONS,
        "all_installed_packages": packages,
        "dpkg_status": identity(dpkg),
        "uname": list(os.uname()), "python_version": sys.version,
        "scan_roots": list(SYSTEM_ROOTS), "configuration_paths": list(CONFIG_FILES),
        "entries": entries, "canonical_files": canonical, "selected_tools": tools,
        "canonical_file_count": len(canonical), "canonical_file_bytes": total,
        "entry_count": len(entries),
        "raw_OS_tool_or_dependency_binary_copied_to_artifact": False,
        "dependency_inventory_proves_dynamic_loader_selection": False,
        "whole_bytes_hashed_in_bounded_chunks": True}
    return result, dpkg


def read_setup(directory):
    need(directory.is_dir() and not directory.is_symlink(), "original setup directory")
    need({path.name for path in directory.iterdir()} == set(SETUP_FILES),
         "exact seven original setup files")
    result = {name: read(safe_path(directory, name)) for name in SETUP_FILES}
    need(result["step.exit"] == b"0\n"
         and result["update.argv.txt"] == b"apt-get update\n",
         "successful exact package setup receipt")
    expected = ["apt-get", "install", "-y", "--no-install-recommends"]
    expected.extend(name + "=" + value for name, value in PACKAGE_VERSIONS.items())
    need(result["install.argv.txt"] == ("\n".join(expected) + "\n").encode("ascii"),
         "every explicit package installed at the exact declared version")
    return result


def append_ledger(path, value, state):
    row = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    prior = state["ledger_raw"]
    need(read(path) == prior, "original append-only invocation ledger prefix")
    with path.open("ab") as stream:
        need(stream.write(row) == len(row), "complete invocation row append")
        stream.flush()
        os.fsync(stream.fileno())
    raw = read(path)
    need(raw == prior + row and stat.S_IMODE(path.stat().st_mode) == 0o600,
         "entire invocation ledger remains exact")
    state["ledger_raw"] = raw
    state["ledger_rows"] += 1


def retain_file(run, relative, raw, expected):
    path = under(run, relative)
    save(path, raw)
    need(stat.S_IMODE(path.stat().st_mode) == 0o600, "preserved artifact mode0600")
    expected[relative] = {**identity(raw), "mode": 0o600}




def run_command(label, argv, cwd, memory_bytes, timeout_seconds, executable, run, state):
    """One exact bounded direct invocation; no retry or caller-selected command."""
    remaining_time()
    ordinal = len(state["commands"])
    need(ordinal < len(state["ordered_labels"])
         and label == state["ordered_labels"][ordinal], "fixed unique process order")
    need(Path(argv[0]).is_absolute() and Path(argv[0]).resolve(strict=True).as_posix()
         == executable["canonical_path"], "exact fully measured executable")
    current = hash_tool_file(Path(executable["canonical_path"]))
    need(current == {key: executable[key] for key in ("bytes", "sha256", "git_blob", "version")},
         "entire measured executable unchanged immediately before invocation")
    timeout = min(float(timeout_seconds), remaining_time())
    need(timeout > 0, "positive bounded invocation time")
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC",
                   "TMPDIR": str(run / "scratch")}
    declared = {"ordinal": ordinal, "label": label, "argv": argv, "cwd": str(cwd),
                "environment": environment, "timeout_seconds": timeout_seconds,
                "effective_timeout_seconds": timeout, "address_space_bytes": memory_bytes,
                "per_file_bytes": MAX_MEMBER_BYTES, "start_new_session": True,
                "executable": executable}
    record = {"command": declared, "spawn_attempts": 0, "process_starts": 0}
    state["commands"].append(record)
    ledger = run / "invocations.jsonl"
    append_ledger(ledger, {"event": "start", **declared,
                          "process_start_not_yet_observed": True}, state)
    stdout_rel, stderr_rel = "streams/" + label + ".stdout", "streams/" + label + ".stderr"
    stdout_path, stderr_path = run / stdout_rel, run / stderr_rel
    process, problem = None, None
    started = time.monotonic()

    def child_limits():
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_MEMBER_BYTES, MAX_MEMBER_BYTES))
        cpu = int(timeout_seconds) + 1
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))

    try:
        with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            record["spawn_attempts"] = 1
            process = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                cwd=cwd, env=environment, close_fds=True, start_new_session=True,
                preexec_fn=child_limits)
            record["process_starts"] = 1
            record["pid"] = process.pid
            process.wait(timeout=timeout)
    except BaseException as error:
        problem = error
    finally:
        cleanup = []
        if process is not None:
            try:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=10)
            except BaseException as error:
                cleanup.append({"operation": "stop/wait only our isolated tool group",
                                "type": type(error).__name__, "message": str(error)})
                if problem is None:
                    problem = error
        record.update({"exit_code": process.returncode if process is not None else None,
                       "elapsed_seconds": round(time.monotonic() - started, 6),
                       "cleanup_errors": cleanup})
        for key, relative, path in (("stdout", stdout_rel, stdout_path),
                                    ("stderr", stderr_rel, stderr_path)):
            try:
                if path.exists():
                    raw = read(path)
                    need(stat.S_IMODE(path.stat().st_mode) == 0o600, "original tool stream mode")
                    record[key] = identity(raw)
                    state["expected"][relative] = {**identity(raw), "mode": 0o600}
            except BaseException as error:
                record[key + "_read_error"] = {"type": type(error).__name__, "message": str(error)}
                if problem is None:
                    problem = error
        if problem is not None:
            record["error"] = {"type": type(problem).__name__, "message": str(problem)}
        try:
            append_ledger(ledger, {"event": "result", **record}, state)
        except BaseException as error:
            if problem is None:
                problem = error
            else:
                try:
                    problem.add_note("original invocation result receipt: " + repr(error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(record["exit_code"] == 0, "original direct process must return zero: " + label)
    need(hash_tool_file(Path(executable["canonical_path"])) == current,
         "whole executable unchanged after invocation")
    stdout_raw, stderr_raw = read(stdout_path), read(stderr_path)
    need(identity(stdout_raw) == record["stdout"] and identity(stderr_raw) == record["stderr"],
         "full original process streams remain exact")
    return stdout_raw, stderr_raw, record


def source_inputs():
    need(isinstance(SOURCE_REVIEW_BINDING, dict)
         and set(SOURCE_REVIEW_BINDING) == {"bytes", "sha256", "git_blob"},
         "PENDING: exact independent native harness/oracle source review")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "Python -I -S -B required")
    need(os.environ.get("EXECUTION_GATE") == GATE
         and os.environ.get("DECLARED_CONTAINER") == CONTAINER
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "one exact reviewed development-branch push")
    need(len(FIXED_INPUTS) == 32 and SOURCE_REVIEW not in FIXED_INPUTS
         and ENTRY not in FIXED_INPUTS and WORKFLOW not in FIXED_INPUTS,
         "thirty-two fixed sources plus corrected-source peer and two exact HEAD sources")
    saved = {}
    for name, wanted in {**FIXED_INPUTS, SOURCE_REVIEW: SOURCE_REVIEW_BINDING}.items():
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == wanted, "complete exact original input: " + name)
        saved[name] = raw
    for name, variable in ((ENTRY, "EXPECTED_ENTRY_GIT_BLOB"),
                           (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, name))
        need(re.fullmatch(r"[0-9a-f]{40}", os.environ.get(variable, ""))
             and identity(raw)["git_blob"] == os.environ[variable], "exact current source commit")
        saved[name] = raw
    need(len(saved) == SOURCE_COUNT == 35, "complete native CI source closure")
    peer = exact_json(saved[SOURCE_REVIEW])
    baseline_peer = exact_json(saved[BASELINE_SOURCE_REVIEW])
    relation = exact_json(saved[SOURCE_RENAME_RELATION])
    need(peer["schema"] == "heptakernel.percpu-views-native-private-identifier-independent-source-review.v1"
         and peer["status"] == "STATIC_SOURCE_REVIEW_PASS" and peer["blocking_findings"] == []
         and peer["previous_source_review"]["path"] == BASELINE_SOURCE_REVIEW
         and exact_id(peer["previous_source_review"]) == identity(saved[BASELINE_SOURCE_REVIEW])
         and exact_id(peer["source_relation"]) == identity(saved[SOURCE_RENAME_RELATION])
         and exact_id(peer["harness"]) == identity(saved[HARNESS])
         and exact_id(peer["source"]) == identity(saved[HARNESS])
         and exact_id(peer["numeric_reader"]) == identity(saved[NUMERIC_READER]),
         "real narrow correction peer binds exact current source and historical review")
    need(baseline_peer["schema"] == "heptakernel.percpu-views-native-independent-source-review.v1"
         and baseline_peer["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and baseline_peer["blocking_findings"] == []
         and exact_id(baseline_peer["numeric_reader"]) == identity(saved[NUMERIC_READER])
         and exact_id(baseline_peer["ABI_confirmation"]) == identity(saved[ABI_CONFIRMATION])
         and exact_id(baseline_peer["contract"]) == BASELINE_CONTRACT_ID
         and exact_id(baseline_peer["catalog"]) == BASELINE_CATALOG_ID,
         "original complete source review is retained for its actual baseline identities")
    expected_renames = [
        {"old": "MAX_RECORDS", "replacement": "PCNV_MAX_RECORDS", "count": 2},
        {"old": "MAX_INPUT", "replacement": "PCNV_MAX_INPUT", "count": 9},
        {"old": "MAX_OUTPUT", "replacement": "PCNV_MAX_OUTPUT", "count": 4},
        {"old": "MAX_FIXTURE", "replacement": "PCNV_MAX_FIXTURE", "count": 2}]
    need(relation["schema"] == "heptakernel.percpu-views-native-private-identifier-correction.v1"
         and relation["word_boundary_replacements"] == expected_renames
         and peer["exact_changes"] == expected_renames
         and relation["complete_after"].encode("utf-8") == saved[HARNESS]
         and exact_id(relation["candidate"]) == identity(saved[HARNESS])
         and exact_id(relation["baseline"]) == exact_id(peer["baseline"])
         and exact_id(peer["baseline"]) == exact_id(baseline_peer["harness"]),
         "only the explicit four-private-identifier correction is authorized")
    restored_baseline = relation["complete_after"]
    for change in reversed(expected_renames):
        pattern = r"\b" + change["replacement"] + r"\b"
        need(len(re.findall(pattern, restored_baseline)) == change["count"],
             "exact original private-identifier occurrence count")
        restored_baseline = re.sub(pattern, change["old"], restored_baseline)
    need(restored_baseline == relation["complete_before"]
         and identity(restored_baseline.encode("utf-8")) == exact_id(peer["baseline"])
         and len(saved[HARNESS]) - len(restored_baseline.encode("utf-8")) == 85,
         "whole literal inverse restores the independently reviewed original source")
    contract, catalog = exact_json(saved[CONTRACT]), exact_json(saved[CATALOG])
    need(contract["schema"] == "heptakernel.percpu-views-native-contract.v1"
         and contract["status"] == "SOURCE_ONLY_NATIVE_RESULTS_PENDING"
         and contract["actual_native_result"] is None
         and contract["proposed_once_CI"]["original_HIA_compile_calls"] == 0
         and contract["proposed_once_CI"]["GCC_build_seconds"] == 120
         and contract["proposed_once_CI"]["native_seconds"] == 120,
         "explicit finite existing-object native method")
    need(contract["source_revision"]["exact_relation"] == identity(saved[SOURCE_RENAME_RELATION])
         and exact_id(contract["source_revision"]["candidate_harness"]) == identity(saved[HARNESS])
         and exact_id(contract["source_revision"]["original_harness"]) == exact_id(peer["baseline"]),
         "frozen corrected contract retains the exact prior failed-source lineage")
    need(contract["transport"] == {
        "per_regular_member_bytes": MAX_MEMBER_BYTES, "regular_members_per_archive": MAX_ARCHIVE_FILES,
        "whole_charged_task_bytes": MAX_ARCHIVE_BYTES, "aggregate_base64_log_characters": MAX_LOG_BASE64_CHARS,
        "complete_original_streams_and_fixtures_and_C_intermediates_required": True,
        "whole_original_archive_export_before_any_success_claim": True,
        "failed_original_result_not_promoted": True}, "unchanged complete original transport bounds")
    need(catalog["schema"] == "heptakernel.percpu-views-native-source-inputs.v1"
         and catalog["fixed_reference_count"] == len(catalog["fixed_references"]) == 22,
         "exact original source/ABI/object/framework references")
    for row in catalog["fixed_references"] + catalog["new_source_artifacts"]:
        need(row["path"] in saved and exact_id(row) == identity(saved[row["path"]]),
             "every cataloged source and object read in full")
    need({row["role"]: row for row in contract["original_objects"]} == TARGETS,
         "four exact original object/source/ABI roles")
    recovered = exact_json(saved["validation/existing-percpu-objects-recovery-50114185636/root-independent-object-review.json"])
    need(recovered["schema"] == "heptakernel.existing-percpu-objects-independent-byte-and-ELF-review.v1"
         and recovered["status"] == "PASS" and len(recovered["cases"]) == 3
         and {row["case"] for row in recovered["cases"]} == {"read", "add", "sum"},
         "actual three original object byte qualifications")
    for row in recovered["cases"]:
        target = TARGETS[row["case"]]
        original = row["actual_original_case"]
        need(exact_id(row["independent_ELF"]["object"]) == exact_id(target["object"])
             and original["original_source"] == exact_id(target["source"])
             and original["original_abi"] == exact_id(target["abi"]),
             "original object tied to exact frozen source and ABI")
    comparison = exact_json(saved["validation/linux-percpu-counter-compare-original-compile-ci-50117654393/root-independent-object-review.json"])
    need(comparison["status"] == "ORIGINAL_OBJECT_SELECTED_BYTE_READBACK_PASS"
         and comparison["blocking_findings_in_selected_original_object"] == []
         and exact_id(comparison["root_independent_checks"]["ELF"]["object"]) == exact_id(TARGETS["compare"]["object"]),
         "actual original COMPARE object byte qualification")
    arithmetic = exact_json(saved["validation/linux-percpu-counter-compare-arithmetic-ci-50135216510/root-result-review.json"])
    need(arithmetic["status"] == "FIXED_BITVECTOR_AND_FINITE_C_RESULTS_PASS"
         and arithmetic["blocking_findings"] == [], "prior actual COMPARE arithmetic evidence retained")
    abi = exact_json(saved[ABI_CONFIRMATION])
    need(abi["status"] == "SAVED_OBJECT_ABI_BYTES_CONFIRMED_NATIVE_NOT_EXECUTED"
         and abi["actual_native_entries"] == 0 and abi["all_eight_wrappers_match_original_overlay"] is True,
         "original saved ABI byte report remains a pre-native observation")
    for role, target in TARGETS.items():
        raw = saved[target["object"]["path"]]
        need(identity(raw) == exact_id(target["object"])
             and abi["objects"][role]["object"] == identity(raw)
             and abi["objects"][role]["complete_metadata_records"] == target["exports"],
             "all original object bytes and typed exports remain exact")
        wrappers = [row for row in abi["public_wrappers"] if row["role"] == role]
        need(len(wrappers) == 2, "two original view wrappers per object")
        for row in wrappers:
            observed = raw[64 + row["offset"]:64 + row["offset"] + row["bytes"]]
            need(len(observed) == 81 and identity(observed) == row["identity"]
                 and observed.hex() == row["hex"], "entire original public wrapper byte template")
    return saved


def load_numeric_results(saved):
    raw = saved[NUMERIC_READER]
    need(identity(raw) == FIXED_INPUTS[NUMERIC_READER], "frozen ordinary data fixture/oracle source")
    namespace = {"__name__": "frozen_percpu_views_data_reader"}
    exec(compile(raw, "<frozen-percpu-views-data-reader>", "exec"), namespace)
    # This fixed source only constructs and checks data. It contains no HIA
    # parser/model, process launcher or native library load.
    return namespace


def metadata_observations(run, state, measured):
    results = {}
    for label, option, pattern in (("gcc-version", "--version", r"\b14\.2\.0\b"),
                                   ("gcc-target", "-dumpmachine", None)):
        out, err, record = run_command(label, [TOOLS["gcc"], option], ROOT,
            2 * 1024 * 1024 * 1024, 10, measured["selected_tools"]["gcc"], run, state)
        need(err == b"", "metadata stderr must be empty")
        text = out.decode("utf-8")
        need((pattern is not None and re.search(pattern, text) is not None)
             or (pattern is None and re.fullmatch(r"x86_64-(?:(?:pc|unknown)-)?linux-gnu\n", text)),
             "fixed measured GCC version or LP64 target")
        results[label] = {"text": text, "stdout": identity(out), "stderr": identity(err),
                          "command": record["command"], "exit_code": record["exit_code"]}
    return results


def native_build(run, state, measured, saved):
    root = run / "native"
    retain_file(run, "native/src/harness.c", saved[HARNESS], state["expected"])
    products = root / "products"
    products.mkdir(mode=0o700)
    target = products / "percpu-views-ABI"
    objects = [run / "objects" / (role + ".o") for role in ("read", "add", "sum", "compare")]
    before = {path.name: identity(read(path)) for path in objects}
    arguments = [TOOLS["gcc"], *C_FLAGS, str(root / "src/harness.c"),
                 *map(str, objects), "-o", str(target)]
    out, err, record = run_command("native-build", arguments, products,
        2 * 1024 * 1024 * 1024, 120, measured["selected_tools"]["gcc"], run, state)
    need(out == b"" and err != b"", "complete original GCC -v stderr retained")
    need({path.name: identity(read(path)) for path in objects} == before,
         "C build/link consumes but never rebuilds or changes original HIA objects")
    made = {}
    for path in sorted(products.iterdir()):
        need(path.is_file() and not path.is_symlink(), "ordinary complete native C product")
        raw = read(path)
        mode = stat.S_IMODE(path.stat().st_mode)
        made[path.name] = {**identity(raw), "mode": mode}
        state["expected"][path.relative_to(run).as_posix()] = made[path.name]
    need(target.name in made and made[target.name]["mode"] == 0o700,
         "one private native executable")
    intermediates = {name: row for name, row in made.items() if name != target.name}
    need(len(made) == 4 and len(intermediates) == 3
         and all(row["mode"] == 0o600 for row in intermediates.values())
         and sorted(Path(name).suffix for name in intermediates) == [".i", ".o", ".s"],
         "all three intermediates of the only C translation unit")
    for suffix in (".i", ".s", ".o"):
        need(len([name for name in intermediates if name.endswith("harness" + suffix)]) == 1,
             "one original harness preprocessing/assembly/object product")
    complete = hash_tool_file(target)
    executable = {"requested_path": str(target), "canonical_path": str(target), **complete}
    return executable, {"command": record, "harness_source": identity(saved[HARNESS]),
        "original_HIA_objects": before, "products": made, "GCC_driver_processes": 1,
        "C_translation_units": 1, "original_HIA_compiler_calls": 0,
        "internal_GCC_assembler_linker_process_count": None}


def run_inventory(run):
    need(run.is_dir() and not run.is_symlink(), "regular original native result root")
    need({p.name for p in run.iterdir()} <= set(GROUP_COUNTS) | {"scratch", "invocations.jsonl", "report.json"},
         "only fixed original groups and two root receipts")
    rows = inventory(run)
    need(len(rows) <= RAW_FILE_COUNT == 69, "precise native result file cap")
    scratch = run / "scratch"
    need(scratch.is_dir() and not scratch.is_symlink() and not list(scratch.iterdir()),
         "no unexplained residual scratch artifact")
    for group, maximum in GROUP_COUNTS.items():
        need(sum(name.startswith(group + "/") for name in rows) <= maximum,
             "bounded fixed result group: " + group)
    return rows


def source_reread(saved, run, setup, setup_raw, checkout_modes):
    for name, raw in saved.items():
        original = safe_path(ROOT, name)
        need(read(original) == raw and read(safe_path(run / "inputs", name)) == raw
             and stat.S_IMODE(original.stat().st_mode) == checkout_modes[name],
             "original checkout and saved source snapshot remain exact")
    need(read_setup(setup) == setup_raw, "seven original external setup files remain exact")
    for role, target in TARGETS.items():
        need(read(run / "objects" / (role + ".o")) == saved[target["object"]["path"]],
             "four existing HIA objects were not rewritten or rebuilt")


def complete_output(output, expected, setup_raw, saved):
    allowed_dirs = {"run", "run/scratch", "run/streams", "run/native", "run/native/products"}
    for name in expected:
        checked_name(name)
        allowed_dirs.update(p.as_posix() for p in PurePosixPath(name).parents if p.as_posix() != ".")
    need(len(expected) <= PHYSICAL_FILE_COUNT == 71, "bounded whole result file count")
    observed = set()
    for path in sorted(output.rglob("*")):
        name = path.relative_to(output).as_posix()
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)),
             "ordinary complete physical result nodes")
        if stat.S_ISDIR(info.st_mode):
            need(name in allowed_dirs, "no unexplained result directory")
        else:
            need(name in expected and name not in observed, "exact complete physical file set")
            need(identity(read(path)) == exact_id(expected[name])
                 and stat.S_IMODE(info.st_mode) == expected[name]["mode"],
                 "complete original physical bytes/mode equal their first observation")
            observed.add(name)
    need(observed == set(expected), "no missing preserved original file")
    payload = sum(row["bytes"] for row in expected.values())
    setup_bytes = sum(len(raw) for raw in setup_raw.values())
    checkout_bytes = sum(len(raw) for raw in saved.values())
    charged = payload + setup_bytes + checkout_bytes
    need(charged <= MAX_ARCHIVE_BYTES,
         "single128MiB cap includes all raw results/archive/manifest/external setup/exact checkout")
    return {"result_files": len(expected), "result_bytes": payload,
        "external_setup_files": len(setup_raw), "external_setup_bytes": setup_bytes,
        "tracked_checkout_files": len(saved), "tracked_checkout_bytes": checkout_bytes,
        "all_charged_regular_files": len(expected) + len(setup_raw) + len(saved),
        "global_charged_bytes": charged, "global_cap_bytes": MAX_ARCHIVE_BYTES,
        "per_archive_regular_file_cap": MAX_ARCHIVE_FILES, "OS_raw_dependency_bytes_copied": 0,
        "Git_internal_database_and_existing_runner_OS_are_not_task_payload": True}


def main():
    global ROOT, DEADLINE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    DEADLINE = time.monotonic() + COLLECTOR_SECONDS
    os.umask(0o077)
    ROOT = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    output = args.output.absolute()
    need(output == temp / OUTPUT_NAME and not output.exists() and not output.is_symlink(),
         "exact fresh private native validation root")
    need(not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "original checkout and all result data are disjoint")
    # Real source/object/peer qualifications precede all writes/helper loading/processes.
    saved = source_inputs()
    checkout_modes = {name: stat.S_IMODE(safe_path(ROOT, name).stat().st_mode) for name in saved}
    setup = temp / SETUP_NAME
    setup_raw = read_setup(setup)
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    for name in ("streams", "scratch"):
        (run / name).mkdir(mode=0o700)
    state = {"commands": [], "expected": {}, "ledger_raw": b"", "ledger_rows": 0,
             "ordered_labels": ["gcc-version", "gcc-target", "native-build", "native-ABI"]}
    prepared_raw = None
    try:
        for name, raw in saved.items():
            retain_file(run, "inputs/" + name, raw, state["expected"])
        for name, raw in setup_raw.items():
            retain_file(run, "setup/" + name, raw, state["expected"])
        for role, target in TARGETS.items():
            retain_file(run, "objects/" + role + ".o", saved[target["object"]["path"]], state["expected"])
        save(run / "invocations.jsonl", b"")
        state["expected"]["invocations.jsonl"] = {**identity(b""), "mode": 0o600}
        reader = load_numeric_results(saved)
        fixture_raw, fixture_inventory_raw = reader["build_fixture"]()
        fixture_inventory = exact_json(fixture_inventory_raw)
        need(fixture_inventory["status"] == "PLANNED_FINITE_BYTES_NOT_NATIVE_RESULTS"
             and fixture_inventory["record_count"] == 14784
             and fixture_inventory["binary"] == identity(fixture_raw),
             "full static recipe creates all14784 planned ordinary data records")
        retain_file(run, "native/fixtures.bin", fixture_raw, state["expected"])
        retain_file(run, "native/fixture-inventory.json", fixture_inventory_raw, state["expected"])
        pre_environment_budget = complete_output(output,
            {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        before, dpkg = scan_environment()
        before_raw = serialized(before)
        retain_file(run, "environment/before.json", before_raw, state["expected"])
        retain_file(run, "environment/dpkg-status.raw", dpkg, state["expected"])
        metadata = metadata_observations(run, state, before)
        need(len(state["commands"]) == 2 and state["ledger_rows"] == 4,
             "two measured compiler metadata processes before build/native")
        measured = {"schema": "heptakernel.percpu-views-native-measured-toolchain.v1",
            "status": "MEASURED_BEFORE_NATIVE_BUILD", "method_contract": identity(saved[CONTRACT]),
            "whole_environment_before": identity(before_raw), "original_dpkg_status": identity(dpkg),
            "selected_tools": before["selected_tools"], "all_installed_packages": before["all_installed_packages"],
            "metadata_commands": metadata, "explicit_C_flags": list(C_FLAGS),
            "OS_raw_binaries_archived": False, "actual_dynamic_loader_selection_proven": False,
            "original_HIA_compiler_invocations": 0, "original_objects_recompiled": False}
        measured_raw = serialized(measured)
        retain_file(run, "environment/measured-toolchain.json", measured_raw, state["expected"])
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        complete_output(output, {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        executable, build = native_build(run, state, before, saved)
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        complete_output(output, {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        out, err, native_command = run_command("native-ABI",
            [executable["requested_path"], str(run / "native/fixtures.bin")], run / "native/products",
            256 * 1024 * 1024, 120, executable, run, state)
        need(read(run / "native/fixtures.bin") == fixture_raw
             and read(run / "native/fixture-inventory.json") == fixture_inventory_raw,
             "whole original fixture unchanged after native execution")
        native_results, checked_raw = reader["verify_native_stdout"](out, err, fixture_raw, fixture_inventory_raw)
        need(native_results["status"] == "FINITE_ORIGINAL_OBJECT_NATIVE_COMPOSITION_PASS"
             and native_results["blocking_findings"] == []
             and native_results["original_stdout"] == identity(out)
             and native_results["original_stderr"] == identity(err)
             and native_results["checked_records"] == identity(checked_raw),
             "complete independently checked original native data")
        native_raw = serialized(native_results)
        retain_file(run, "observations/native-results.json", native_raw, state["expected"])
        retain_file(run, "observations/checked-records.jsonl", checked_raw, state["expected"])
        need(len(state["commands"]) == 4 and state["ledger_rows"] == 8
             and all(row["spawn_attempts"] == 1 and row["process_starts"] == 1
                     and row["exit_code"] == 0 for row in state["commands"]),
             "four exact direct processes; no retries/HIA compiler")
        after, final_dpkg = scan_environment()
        need(after == before and final_dpkg == dpkg,
             "whole measured tool/header/package/loader inventories stable")
        after_raw = serialized(after)
        retain_file(run, "environment/after.json", after_raw, state["expected"])
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        need(len(state["expected"]) == RAW_FILE_COUNT - 1 == 68
             and run_inventory(run) == state["expected"], "all68 original pre-parent files remain exact")
        pre_budget = complete_output(output,
            {"run/" + name: row for name, row in state["expected"].items()}, setup_raw, saved)
        report = {"schema": "heptakernel.percpu-views-native-ci.v1",
            "status": "FINITE_NATIVE_RESULTS_PREPARED", "source_commit": os.environ["GITHUB_SHA"],
            "source_ref": os.environ["GITHUB_REF"], "repository": os.environ["GITHUB_REPOSITORY"],
            "CI_run_id": os.environ.get("GITHUB_RUN_ID"), "CI_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "source_inputs": {name: identity(raw) for name, raw in saved.items()},
            "source_count": SOURCE_COUNT, "source_review": identity(saved[SOURCE_REVIEW]),
            "baseline_source_review": identity(saved[BASELINE_SOURCE_REVIEW]),
            "exact_private_identifier_relation": identity(saved[SOURCE_RENAME_RELATION]),
            "method_contract": identity(saved[CONTRACT]), "ABI_confirmation": identity(saved[ABI_CONFIRMATION]),
            "original_objects": {role: exact_id(target["object"]) for role, target in TARGETS.items()},
            "all_original_object_bytes_unchanged": True,
            "fixed_fixture": identity(fixture_raw), "fixture_inventory": identity(fixture_inventory_raw),
            "native_C_build": build, "native_command": native_command,
            "independent_numeric_review": identity(native_raw), "checked_records": identity(checked_raw),
            "original_native_summary": native_results["original_summary_data"],
            "whole_environment_before": identity(before_raw), "whole_environment_after": identity(after_raw),
            "measured_toolchain": identity(measured_raw), "all_before_after_environment_bytes_equal": True,
            "actual_dynamic_loader_selection_proven": False, "OS_dependencies_hashed_not_binary_archived": True,
            "invocations": state["commands"], "invocation_ledger": identity(state["ledger_raw"]),
            "invocation_ledger_rows": 8, "direct_processes": 4,
            "original_HIA_compiler_processes": 0, "solver_processes": 0,
            "GCC_driver_build_processes": 1, "GCC_internal_assembler_linker_process_count": None,
            "native_executable_processes": 1, "original_artifacts_excluding_parent": dict(state["expected"]),
            "original_raw_files_including_parent": RAW_FILE_COUNT,
            "pre_environment_budget": pre_environment_budget, "pre_report_physical_budget": pre_budget,
            "archive_and_log_export": "NOT_YET_OBSERVED_AT_THIS_ORIGINAL_REPORT_WRITE",
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "HIA_source_model_entries": 0, "original_HIA_compiler_or_profile_changed": False,
            "kernel_provider_guest_or_active_boot_entries": 0,
            "live_CPU_CAS_lock_atomic_runtime_qualification": False,
            "universal_native_compiler_correctness_proven": False}
        prepared_raw = serialized(report)
        retain_file(run, "report.json", prepared_raw, state["expected"])
        need(run_inventory(run) == state["expected"] and len(state["expected"]) == 69,
             "complete original native69-file baseline")
        physical = {"run/" + name: row for name, row in state["expected"].items()}
        complete_output(output, physical, setup_raw, saved)
        packed, manifest, manifest_raw = archive(run, output)
        need(manifest["members"] == state["expected"] and len(manifest["members"]) == 69,
             "all original69 archive members match their complete raw baseline")
        physical["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
        physical["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
        need(len(physical) == PHYSICAL_FILE_COUNT == 71, "precise complete result layout")
        budget = complete_output(output, physical, setup_raw, saved)
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        plan = export_plan([("evidence.tar.gz", packed), ("archive-manifest.json", manifest_raw),
                            ("run/report.json", prepared_raw),
                            ("run/observations/native-results.json", native_raw)])
        # Full gzip contains every original native stream/fixture/checked row/C
        # intermediate. The one24MiB aggregate gate precedes the first marker.
        for name, raw, encoded in plan:
            need(read(output / name) == raw, "complete original named export unchanged")
            publish_original_bytes(name, raw, encoded)
        complete_output(output, physical, setup_raw, saved)
        source_reread(saved, run, setup, setup_raw, checkout_modes)
        remaining_time()
        print(json.dumps({"status": "COMPLETE_PERCPU_NATIVE_EXPORT_FINISHED",
            "original_parent": identity(prepared_raw), "archive": identity(packed),
            "archive_manifest": identity(manifest_raw), "original_members": 69,
            "direct_processes": 4, "original_HIA_compiler_calls": 0,
            "native_result": native_results["status"], "complete_artifact_required": True,
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "physical_budget": budget}, sort_keys=True), flush=True)
        return 0
    except BaseException as problem:
        # A genuine PREPARED receipt is preserved if a later archive/export
        # fails; original native data or partial build are never regenerated.
        failure = {"schema": "heptakernel.percpu-views-native-ci-failure.v1",
            "status": "FAILED", "error": {"type": type(problem).__name__, "message": str(problem),
                                        "notes": list(getattr(problem, "__notes__", ()))},
            "commands_attempted": state["commands"],
            "original_pre_export_parent": identity(prepared_raw) if prepared_raw is not None else None,
            "parent_prepared_status_is_not_official_CI_or_transport_success": True,
            "original_child_receipts_and_streams_never_rewritten": True,
            "no_process_retry": True, "complete_partial_artifact_required": True}
        try:
            failure["partial_original_inventory"] = run_inventory(run)
        except BaseException as secondary:
            failure["partial_inventory_error"] = {"type": type(secondary).__name__, "message": str(secondary)}
        try:
            failure_raw = serialized(failure)
            save(output / "failure.json", failure_raw)
            for name, value, encoded in export_plan([("failure.json", failure_raw)]):
                need(read(output / name) == value, "whole original failure receipt")
                publish_original_bytes(name, value, encoded)
        except BaseException as secondary:
            try:
                problem.add_note("failure receipt/export: " + repr(secondary))
            except BaseException:
                pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())


