#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""INACTIVE SOURCE: fixed two-export SWAB original58c, SMT and native LP64 ABI.

One fixed SWAB module; unchanged original SMT suite and
bound observer; two original58c compiler calls; one original-C native build
and finite harness. All raw inputs, measured environment, streams and failures
are preserved. No HIA model, new validator or live kernel qualification.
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

ENTRY = "tools/check_linux_swab_integrated_ci.py"
WORKFLOW = ".github/workflows/linux-swab-integrated.yml"
CONTRACT = "compatibility/linux-swab-integrated-validation.json"
GATE = "REVIEWED_SWAB_ORIGINAL58C_SMT_NATIVE_MATRIX_ONCE"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
OUTPUT_NAME = None
SETUP_NAME = "heptakernel-swab-integrated-environment"
NUMERIC_READER = "tools/check_linux_swab_numeric_results.py.in"
NATIVE_PLAN = "compatibility/linux-swab-native-validation.json"
NATIVE_REVIEW = "validation/linux-swab-native-source-8180/independent-review.json"
NATIVE_RELATION = "validation/linux-swab-native-source-8180/source-relation.json"
NATIVE_MANIFEST = "validation/linux-swab-native-source-8180/delivery-manifest.json"
RESTORER = "tools/restore_linux_vm_commit_policy_views_compiler.py.in"
TOOL_MANIFEST = "validation/brk-mlock-original-compile-8180/archive-manifest.json"
TOOL_REPORT = "validation/brk-mlock-original-compile-8180/original-report.json"
VIEWS_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
NATIVE_PREFIX = "tests/linux_swab_native/"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
TOOL_MAX_FILE = 256 * 1024 * 1024
TOOL_MAX_TOTAL = 2 * 1024 * 1024 * 1024
TOOL_MAX_ENTRIES = 32768
TOOL_CHUNK = 1024 * 1024
COLLECTOR_SECONDS = 2400
FILE_MARKER = "HEPTAKERNEL_SWAB_INTEGRATED_FILE_V1"
PART_MARKER = "HEPTAKERNEL_SWAB_INTEGRATED_PART_V1"
TOOLS = {"z3": "/usr/bin/z3", "gcc": "/usr/bin/x86_64-linux-gnu-gcc-14"}
SYSTEM_ROOTS = ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/include")
CONFIG_FILES = ("/etc/os-release", "/etc/debian_version", "/etc/ld.so.cache",
                "/etc/ld.so.conf", "/var/lib/dpkg/status")
SETUP_FILES = ("update.argv.txt", "update.stdout", "update.stderr",
               "install.argv.txt", "install.stdout", "install.stderr", "step.exit")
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
MODULE = CONFIG = FIXED_INPUTS = ACTUAL_BINDING = None
SOURCE_PATH = ABI_PATH = RELATION_PATH = PROOF_PATH = SMT_PATH = METADATA_HEX_PATH = None
SOURCE_MANIFEST = SOURCE_REVIEW = OBSERVER_REVIEW = BOUND_REVIEW = None
UNBOUND_OBSERVER = BOUND_OBSERVER = QUALIFICATIONS = COMPILE_CATALOG = None
SOURCE_COUNT = RAW_FILE_COUNT = PHYSICAL_FILE_COUNT = GROUP_COUNTS = EXPORTS = None
COMMON_INPUTS = {
  "compatibility/linux-swab-integrated-validation.json": {
    "bytes": 15656,
    "sha256": "fa8c1f2c7456a47e8eb22762fb05ff2c0a6b8f11662c3ec784cd816a7b700596",
    "git_blob": "4637bdd73efc08c6080db44882453f2e9d1a1955"
  },
  "tools/check_disk_init_shared_frame_objects.py": {
    "bytes": 24027,
    "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
    "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
  },
  "tools/restore_linux_vm_commit_policy_views_compiler.py.in": {
    "bytes": 12428,
    "sha256": "0b68572c64b11041bbdd8d0aebf704f2f7f672cb8e8277a5bbe7747f8a3728ab",
    "git_blob": "1c4428deba4c90d10159d0b0e405b1edd75a105e"
  },
  "validation/brk-mlock-original-compile-8180/archive-manifest.json": {
    "bytes": 462943,
    "sha256": "c181f6a947736ee73ae2b1291db9e50f3b22a88858af55a6dc0e7cf77356a7c6",
    "git_blob": "b74a112db94b37a28debf61cea83518ac106fe20"
  },
  "validation/brk-mlock-original-compile-8180/original-report.json": {
    "bytes": 197817,
    "sha256": "48b984f104a7e90d94cee812db79401039d1c1783b226df808f229b9066cad1a",
    "git_blob": "484814fa858800e8ee7dd5393c52dfab418c4a69"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0000.b64": {
    "bytes": 524289,
    "sha256": "79f21baed5a0c2f53b8c1788f780e6d96ad45b7feec9ca0ce5464755665d2961",
    "git_blob": "dfe89a72c4f218a4e00f38f04862a60b849e26e8"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0001.b64": {
    "bytes": 524289,
    "sha256": "a4680115cf03b5986d85794bd7e1bc2cfee8443f8181807112492a3be1d3d730",
    "git_blob": "34453fd1482a126bb7c23046f50d960fd9c86198"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0002.b64": {
    "bytes": 524289,
    "sha256": "40a2a925b8c7d34da283d6106b734c33b15774cdd810b970ebe5f7828d19aec7",
    "git_blob": "cc8d9b716e8d76948b661479a74c12530d0f0165"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0003.b64": {
    "bytes": 524289,
    "sha256": "57d7ae13dfc1cefa9a3bcd13aca28719c746b16769ff4ea8c6e9d19afa52cd6d",
    "git_blob": "5a74e13e528fb927c2c58024bb0319d9844fe12a"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0004.b64": {
    "bytes": 524289,
    "sha256": "e2b80b9f5c1d30581cb29d474ade244c4b368bc14bbaa2c4026c6031862ff095",
    "git_blob": "5276caff9ae2593cca71de1454159ea10eef6f45"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0005.b64": {
    "bytes": 524289,
    "sha256": "c05cabc3a36f10f63d77c6efb8de6e6fd5e391550c48d53e5414e2fee6c0d8d4",
    "git_blob": "e417d3d6e6e48fdbf9096369ef1702faff4faaf3"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0006.b64": {
    "bytes": 524289,
    "sha256": "b3f00e8aa423da69721186def93db53cfcf01242f7b9be9ec1b6c6a150eace4a",
    "git_blob": "f3603eb1699dda64d65a77b1a51aa3c5d737b41f"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0007.b64": {
    "bytes": 524289,
    "sha256": "15d1f8d9734d7c4c858ca772ceee535a49e62d98a841dd0723c4e7055df7e882",
    "git_blob": "5685c7214f60fc09fd0bcad7c11b66b0c2b6e432"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0008.b64": {
    "bytes": 524289,
    "sha256": "a3499dfeb21f430e67da51bfd16ca6b9edd54d91cff98eb82899f2468f8abb84",
    "git_blob": "e6779e50098458965c0df08c6b0a535f5bd03076"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0009.b64": {
    "bytes": 524289,
    "sha256": "5c63ae0cfecfd49b6b7675cbe6136935f367b713abe7dfed5467ca0726d8a781",
    "git_blob": "c55e6f28e08c2697d79c879b3714d2280e8ef8f9"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0010.b64": {
    "bytes": 524289,
    "sha256": "e88c6dcaff123dd0d07d7402fdd795fb23878372adfc64d854d3d2cee4b04718",
    "git_blob": "5199527795309487d479f2b774df17c9f2a9eae7"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0011.b64": {
    "bytes": 524289,
    "sha256": "85670f62d7e0e03f7a01a0a9db09780a57509862ef788081d8024eebc7709517",
    "git_blob": "f15308d2b3c53a0339e3a55f0868835c0cf880d8"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0012.b64": {
    "bytes": 524289,
    "sha256": "7408cdd206a7c8f406c1d4dc7cb7520e347cd687c1bcce3e05627a3625484212",
    "git_blob": "e22719179a64f7288250ba312605cedefc2dd382"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0013.b64": {
    "bytes": 524289,
    "sha256": "48e43da05305b8df0546721542a9de66e152802ba4bfc976420117dc8f58173b",
    "git_blob": "b1bcdb8324bdb9db2b4c84f2068bb3da54dd0ec9"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0014.b64": {
    "bytes": 524289,
    "sha256": "29e27da39428a17dc170866a3c49b85f54a1fd9e3c3cf771b42ae198320eac01",
    "git_blob": "c3aefc4ab10d631fb9420affd2d45ff800933069"
  },
  "validation/brk-mlock-original-compile-8180/parts/originals.tar.gz.part-0015.b64": {
    "bytes": 139421,
    "sha256": "a9252c61b46fda9e5dfe1f3234dc9d6aa29d113f47d1b59d68ba978cf026dc6a",
    "git_blob": "7c5e667f638fd0df9507046ab040619c85365890"
  },
  "validation/linux-scalar-math-integrated-ci-source-8180/independent-source-review.json": {
    "bytes": 20227,
    "sha256": "842cd3cb23f32f6328debf2d3ec1a7f492137242a12bae07d479ad9dde6b67d6",
    "git_blob": "5e1a446f97e6f0e39d9439013a80442532e531cb"
  },
  "validation/linux-swab-integrated-ci-source-8180/inputs/original/check_linux_scalar_math_integrated_ci.py.txt": {
    "bytes": 123112,
    "sha256": "1b8d571dd5ccc554c8dc77f0f8f760650e241bde94fdfff33358b9c9563d03f4",
    "git_blob": "5addc1eec6935a1c7c09200eb8105e59bfa8c303"
  },
  "validation/linux-swab-integrated-ci-source-8180/inputs/original/linux-scalar-math-integrated.yml.txt": {
    "bytes": 29153,
    "sha256": "92d167c6942215a65b0b46152774271efc87d89da9d1861076dd539f3ccf6ed5",
    "git_blob": "c0d158f4a2736c571a474f1f6c81b3c6db752943"
  }
}
MODULES = {
  "swab": {
    "name": "swab",
    "kind": 1,
    "paths": {
      "SOURCE_PATH": "src/linux_swab.hepta.in",
      "ABI_PATH": "compatibility/linux-swab-abi.json",
      "RELATION_PATH": "compatibility/linux-swab-source-relation.json",
      "PROOF_PATH": "docs/linux-swab-proof.md",
      "SMT_PATH": "validation/linux-swab-source-8180/smt/counterexamples.smt2",
      "METADATA_HEX_PATH": "validation/linux-swab-source-8180/expected-metadata.hex",
      "SOURCE_MANIFEST": "validation/linux-swab-source-8180/delivery-manifest.json",
      "SOURCE_REVIEW": "validation/linux-swab-source-8180/independent-source-review.json",
      "OBSERVER_REVIEW": "validation/linux-swab-compile-source-8180/independent-review.json",
      "BOUND_REVIEW": "validation/linux-swab-compile-bound-8180/independent-review.json",
      "UNBOUND_OBSERVER": "tools/check_linux_swab_objects.py.in",
      "BOUND_OBSERVER": "tools/check_linux_swab_objects_bound.py.in",
      "QUALIFICATIONS": "compatibility/linux-swab-compile-prerequisites-bound.json",
      "COMPILE_CATALOG": "compatibility/linux-swab-compile-inputs.json"
    },
    "export_names": [
      "__swab32",
      "__swab64"
    ],
    "expected_signatures": {
      "exports": {
        "__swab32": [
          [
            3
          ],
          3,
          8,
          0
        ],
        "__swab64": [
          [
            1
          ],
          1,
          8,
          0
        ]
      },
      "imports": {}
    },
    "argument_words": 1,
    "catalog_files": 35,
    "observer_inputs": 88,
    "observer_saved_copies": 44,
    "observer_output_files": 50,
    "source_count": 91,
    "raw_file_count": 251,
    "physical_file_count": 271,
    "group_counts": {
      "inputs": 91,
      "setup": 7,
      "toolchains": 49,
      "objects": 50,
      "native": 30,
      "streams": 16,
      "environment": 4,
      "observations": 2
    },
    "SMT_query_count": 11,
    "SMT_UNSAT": 7,
    "SMT_SAT": 4,
    "native_source_paths": [
      "tests/linux_swab_native/harness.c",
      "tests/linux_swab_native/reference/arch.c",
      "tests/linux_swab_native/reference/builtin.c",
      "tests/linux_swab_native/reference/generic.c",
      "tests/linux_swab_native/reference/include/asm-generic/bitsperlong.h",
      "tests/linux_swab_native/reference/include/asm-generic/int-ll64.h",
      "tests/linux_swab_native/reference/include/asm/bitsperlong.h",
      "tests/linux_swab_native/reference/include/asm/swab.h",
      "tests/linux_swab_native/reference/include/linux/compiler.h",
      "tests/linux_swab_native/reference/include/linux/stddef.h",
      "tests/linux_swab_native/reference/include/linux/types.h",
      "tests/linux_swab_native/reference/original/uapi-linux-swab.h",
      "tests/linux_swab_native/reference/original/x86-asm-swab.h",
      "tests/linux_swab_native/reference/split.c"
    ],
    "native_source_files": 14,
    "native_units": [
      "harness",
      "generic",
      "builtin",
      "split",
      "arch"
    ],
    "regular_native_cases": 3552,
    "source_review_schema": "heptakernel.linux-swab-independent-source-review.v1",
    "observer_review_schema": "heptakernel.linux-swab-compile-independent-source-review.v1",
    "bound_review_schema": "heptakernel.linux-swab-compile-bound-independent-review.v1",
    "original_C_pairs": [
      [
        "tests/linux_swab_native/reference/original/uapi-linux-swab.h",
        "validation/linux-swab-source-8180/inputs/linux/include/uapi/linux/swab.h"
      ],
      [
        "tests/linux_swab_native/reference/original/x86-asm-swab.h",
        "validation/linux-swab-source-8180/inputs/linux/arch/x86/include/uapi/asm/swab.h"
      ],
      [
        "tests/linux_swab_native/reference/include/asm/bitsperlong.h",
        "validation/linux-swab-source-8180/inputs/linux/arch/x86/include/uapi/asm/bitsperlong.h"
      ],
      [
        "tests/linux_swab_native/reference/include/asm-generic/bitsperlong.h",
        "validation/linux-swab-source-8180/inputs/linux/include/uapi/asm-generic/bitsperlong.h"
      ],
      [
        "tests/linux_swab_native/reference/include/asm-generic/int-ll64.h",
        "validation/linux-swab-source-8180/inputs/linux/include/uapi/asm-generic/int-ll64.h"
      ],
      [
        "tests/linux_swab_native/reference/include/linux/stddef.h",
        "validation/linux-swab-source-8180/inputs/linux/include/uapi/linux/stddef.h"
      ]
    ],
    "binding": {
      "bound_observer": {
        "path": "tools/check_linux_swab_objects_bound.py.in",
        "bytes": 27781,
        "sha256": "f4bc6f001ef08ad618f03d66d21402f8ba91b8378ec74962f787c45f2c7555e6",
        "git_blob": "c20a9f506a7b2517b28528a7beb643c29c729e3e"
      },
      "qualifications": {
        "path": "compatibility/linux-swab-compile-prerequisites-bound.json",
        "bytes": 2569,
        "sha256": "b710533df0696d400e9d85944e3fb2ad89d4c63175996a891625a4b468050e29",
        "git_blob": "d59b7bca8971c13648f3ec23466426ca90da3503"
      },
      "source_review": {
        "path": "validation/linux-swab-source-8180/independent-source-review.json",
        "bytes": 12473,
        "sha256": "735fd794fe590a765a57249879194ae69d0ec61480aa15257a134ea7a889c1cd",
        "git_blob": "d2dac31c443d7298f6f9164f8a9ff9542082c3a1"
      },
      "observer_review": {
        "path": "validation/linux-swab-compile-source-8180/independent-review.json",
        "bytes": 8727,
        "sha256": "ceff41145ce5a38331df81ff048b690a272399a285e625c136b9eac629932f62",
        "git_blob": "aef44bd325fe7b920cae6525b18053a4668f2918"
      },
      "bound_review": {
        "path": "validation/linux-swab-compile-bound-8180/independent-review.json",
        "bytes": 7103,
        "sha256": "79be81df2f4a1abe216aac64d71a51aad0c5749718de2741f2aca6a20d53cd0c",
        "git_blob": "45c27353f191e398ed3ac680842b36cde2b24dde"
      },
      "native_review": {
        "path": "validation/linux-swab-native-source-8180/independent-review.json",
        "bytes": 11071,
        "sha256": "da52347cccc8219da5ea5f49f818a4f79e2bb4f5f9e20d8becf69906b418e1e4",
        "git_blob": "980ca972e15000f26a5f2b6313ccb357a1e096d2"
      }
    },
    "fixed_inputs": {
      "compatibility/linux-swab-abi.json": {
        "bytes": 5106,
        "sha256": "7a781064919d6500aa9419cdac1fad8d023598adaa6dd6034add81f7c8e08903",
        "git_blob": "ec3a8ef256eee1e8e36fe706a82071bddb63fe27"
      },
      "compatibility/linux-swab-compile-inputs.json": {
        "bytes": 10786,
        "sha256": "a796d7afedc94139953db367be71370c9b07c3e06abcf8b25ca72317700aa5a9",
        "git_blob": "ddf0263e479f5fe8a0c06e04547957860989b6c3"
      },
      "compatibility/linux-swab-compile-prerequisites-bound.json": {
        "bytes": 2569,
        "sha256": "b710533df0696d400e9d85944e3fb2ad89d4c63175996a891625a4b468050e29",
        "git_blob": "d59b7bca8971c13648f3ec23466426ca90da3503"
      },
      "compatibility/linux-swab-compile-prerequisites.json": {
        "bytes": 2384,
        "sha256": "152d6564a87ea70d079a5787f956f24c917ef36db9f17d0b736a4d8b3f8e0056",
        "git_blob": "caf9111d5ec79847c24cdc9fa08c2349cf07348d"
      },
      "compatibility/linux-swab-config-mapping.json": {
        "bytes": 4141,
        "sha256": "028895f2e12d641640c2d13e5e6a6b9e4ed3c606c83d02a0eb6d672e7b352cee",
        "git_blob": "28bed5dc23b23a247113134fcf057465da10f3a6"
      },
      "compatibility/linux-swab-inputs.json": {
        "bytes": 9737,
        "sha256": "a2006cc64a69c4a33acebc47e0893537f2e77c79e1d0d2f2844db2e79c2a683f",
        "git_blob": "7b839df89d61644aa98a93a5469eec42a995d3cf"
      },
      "compatibility/linux-swab-native-validation.json": {
        "bytes": 13551,
        "sha256": "5e651c3bf63867856c7aa8ecdc07f9dc223d13236c894f934771c4a498f079cf",
        "git_blob": "f6f722102dce4aa092e1dc5e8d0ad954a973c6f2"
      },
      "compatibility/linux-swab-source-relation.json": {
        "bytes": 25577,
        "sha256": "5ea449cb9fc90fadb9cefc08db64fb6404889a71270bc14de556e3aa95e9736b",
        "git_blob": "9e469f829fa2a5af542f07650c9efb96a94e20ab"
      },
      "docs/linux-swab-native-validation.md": {
        "bytes": 2159,
        "sha256": "1bf3df8e2469ef5f5a8234db6850f8a4748339d0371998d77ecce51f6f38b493",
        "git_blob": "a6ecca0fa179886603b7d3aead3016651891a87c"
      },
      "docs/linux-swab-original-compile.md": {
        "bytes": 1893,
        "sha256": "53df083190afee24505ff99985c364d7a7e08e12e0899eb429ebad3a2e9c7b2e",
        "git_blob": "42ef3feb00d412aa0b9f8c8182bea159a3a83132"
      },
      "docs/linux-swab-proof.md": {
        "bytes": 10721,
        "sha256": "fefbb530ea00d9e94c3ac3185c3623e0b33e447b757f95af62fddb080f73ba34",
        "git_blob": "1b6bef1a86482435a056c2538ea275dd1a6698da"
      },
      "docs/linux-swab.md": {
        "bytes": 2354,
        "sha256": "35ae48eb5ab33748371d4796076aaa9fb87e3cee0a2724f9f6799a3b889f97de",
        "git_blob": "9a5389b856af6c70d9f4aeac53172e1ca19d564d"
      },
      "src/linux_swab.hepta.in": {
        "bytes": 2336,
        "sha256": "ff7223450417f5eea99623dabfc5ba1300858c8ce79e1aa8943ce9e792117933",
        "git_blob": "a6c5b1bd12e7e974c1662a1eccb4945381a6c4a7"
      },
      "tests/linux_swab_native/harness.c": {
        "bytes": 6384,
        "sha256": "359d9f7d810c1c3128783cf115b356e47ac13e185854af97d01fd0b33022f5a0",
        "git_blob": "f887b5d90131ae6fae906326923f8527f0b1ce9c"
      },
      "tests/linux_swab_native/reference/arch.c": {
        "bytes": 358,
        "sha256": "7299c83339c776bef524e1affd329c518c3cc38b5d3a197eee78059db0f61d6b",
        "git_blob": "3a3c0da0779e8c7ddc89a8775f3d794a810bde6b"
      },
      "tests/linux_swab_native/reference/builtin.c": {
        "bytes": 371,
        "sha256": "7082f3694da50646c67b45aba8ddf60df8d209108aaf3f5d17e2615952c6c0d8",
        "git_blob": "c76d0436a0901dda3f50e4a129c37ce5b8f65672"
      },
      "tests/linux_swab_native/reference/generic.c": {
        "bytes": 584,
        "sha256": "8d99458241f6e97211541fad36855a63dcde531a0475ef7a205279c988749960",
        "git_blob": "3ab772ede648988a8e9da9d2d5a61b562529da34"
      },
      "tests/linux_swab_native/reference/include/asm-generic/bitsperlong.h": {
        "bytes": 1107,
        "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
        "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
      },
      "tests/linux_swab_native/reference/include/asm-generic/int-ll64.h": {
        "bytes": 879,
        "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
        "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
      },
      "tests/linux_swab_native/reference/include/asm/bitsperlong.h": {
        "bytes": 321,
        "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
        "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
      },
      "tests/linux_swab_native/reference/include/asm/swab.h": {
        "bytes": 293,
        "sha256": "71f034bc53aea8bd2d8f308d104dc8bd716cf7ad56ef916c7280499a04a8ad40",
        "git_blob": "e9c04dfe050e605fd1fc3b791dd5ba1d532d90d3"
      },
      "tests/linux_swab_native/reference/include/linux/compiler.h": {
        "bytes": 351,
        "sha256": "277b987e12e36833c4abdfed6204c8758d045fa45863fd6b111de287cc42910f",
        "git_blob": "64c464669f66d82d9310716fbdd0ee62a35cb2d7"
      },
      "tests/linux_swab_native/reference/include/linux/stddef.h": {
        "bytes": 2336,
        "sha256": "3703ea363b0f4d3b75a3a1f59b7daaa0b81f2e18cc459fedd6b1df331e8662b8",
        "git_blob": "111b097ec00b0a3b53b1f2b3de6ef432042dc107"
      },
      "tests/linux_swab_native/reference/include/linux/types.h": {
        "bytes": 339,
        "sha256": "742e05eea2132b98c4f3961de1872579303e75082d4ef3078b9b8f46d20df8ef",
        "git_blob": "064e59aea7294abff1d99a4daf12398b6b355f67"
      },
      "tests/linux_swab_native/reference/original/uapi-linux-swab.h": {
        "bytes": 7010,
        "sha256": "ff86981a34dd0092b9ac98549e133f725eef9e6021e0ddf98759e7fe2575207a",
        "git_blob": "01717181339eb0fb5128668ca13f38205c03fa28"
      },
      "tests/linux_swab_native/reference/original/x86-asm-swab.h": {
        "bytes": 769,
        "sha256": "88df04139500a43e68fe9c469af5f6c672e50531951bba2a5952ee2d833b80b2",
        "git_blob": "cd3fd8ddbe9a31d25ae0e49e92929d997eb4b374"
      },
      "tests/linux_swab_native/reference/split.c": {
        "bytes": 327,
        "sha256": "d6189971c90f2a8c339842b672b97b127e5821e790246a9de82636ec2cc97e12",
        "git_blob": "f4caf807b3073739cafbb78658370c850f4869ec"
      },
      "tools/check_linux_swab_numeric_results.py.in": {
        "bytes": 12894,
        "sha256": "74252a2c2f6bad816c44a44c9fc9553b79f5b8aafc143c056d53923cfdcad0c5",
        "git_blob": "3604a71651a033e84ba9baec51d3145520c01193"
      },
      "tools/check_linux_swab_objects.py.in": {
        "bytes": 27719,
        "sha256": "89f58ae0da0db120ea853f62ffa81a6b9f735917133185a0da52254e0fcd6886",
        "git_blob": "c11dc341c6504a5b7c54463078a498d1d3ed7f2e"
      },
      "tools/check_linux_swab_objects_bound.py.in": {
        "bytes": 27781,
        "sha256": "f4bc6f001ef08ad618f03d66d21402f8ba91b8378ec74962f787c45f2c7555e6",
        "git_blob": "c20a9f506a7b2517b28528a7beb643c29c729e3e"
      },
      "validation/linux-swab-compile-bound-8180/independent-review.json": {
        "bytes": 7103,
        "sha256": "79be81df2f4a1abe216aac64d71a51aad0c5749718de2741f2aca6a20d53cd0c",
        "git_blob": "45c27353f191e398ed3ac680842b36cde2b24dde"
      },
      "validation/linux-swab-compile-source-8180/delivery-manifest.json": {
        "bytes": 2640,
        "sha256": "c4171e1e74dc5c75ce52f4cf732ad1da6b2271fe21b56b3ab1569ed6f4b20c7a",
        "git_blob": "a9bc0ce955c81851cdeebbbc87cca5ad639a5f19"
      },
      "validation/linux-swab-compile-source-8180/expected-layout.json": {
        "bytes": 4939,
        "sha256": "95aae62631769cc79d439fe68a982a88f6479a50ddc888a71d5f75837ce5b537",
        "git_blob": "cdadb184a58b07265076c39fe27e710fc152141a"
      },
      "validation/linux-swab-compile-source-8180/independent-review.json": {
        "bytes": 8727,
        "sha256": "ceff41145ce5a38331df81ff048b690a272399a285e625c136b9eac629932f62",
        "git_blob": "aef44bd325fe7b920cae6525b18053a4668f2918"
      },
      "validation/linux-swab-compile-source-8180/inputs/original/check_linux_sw_hweight_objects.py.in": {
        "bytes": 27933,
        "sha256": "4eec7164a9759f6e8169ee3500d5f777c7d55aeb7258c8099b7e2b7d2084d1f8",
        "git_blob": "95b5f2e5d3cb4681a4b3e53b8b637592903db306"
      },
      "validation/linux-swab-compile-source-8180/source-relation.json": {
        "bytes": 47955,
        "sha256": "ff6a2fa8e9c99e54e5a558363a2ead89f6d82b4e4521e50c2c8bd4773ad681e2",
        "git_blob": "4ec1fe7bdaffb666dfcebfabbc0474fa9f70333d"
      },
      "validation/linux-swab-compile-source-8180/source-text-observations.json": {
        "bytes": 3988,
        "sha256": "c9d98cc9ed6d9c9e8dca7c8a34b55d548b9fe25564219bd49dd495f257b32854",
        "git_blob": "cfcdd13eb7b58fb957c0d46d5aa59c0e0815639e"
      },
      "validation/linux-swab-native-source-8180/delivery-manifest.json": {
        "bytes": 6099,
        "sha256": "f87697ccabb6df7e1bd4e92a37bc8bfe70e3d5a6725269838e7ac96ed1f422eb",
        "git_blob": "4baffdcfbf085c221802e56d0922e98eb86f4a79"
      },
      "validation/linux-swab-native-source-8180/independent-review.json": {
        "bytes": 11071,
        "sha256": "da52347cccc8219da5ea5f49f818a4f79e2bb4f5f9e20d8becf69906b418e1e4",
        "git_blob": "980ca972e15000f26a5f2b6313ccb357a1e096d2"
      },
      "validation/linux-swab-native-source-8180/inputs/original/check_linux_scalar_math_numeric_results.py.in": {
        "bytes": 27476,
        "sha256": "444216a8116e781f1a4104d97dec04b580933643ea26289f68358566bf6e5c36",
        "git_blob": "195d693bdcf40e0d258edfec6e0dff46c5c6c759"
      },
      "validation/linux-swab-native-source-8180/source-relation.json": {
        "bytes": 49272,
        "sha256": "91d0dbc15f7cb4df196cf641d90a9351aaa050e18b03c1cb2d6347d1560644fd",
        "git_blob": "8bb7b483c1a540930cb649ddfbd9f4a032716ca0"
      },
      "validation/linux-swab-source-8180/delivery-manifest.json": {
        "bytes": 9393,
        "sha256": "f62e14f1a87eb284c744533e8fe772e152a72b55ffbff6f97f1c2dd4706e65a3",
        "git_blob": "4559491b7c0121b14e9da57b68c0135493d03baf"
      },
      "validation/linux-swab-source-8180/existing-source-directory.json": {
        "bytes": 71446,
        "sha256": "9cbdbbc097ad8fe9dc05065ae3f207e29c42f6c28e9b69ec7b8ae9e3d42452bf",
        "git_blob": "4f72c19adfc6e8f1c771a60662c42a95b228f7a9"
      },
      "validation/linux-swab-source-8180/existing-source-scan.json": {
        "bytes": 101776,
        "sha256": "c5231d5bf959ec6baf143569e330f1c4f334c3d3af598e8c1d2cf2dc8ad9c264",
        "git_blob": "031f4b8bda1f0c7386627bc4aa5b0d1fdb9fa1e2"
      },
      "validation/linux-swab-source-8180/expected-metadata.hex": {
        "bytes": 1345,
        "sha256": "e74ca9891941b1fefda88c306b17721568e6051d912b2eb457f2ffa1be1de303",
        "git_blob": "39f453a6a3db8b56183276ec81888cbbe0364c3a"
      },
      "validation/linux-swab-source-8180/independent-source-review.json": {
        "bytes": 12473,
        "sha256": "735fd794fe590a765a57249879194ae69d0ec61480aa15257a134ea7a889c1cd",
        "git_blob": "d2dac31c443d7298f6f9164f8a9ff9542082c3a1"
      },
      "validation/linux-swab-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
        "bytes": 17992,
        "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
        "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
      },
      "validation/linux-swab-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
        "bytes": 13305,
        "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
        "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
      },
      "validation/linux-swab-source-8180/inputs/hia/compatibility/hia-link-views-toolchain-lock.json": {
        "bytes": 2823,
        "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
        "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
      },
      "validation/linux-swab-source-8180/inputs/hia/tools/generate_hia_selfhost.py": {
        "bytes": 86483,
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
      },
      "validation/linux-swab-source-8180/inputs/hia/tools/hia_selfhost_effects.py": {
        "bytes": 13948,
        "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
        "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
      },
      "validation/linux-swab-source-8180/inputs/hia/tools/hia_selfhost_exports.py": {
        "bytes": 6932,
        "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
        "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b"
      },
      "validation/linux-swab-source-8180/inputs/hia/tools/hia_selfhost_names.py": {
        "bytes": 45863,
        "sha256": "09f5f8c2f2ef8220622be4daf9d921a8ca8d6264bb7e3de62e4dc5697a96efb7",
        "git_blob": "94c556243893e7e2aac74e5452bdd2ebe2324a18"
      },
      "validation/linux-swab-source-8180/inputs/linux/arch/x86/include/uapi/asm/bitsperlong.h": {
        "bytes": 321,
        "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
        "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
      },
      "validation/linux-swab-source-8180/inputs/linux/arch/x86/include/uapi/asm/swab.h": {
        "bytes": 769,
        "sha256": "88df04139500a43e68fe9c469af5f6c672e50531951bba2a5952ee2d833b80b2",
        "git_blob": "cd3fd8ddbe9a31d25ae0e49e92929d997eb4b374"
      },
      "validation/linux-swab-source-8180/inputs/linux/include/linux/bitrev.h": {
        "bytes": 2439,
        "sha256": "e6bd1e8153e9910b0047711130fef67e32ac3e2a12ef315e8715772a2a568044",
        "git_blob": "11620a70e776262057fb9e035e8305f4e262d976"
      },
      "validation/linux-swab-source-8180/inputs/linux/include/linux/swab.h": {
        "bytes": 912,
        "sha256": "0256ce360a3c5b3f65fd341df2857505334f60889eb83c72cdf8fe3dde338de6",
        "git_blob": "9b804dbb0d794dd7a5b230f48b32b96584b537f3"
      },
      "validation/linux-swab-source-8180/inputs/linux/include/uapi/asm-generic/bitsperlong.h": {
        "bytes": 1107,
        "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
        "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
      },
      "validation/linux-swab-source-8180/inputs/linux/include/uapi/asm-generic/int-ll64.h": {
        "bytes": 879,
        "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
        "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
      },
      "validation/linux-swab-source-8180/inputs/linux/include/uapi/linux/stddef.h": {
        "bytes": 2336,
        "sha256": "3703ea363b0f4d3b75a3a1f59b7daaa0b81f2e18cc459fedd6b1df331e8662b8",
        "git_blob": "111b097ec00b0a3b53b1f2b3de6ef432042dc107"
      },
      "validation/linux-swab-source-8180/inputs/linux/include/uapi/linux/swab.h": {
        "bytes": 7010,
        "sha256": "ff86981a34dd0092b9ac98549e133f725eef9e6021e0ddf98759e7fe2575207a",
        "git_blob": "01717181339eb0fb5128668ca13f38205c03fa28"
      },
      "validation/linux-swab-source-8180/inputs/linux/include/uapi/linux/types.h": {
        "bytes": 2035,
        "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
        "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
      },
      "validation/linux-swab-source-8180/smt/counterexamples.smt2": {
        "bytes": 3757,
        "sha256": "cb40f11713ae66dee1ba3820445fd1619c0bc15772ac041ec682885ca228bac7",
        "git_blob": "d21a37902f8a39354c6d6210ace805392d57b1d1"
      },
      "validation/linux-swab-source-8180/source-text-observations.json": {
        "bytes": 10568,
        "sha256": "3bafeba10a0a61a86b14157634960dde78d7d4ca9574f974026e7dee6882ba75",
        "git_blob": "baf196dc961dcefdc2db7738756762e47a0ee619"
      },
      "validation/linux-swab-source-8180/validation-plan.json": {
        "bytes": 5704,
        "sha256": "e84ce5ddd402dbdaa8d5997bb5bfc07dccf6d7748aed96201dc64a8cb87f2402",
        "git_blob": "3fdf2038910c94c1ce5e04df57f06e696c86516a"
      }
    }
  }
}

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
    manifest = {"schema": "heptakernel.linux-sw-hweight-integrated-original-archive.v1",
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
        "schema": "heptakernel.hweight-measured-system-whole-file-inventory.v1",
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


def verify_restored(run, saved):
    root = run / "toolchains"
    raw = read(root / "report.json")
    receipt, files = exact_json(raw), inventory(root)
    need(receipt["schema"] == "heptakernel.linux-vm-commit-policy-original-views-restore.v1"
         and receipt["status"] == "PASS" and receipt["all_262_tar_members_byte_bound"] is True
         and receipt["all_698_logical_identities_byte_bound"] is True
         and receipt["selected_restored_file_count"] == 44
         and receipt["original_toolchain_file_counts"] == {"ordinary": 43}
         and receipt["all_restored_files_mode_0600"] is True
         and receipt["all_inputs_reread"] is True and receipt["all_saved_input_copies_reread"] is True,
         "complete original bytes-only restoration")
    need(receipt["scope"] == {"compiler_calls": 0, "linker_calls": 0, "native_entries": 0,
         "library_loads": 0, "source_model_entries": 0, "guest_runs": 0, "restored_files_executed": 0},
         "restoration has no executable phase")
    old = exact_json(saved[TOOL_MANIFEST])
    need(receipt["archive"] == old["archive"]
         and receipt["archive_manifest"] == FIXED_INPUTS[TOOL_MANIFEST]
         and receipt["historical_compile_report"] == FIXED_INPUTS[TOOL_REPORT],
         "unchanged b74 archive and old original-compilation receipt")
    need(len(files) == 49 and receipt["artifacts"] ==
         {name: row for name, row in files.items() if name != "report.json"}
         and len(receipt["restored"]) == 44 and all(row["mode"] == 0o600 for row in files.values()),
         "all 49 original restoration files are complete non-executable data")
    originals = {"restore.py": saved[RESTORER], "archive-manifest.json": saved[TOOL_MANIFEST],
                 "original-compile-report.json": saved[TOOL_REPORT]}
    for name, expected in originals.items():
        need(read(root / "inputs" / name) == expected, "same complete original custody copy")
    need(set(receipt["saved_input_copies"]) == {
        "restore.py", "archive-manifest.json", "original-compile-report.json", "custody.json"},
        "four original retained custody copies")
    for name, wanted in receipt["saved_input_copies"].items():
        need(identity(read(root / "inputs" / name)) == exact_id(wanted),
             "original saved custody bytes")
    for name, wanted in receipt["restored"].items():
        need(exact_id(files[name]) == exact_id(wanted), "all selected original members bound")
    prior_raw = read(root / "original-views-report.json")
    need(identity(prior_raw) == {
        "bytes": 109944, "git_blob": "d14416ff0c043df0a1601db5f5aefe31740ab074",
        "sha256": "98b8062e34f950e832d4a70c9a0dbed9cf3afd4b88162957221f89e2a2a5c494"},
        "exact historical original views qualification")
    prior = exact_json(prior_raw)
    need(prior["status"] == "PASS" and prior["native_compilations"] == 2
         and len(prior["compiler_inputs"]) == 43, "old actual views receipt scope")
    expected = {"ordinary/" + name: {**exact_id(row), "mode": 0o600}
                for name, row in prior["compiler_inputs"].items()}
    need({name: row for name, row in files.items() if name.startswith("ordinary/")} == expected,
         "exact original 43-file views directory without extras")
    for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        need(files["ordinary/" + name]["bytes"] == 810457
             and files["ordinary/" + name]["sha256"] == VIEWS_SHA,
             "four retained original58c images; all remain mode0600")
    summary = exact_json(read(run / "streams" / "restore.stdout"))
    need(summary == {"status": "PASS", "restored_files": 44,
                     "compiler_calls": 0, "restored_files_executed": 0},
         "original restoration stdout belongs to the fixed positive receipt")
    return raw, files

def configure_module(module):
    global MODULE, CONFIG, FIXED_INPUTS, ACTUAL_BINDING, OUTPUT_NAME, EXPORTS
    global SOURCE_PATH, ABI_PATH, RELATION_PATH, PROOF_PATH, SMT_PATH, METADATA_HEX_PATH
    global SOURCE_MANIFEST, SOURCE_REVIEW, OBSERVER_REVIEW, BOUND_REVIEW
    global UNBOUND_OBSERVER, BOUND_OBSERVER, QUALIFICATIONS, COMPILE_CATALOG
    global SOURCE_COUNT, RAW_FILE_COUNT, PHYSICAL_FILE_COUNT, GROUP_COUNTS
    need(module in MODULES and os.environ.get("MATH_MODULE") == module,
         "one exact fixed matrix module and matching workflow value")
    MODULE, CONFIG = module, MODULES[module]
    need(not set(COMMON_INPUTS) & set(CONFIG["fixed_inputs"]), "disjoint common and component source tables")
    FIXED_INPUTS = {**COMMON_INPUTS, **CONFIG["fixed_inputs"]}
    ACTUAL_BINDING = CONFIG["binding"]
    paths = CONFIG["paths"]
    SOURCE_PATH, ABI_PATH = paths["SOURCE_PATH"], paths["ABI_PATH"]
    RELATION_PATH, PROOF_PATH = paths["RELATION_PATH"], paths["PROOF_PATH"]
    SMT_PATH, METADATA_HEX_PATH = paths["SMT_PATH"], paths["METADATA_HEX_PATH"]
    SOURCE_MANIFEST, SOURCE_REVIEW = paths["SOURCE_MANIFEST"], paths["SOURCE_REVIEW"]
    OBSERVER_REVIEW, BOUND_REVIEW = paths["OBSERVER_REVIEW"], paths["BOUND_REVIEW"]
    UNBOUND_OBSERVER, BOUND_OBSERVER = paths["UNBOUND_OBSERVER"], paths["BOUND_OBSERVER"]
    QUALIFICATIONS, COMPILE_CATALOG = paths["QUALIFICATIONS"], paths["COMPILE_CATALOG"]
    SOURCE_COUNT, RAW_FILE_COUNT = CONFIG["source_count"], CONFIG["raw_file_count"]
    PHYSICAL_FILE_COUNT, GROUP_COUNTS = CONFIG["physical_file_count"], CONFIG["group_counts"]
    OUTPUT_NAME = "heptakernel-swab-integrated-" + module
    EXPORTS = tuple(CONFIG["export_names"])


def source_inputs():
    need(isinstance(ACTUAL_BINDING, dict)
         and all(isinstance(value, dict) for value in FIXED_INPUTS.values()),
         "PENDING: all actual independent source/native/observer binding identities required")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "Python -I -S -B required")
    need(os.environ.get("EXECUTION_GATE") == GATE
         and os.environ.get("DECLARED_CONTAINER") == CONTAINER
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "exact reviewed development-branch push")
    saved = {}
    for name, expected in FIXED_INPUTS.items():
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == expected, "complete fixed input: " + name)
        saved[name] = raw
    for name, variable in ((ENTRY, "EXPECTED_ENTRY_GIT_BLOB"),
                           (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, name))
        need(re.fullmatch(r"[0-9a-f]{40}", os.environ.get(variable, "")) is not None
             and identity(raw)["git_blob"] == os.environ[variable],
             "own exact current checkout blob: " + name)
        saved[name] = raw
    need(len(saved) == SOURCE_COUNT == len(FIXED_INPUTS) + 2,
         "all fixed inputs and two current HEAD sources")
    contract = exact_json(saved[CONTRACT])
    need(contract["schema"] == "heptakernel.linux-swab-integrated-validation-contract.v1"
         and contract["status"] == "SOURCE_ONLY_NOT_EXECUTED"
         and contract["container"] == CONTAINER and contract["package_versions"] == PACKAGE_VERSIONS
         and contract["original_HIA_compile"]["calls"] == 2
         and contract["original_HIA_compile"]["per_call_seconds"] == 120
         and contract["bounds"]["complete_output_and_external_setup_bytes_max"] == MAX_ARCHIVE_BYTES
         and contract["bounds"]["archive_regular_files_per_layer_max"] == MAX_ARCHIVE_FILES
         and contract["body_matrix"]["workflow_matrix"] == ["swab"]
         and contract["body_matrix"]["fail_fast"] is False
         and contract["body_matrix"]["max_parallel"] == 1
         and contract["native_validation"] == {"path": NATIVE_PLAN, **FIXED_INPUTS[NATIVE_PLAN]},
         "unchanged explicit environment method and limits with one SWAB job")
    original_sources = {"source": SOURCE_PATH, "abi": ABI_PATH, "source_relation": RELATION_PATH,
                        "proof": PROOF_PATH, "SMT_source": SMT_PATH,
                        "expected_metadata_hex": METADATA_HEX_PATH,
                        "source_manifest": SOURCE_MANIFEST}
    component = contract["modules"][MODULE]
    need(component["kind"] == CONFIG["kind"] and component["observer_path"] == BOUND_OBSERVER
         and component["native_source_paths"] == CONFIG["native_source_paths"]
         and component["translation_units"] == len(CONFIG["native_units"])
         and component["planned_regular_cases"] == CONFIG["regular_native_cases"]
         and component["original_SMT_queries"] == CONFIG["SMT_query_count"]
         and component["expected_UNSAT"] == CONFIG["SMT_UNSAT"]
         and component["expected_negative_SAT"] == CONFIG["SMT_SAT"],
         "fixed component method, original suite and finite native recipe")
    source_review = exact_json(saved[SOURCE_REVIEW])
    observer_review = exact_json(saved[OBSERVER_REVIEW])
    bound_review = exact_json(saved[BOUND_REVIEW])
    native_peer = exact_json(saved[NATIVE_REVIEW])
    need(source_review["schema"] == CONFIG["source_review_schema"]
         and observer_review["schema"] == CONFIG["observer_review_schema"]
         and bound_review["schema"] == CONFIG["bound_review_schema"]
         and native_peer["schema"] == "heptakernel.linux-swab-native-independent-source-review.v1"
         and all(row["status"] == "STATIC_SOURCE_REVIEW_PASS" and row["blocking_findings"] == []
                 for row in (source_review,observer_review,bound_review,native_peer)),
         "genuine independently written source, observer, literal-binding and native reviews")
    for field, path in original_sources.items():
        expected = {"path": path, **FIXED_INPUTS[path]}
        need(source_review[field]["path"] == path
             and exact_id(source_review[field]) == FIXED_INPUTS[path]
             and component["original_sources"][field] == expected,
             "exact reviewed original source: " + field)
    need(exact_id(observer_review["source"]) == FIXED_INPUTS[UNBOUND_OBSERVER]
         and exact_id(observer_review["catalog"]) == FIXED_INPUTS[COMPILE_CATALOG]
         and exact_id(bound_review["source"]) == FIXED_INPUTS[BOUND_OBSERVER]
         and exact_id(bound_review["qualifications"]) == FIXED_INPUTS[QUALIFICATIONS],
         "actual original observer and separately reviewed complete literal binding")
    roles = {"bound_observer": BOUND_OBSERVER, "qualifications": QUALIFICATIONS,
             "source_review": SOURCE_REVIEW, "observer_review": OBSERVER_REVIEW,
             "bound_review": BOUND_REVIEW, "native_review": NATIVE_REVIEW}
    need(set(ACTUAL_BINDING) == set(roles), "six exact static qualification roles")
    for role, path in roles.items():
        need(ACTUAL_BINDING[role]["path"] == path
             and exact_id(ACTUAL_BINDING[role]) == identity(saved[path]),
             "exact frozen source-review binding: " + role)
    qualifier = exact_json(saved[QUALIFICATIONS])
    need(qualifier["schema"] == "heptakernel.linux-swab-compile-prerequisites.v1"
         and qualifier["status"] == "INDEPENDENT_SOURCE_REVIEW_FROZEN"
         and qualifier["independent_source_review"]["path"] == SOURCE_REVIEW
         and qualifier["independent_source_review"]["identity"] == identity(saved[SOURCE_REVIEW]),
         "actual source qualification, not an execution receipt")
    before = b"PREREQUISITES_SHA = None"
    after = ("PREREQUISITES_SHA = '" + identity(saved[QUALIFICATIONS])["sha256"] + "'").encode("ascii")
    need(saved[UNBOUND_OBSERVER].count(before) == 1 and saved[BOUND_OBSERVER].count(after) == 1
         and saved[BOUND_OBSERVER].replace(after,before,1) == saved[UNBOUND_OBSERVER],
         "whole one-literal observer inverse; all functions unchanged")
    catalog = exact_json(saved[COMPILE_CATALOG])
    need(catalog["schema"] == "heptakernel.linux-swab-original-compile-inputs.v1"
         and catalog["fixed_file_count"] == len(catalog["fixed_files"]) == 35
         and all(FIXED_INPUTS[row["path"]] == exact_id(row) for row in catalog["fixed_files"]),
         "entire independently reviewed original component source closure")
    native_plan = exact_json(saved[NATIVE_PLAN])
    need(native_plan["schema"] == "heptakernel.linux-swab-native-validation.v1"
         and native_plan["status"] == "SOURCE_ONLY_NOT_EXECUTED"
         and native_plan["finite_recipe"]["regular_total"] == 3552
         and native_plan["finite_recipe"]["total_HIA_calls"] == 3556
         and native_plan["finite_recipe"]["total_original_C_calls"] == 17780
         and native_plan["reference_routes"] == ["constant","generic","builtin","split","arch"]
         and native_plan["SMT_query_count"] == 11 and native_plan["SMT_positive"] == 7
         and native_plan["SMT_negative"] == 4, "complete finite native and original SMT method")
    for field, path in {"harness": NATIVE_PREFIX+"harness.c", "numeric_reader": NUMERIC_READER,
                        "plan": NATIVE_PLAN, "source_relation": NATIVE_RELATION,
                        "source_manifest": NATIVE_MANIFEST}.items():
        need(native_peer[field]["path"] == path and exact_id(native_peer[field]) == FIXED_INPUTS[path],
             "whole native source peer identity: " + field)
    declared_native = {row["path"]: exact_id(row) for row in
        [native_plan["harness"],*native_plan["reference_adapters"],
         *native_plan["originals"],*native_plan["shims"]]}
    actual_native = {path for path in saved if path.startswith(NATIVE_PREFIX)}
    need(len(actual_native) == 14 and actual_native == set(CONFIG["native_source_paths"])
         and actual_native == set(declared_native)
         and all(FIXED_INPUTS[path] == declared_native[path] for path in actual_native),
         "all fourteen exact original C, header, shim and harness inputs")
    for original_copy, source_copy in CONFIG["original_C_pairs"]:
        need(saved[original_copy] == saved[source_copy], "full original Linux reference preserved")
    need(native_plan["future_GCC"]["flags"] == C_FLAGS
         and native_plan["budgets"]["native_stdout_bytes"] == 1024*1024
         and native_plan["budgets"]["static_full_native_stdout_upper_bound"] <= 1024*1024
         and max(GROUP_COUNTS.values()) <= MAX_ARCHIVE_FILES
         and RAW_FILE_COUNT == sum(GROUP_COUNTS.values()) + 2
         and PHYSICAL_FILE_COUNT == RAW_FILE_COUNT + 20,
         "all unchanged process/data budgets and complete exact layout")
    return saved



def load_numeric_results(saved):
    raw = saved[NUMERIC_READER]
    need(identity(raw) == FIXED_INPUTS[NUMERIC_READER], "frozen output-data reader")
    namespace = {"__name__": "frozen_hweight_output_data_reader"}
    exec(compile(raw, "<frozen-hweight-output-data-reader>", "exec"), namespace)
    # This fixed module parses only solver/native result data. It contains no
    # HIA/C parser, process launcher, source interpreter or top-level campaign.
    return namespace


def metadata_observations(run, state, measured):
    results = {}
    for label, key, option, pattern in (
        ("z3-version", "z3", "-version", r"\bZ3 version 4\.13\.3\b"),
        ("gcc-version", "gcc", "--version", r"\b14\.2\.0\b"),
        ("gcc-target", "gcc", "-dumpmachine", None)):
        out, err, record = run_command(label, [TOOLS[key], option], ROOT,
            2 * 1024 * 1024 * 1024, 10, measured["selected_tools"][key], run, state)
        need(err == b"", "metadata stderr must be empty")
        text = out.decode("utf-8")
        need((pattern is not None and re.search(pattern, text) is not None)
             or (pattern is None and re.fullmatch(r"x86_64-(?:(?:pc|unknown)-)?linux-gnu\n", text)),
             "fixed measured tool version or LP64 target")
        results[label] = {"text": text, "stdout": identity(out), "stderr": identity(err),
                          "command": record["command"], "exit_code": record["exit_code"]}
    return results


def verify_objects(run, saved, restored_raw, restored_files):
    root = run / "objects"
    raw = read(root / "report.json")
    result, files = exact_json(raw), inventory(root)
    need(result["schema"] == "heptakernel.linux-" + CONFIG["name"] + "-original-objects.v1"
         and result["status"] == "PASS" and result["actual_original_compiler_calls"] == 2
         and result["original_toolchain_files_reread"] == 43
         and result["all_inputs_reread"] is True and result["all_saved_input_copies_reread"] is True
         and result["original_command_streams_reread_unchanged"] is True,
         "two actual original compiler calls and complete original readbacks")
    need(result["scope"] == {"linker_calls": 0, "bootstrap_calls": 0, "VM_compiler_calls": 0,
         "SMT_solver_calls": 0, "native_prelink_entries": 0, "subject_entries": 0,
         "provider_entries": 0, "library_loads": 0, "guest_executions": 0,
         "source_model_entries": 0, "runtime_activation": False,
         "native_C_ABI_qualified": False, "candidate_stack_bounds_measured": False,
         "full_linux_acceptance": "HOLD"}, "original observer-only scope is not rewritten")
    need(set(result["profiles"]) == {"ordinary"}, "only original ordinary profile")
    profile = result["profiles"]["ordinary"]
    signatures = CONFIG["expected_signatures"]
    need(profile["source"] == FIXED_INPUTS[SOURCE_PATH]
         and profile["source_abi"] == FIXED_INPUTS[ABI_PATH]
         and profile["expected_signatures"] == signatures
         and profile["source_argument_words_by_export"] == {name: CONFIG["argument_words"] for name in EXPORTS}
         and profile["unchanged_original_profile_and_allowlist"] is True
         and profile["source_or_compiler_rewritten"] is False and profile["VM_compiler_used"] is False
         and profile["source_calls"] == profile["external_relocations"] == 0
         and profile["original_wrapper_internal_calls"] == 2
         and profile["complete_outputs_identical"] is True
         and profile["ordinary_metadata_complete_readback"] is True,
         "two exact scalar exports and unchanged original generic metadata gate")
    binary = read(root / "ordinary/inputs/original-compiler")
    need(len(binary) == 810457 and identity(binary)["sha256"] == VIEWS_SHA
         and identity(binary) == profile["original_compiler"]
         and binary == read(run / "toolchains/ordinary/compiler-rebuilt-2"),
         "exact retained original compiler bytes")
    obj = read(root / "ordinary/original.o")
    need(identity(obj) == profile["object"] and len(result["commands"]) == 2,
         "whole original object and exact two invocations")
    for number, command in enumerate(result["commands"], 1):
        label = "ordinary-compile-" + str(number)
        need(command["label"] == label
             and command["argv"] == [str(root / "ordinary/inputs/original-compiler")]
             and command["cwd"] == str(root / "ordinary")
             and command["environment"] == {"PATH": "", "LC_ALL": "C"}
             and command["stdin"] == FIXED_INPUTS[SOURCE_PATH] and command["timeout_seconds"] == 120
             and command["started"] is True and command["exit_code"] == 0,
             "each original compiler command remains exactly bound")
        need(read(root / "ordinary" / (label + ".stdout")) == obj
             and read(root / "ordinary" / (label + ".stderr")) == b"", "whole equal outputs and empty stderr")
        for stream in ("stdout", "stderr"):
            need(identity(read(root / "ordinary" / (label + "." + stream))) == command[stream],
                 "full original stream identity")
    layout = profile["canonical_layout"]
    metadata = bytes.fromhex(saved[METADATA_HEX_PATH].decode("ascii").strip())
    need(len(metadata) == 672 and identity(metadata) == layout["metadata"]
         and layout["complete_canonical_layout_checked"] is True
         and layout["complete_metadata_checked"] is True
         and len(layout["export_spans"]) == 2
         and {row["name"] for row in layout["export_spans"]} == set(EXPORTS)
         and len(obj) >= 1184 and obj[-1184:-512] == metadata
         and int.from_bytes(obj[40:48], "little") == len(obj) - 512,
         "original canonical ELF receipt and all672 actual metadata bytes")
    text_size = exact_id(layout["text"])["bytes"]
    need(0 < text_size < len(obj) - 64 and identity(obj[64:64 + text_size]) == layout["text"],
         "whole original machine text hash without executing the object")
    copies = {"inputs/repo/" + row["path"]: saved[row["path"]]
              for row in exact_json(saved[COMPILE_CATALOG])["fixed_files"]}
    copies.update({
        "inputs/observer.py.in": saved[BOUND_OBSERVER],
        "inputs/source-catalog.json": saved[COMPILE_CATALOG],
        "inputs/prerequisites.json": saved[QUALIFICATIONS],
        "inputs/restoration.json": restored_raw,
        "inputs/original-views-report.json": read(run / "toolchains/original-views-report.json"),
        "inputs/independent-source-review.json": saved[SOURCE_REVIEW],
        "ordinary/inputs/source.hepta": saved[SOURCE_PATH],
        "ordinary/inputs/source-abi.json": saved[ABI_PATH],
        "ordinary/inputs/original-compiler": binary})
    expected = {}
    for name, value in copies.items():
        mode = 0o500 if name == "ordinary/inputs/original-compiler" else 0o600
        need(read(root / name) == value, "complete observer copy " + name)
        expected[name] = {**identity(value), "mode": mode}
    need(len(expected) == CONFIG["observer_saved_copies"] and result["saved_input_copies"] == expected,
         "all original input snapshots at their initial identities")
    expected["ordinary/original.o"] = {**identity(obj), "mode": 0o600}
    for command in result["commands"]:
        for stream in ("stdout", "stderr"):
            expected["ordinary/" + command["label"] + "." + stream] = {**command[stream], "mode": 0o600}
    need(len(expected) == CONFIG["observer_output_files"] - 1 and result["artifacts"] == expected,
         "all pre-report object products are the exact initial bytes")
    expected["report.json"] = {**identity(raw), "mode": 0o600}
    need(len(files) == CONFIG["observer_output_files"] and files == expected, "all original component files and modes")
    inputs = {str(run / "inputs" / BOUND_OBSERVER): FIXED_INPUTS[BOUND_OBSERVER],
              str(ROOT / COMPILE_CATALOG): FIXED_INPUTS[COMPILE_CATALOG],
              str(run / "inputs" / QUALIFICATIONS): FIXED_INPUTS[QUALIFICATIONS],
              str(ROOT / SOURCE_REVIEW): FIXED_INPUTS[SOURCE_REVIEW]}
    for row in exact_json(saved[COMPILE_CATALOG])["fixed_files"]:
        inputs[str(ROOT / row["path"])] = exact_id(row)
    for name, row in restored_files.items():
        inputs[str(run / "toolchains" / name)] = exact_id(row)
    need(len(inputs) == CONFIG["observer_inputs"] and result["inputs"] == inputs, "all original observer inputs")
    for path, expected_id in inputs.items():
        need(identity(read(Path(path))) == expected_id, "final entire actual observer input")
    need(profile["original_toolchain_root"] == str(run / "toolchains/ordinary")
         and profile["original_toolchain_files"] ==
             {name[9:]: exact_id(row) for name, row in restored_files.items() if name.startswith("ordinary/")},
         "all43 original compiler input files remain exact")
    summary = exact_json(read(run / "streams/objects.stdout"))
    need(summary == {"status": "PASS", "actual_original_compiler_calls": 2, "object": identity(obj),
                     "metadata": identity(metadata), "linker_calls": 0, "VM_compiler_calls": 0,
                     "native_subject_entries": 0, "source_model_entries": 0},
         "original observer stdout belongs to its preserved raw report")
    need(inventory(root) == files and read(root / "report.json") == raw,
         "whole original outputs unchanged through verification")
    return raw, files, {"original_observer_report": identity(raw), "object": identity(obj),
                        "text": layout["text"], "metadata": identity(metadata),
                        "actual_original_compiler_calls": 2, "whole_outputs_identical": True,
                        "original_toolchain_files": 43, "original_input_paths": CONFIG["observer_inputs"],
                        "original_output_files": CONFIG["observer_output_files"]}


def native_build(run, state, measured, saved):
    root = run / "native"
    sources = {}
    for name, raw in saved.items():
        if name.startswith(NATIVE_PREFIX):
            relative = "src/" + name[len(NATIVE_PREFIX):]
            retain_file(run, "native/" + relative, raw, state["expected"])
            sources[relative] = identity(raw)
    need(len(sources) == CONFIG["native_source_files"],
         "exact selected harness, full original C, adapters and headers")
    products = root / "products"
    products.mkdir(mode=0o700)
    target = products / "swab-abi"
    units = CONFIG["native_units"]
    files = [root / "src/harness.c"]
    files.extend(root / "src/reference" / (name + ".c") for name in units[1:])
    arguments = [TOOLS["gcc"], *C_FLAGS,
                 "-I", str(root / "src/reference/include"),
                 *map(str, files), str(run / "objects/ordinary/original.o"), "-o", str(target)]
    before = identity(read(run / "objects/ordinary/original.o"))
    out, err, record = run_command("native-build", arguments, products,
        2 * 1024 * 1024 * 1024, 120, measured["selected_tools"]["gcc"], run, state)
    need(out == b"" and err != b"", "GCC -v stderr is retained, not rejected as an error")
    need(identity(read(run / "objects/ordinary/original.o")) == before,
         "native link consumes but never rewrites the original HIA object")
    made = {}
    for path in sorted(products.iterdir()):
        need(path.is_file() and not path.is_symlink(), "ordinary complete C build product")
        value = read(path)
        mode = stat.S_IMODE(path.stat().st_mode)
        made[path.name] = {**identity(value), "mode": mode}
        state["expected"][path.relative_to(run).as_posix()] = made[path.name]
    need(target.name in made and made[target.name]["mode"] == 0o700,
         "one private native executable")
    intermediates = {name: row for name, row in made.items() if name != target.name}
    need(len(made) == 3 * len(units) + 1 and len(intermediates) == 3 * len(units)
         and all(row["mode"] == 0o600 for row in intermediates.values())
         and sorted(Path(name).suffix for name in intermediates) ==
             sorted([".i", ".s", ".o"] * len(units)),
         "all original C translation-unit intermediates")
    for unit in units:
        for suffix in (".i", ".s", ".o"):
            matches = [name for name in intermediates if name.endswith(unit + suffix)]
            need(len(matches) == 1, "unique complete original intermediate per translation unit")
    complete = hash_tool_file(target)
    executable = {"requested_path": str(target), "canonical_path": str(target), **complete}
    return executable, {"command": record, "C_source_inputs": sources,
                        "original_HIA_object": before, "products": made,
                        "native_build_driver_processes": 1,
                        "native_translation_units": len(units),
                        "internal_compiler_assembler_linker_processes_counted_as_original58c": False}


def run_inventory(run):
    limits = GROUP_COUNTS
    need(run.is_dir() and not run.is_symlink(), "regular raw result root")
    need({p.name for p in run.iterdir()} <= set(limits) | {"scratch", "invocations.jsonl", "report.json"},
         "only fixed raw groups, private scratch and two original root receipts")
    result, total = {}, 0
    for name, maximum in limits.items():
        root = run / name
        if not root.exists():
            continue
        rows = inventory(root)
        need(len(rows) <= maximum, "unchanged per-layer96 and precise group count: " + name)
        for relative, row in rows.items():
            result[name + "/" + relative] = row
            total += row["bytes"]
    scratch = run / "scratch"
    need(scratch.is_dir() and not scratch.is_symlink() and not list(scratch.iterdir()),
         "no unexplained residual scratch artifacts")
    for name in ("invocations.jsonl", "report.json"):
        path = run / name
        if path.exists():
            raw = read(path)
            result[name] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
            total += len(raw)
    need(len(result) <= RAW_FILE_COUNT and total <= MAX_ARCHIVE_BYTES,
         "fixed aggregate original payload count and128MiB limit")
    return result


def complete_output(output, expected, setup_raw):
    observed, directories = set(), {"run", "run/scratch", "run/native", "run/native/products", "packet"}
    for name in expected:
        checked_name(name)
        directories.update(parent.as_posix() for parent in PurePosixPath(name).parents
                           if parent.as_posix() != ".")
    need(len(expected) <= PHYSICAL_FILE_COUNT, "precise complete physical file count")
    for path in sorted(output.rglob("*")):
        name = path.relative_to(output).as_posix()
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)),
             "ordinary complete physical files/directories only")
        if stat.S_ISDIR(info.st_mode):
            need(name in directories, "no unexplained directory in complete physical output")
        else:
            need(name in expected and name not in observed, "precise physical file set")
            raw = read(path)
            need(identity(raw) == exact_id(expected[name])
                 and stat.S_IMODE(info.st_mode) == expected[name]["mode"],
                 "complete original physical bytes/mode equal their initial baseline")
            observed.add(name)
    need(observed == set(expected), "no missing physical evidence")
    payload = sum(row["bytes"] for row in expected.values())
    extra = sum(len(raw) for raw in setup_raw.values())
    need(payload + extra <= MAX_ARCHIVE_BYTES,
         "one global128MiB cap includes every raw file, nested archive, outer archive and external setup")
    return {"physical_files": len(expected), "physical_bytes": payload,
            "external_original_setup_bytes": extra, "global_charged_bytes": payload + extra,
            "global_cap_bytes": MAX_ARCHIVE_BYTES, "per_layer_regular_file_cap": MAX_ARCHIVE_FILES,
            "OS_raw_binaries_copied_into_evidence": 0}


def source_reread(saved, run, setup, setup_raw):
    for name, raw in saved.items():
        need(read(safe_path(ROOT, name)) == raw
             and read(safe_path(run / "inputs", name)) == raw,
             "all immutable sources and complete saved source snapshots remain exact")
    need(read_setup(setup) == setup_raw, "seven original external setup files remain exact")


def main():
    global ROOT, DEADLINE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True, choices=tuple(MODULES))
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    configure_module(args.module)
    DEADLINE = time.monotonic() + COLLECTOR_SECONDS
    os.umask(0o077)
    ROOT = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    output = args.output.absolute()
    need(output == temp / OUTPUT_NAME and not output.exists() and not output.is_symlink(),
         "one exact fresh private result directory")
    need(not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "all result directories separate from immutable checkout")
    # Every qualification and source byte gate is before output, dynamic utility
    # loading, restoration, any measured process and any original compiler.
    saved = source_inputs()
    setup = temp / SETUP_NAME
    setup_raw = read_setup(setup)
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    for name in ("streams", "scratch"):
        (run / name).mkdir(mode=0o700)
    labels = ["z3-version", "gcc-version", "gcc-target", "SMT", "restore",
              "objects", "native-build", "native-ABI"]
    state = {"commands": [], "expected": {}, "ledger_raw": b"", "ledger_rows": 0,
             "ordered_labels": labels}
    prepared_raw = None
    try:
        for name, raw in saved.items():
            retain_file(run, "inputs/" + name, raw, state["expected"])
        for name, raw in setup_raw.items():
            retain_file(run, "setup/" + name, raw, state["expected"])
        save(run / "invocations.jsonl", b"")
        reader = load_numeric_results(saved)
        before, dpkg = scan_environment()
        before_raw = serialized(before)
        retain_file(run, "environment/before.json", before_raw, state["expected"])
        retain_file(run, "environment/dpkg-status.raw", dpkg, state["expected"])
        metadata = metadata_observations(run, state, before)
        need(len(state["commands"]) == 3 and state["ledger_rows"] == 6,
             "all exact metadata processes precede solver/compiler/native bodies")
        measured = {"schema": "heptakernel.linux-swab-measured-toolchain.v1",
            "status": "MEASURED_BEFORE_TEST_BODIES", "module": MODULE,
            "method_contract": FIXED_INPUTS[CONTRACT],
            "whole_environment_before": identity(before_raw), "original_dpkg_status": identity(dpkg),
            "selected_tools": before["selected_tools"], "all_installed_packages": before["all_installed_packages"],
            "metadata_commands": metadata, "explicit_C_flags": list(C_FLAGS),
            "solver_argv": [TOOLS["z3"], "-smt2", str(run / "inputs" / SMT_PATH)],
            "OS_raw_binaries_archived": False, "actual_dynamic_loader_selection_proven": False,
            "historical_original58c_qualification_modified": False}
        measured_raw = serialized(measured)
        retain_file(run, "environment/measured-toolchain.json", measured_raw, state["expected"])
        out, err, solver_command = run_command("SMT",
            [TOOLS["z3"], "-smt2", str(run / "inputs" / SMT_PATH)], ROOT,
            1024 * 1024 * 1024, 600, before["selected_tools"]["z3"], run, state)
        solver_results = reader["verify_smt_stdout"](out, err, MODULE)
        solver_raw = serialized(solver_results)
        retain_file(run, "observations/SMT-results.json", solver_raw, state["expected"])
        # Exactly the existing bytes-only restorer and reviewed literal-bound
        # observer are invoked; their original code is never patched at runtime.
        py = before["selected_tools"]["python"]
        out, err, restore_command = run_command("restore",
            [sys.executable, "-I", "-S", "-B", str(run / "inputs" / RESTORER),
             "--repo", str(ROOT), "--output", str(run / "toolchains")],
            ROOT, 2 * 1024 * 1024 * 1024, 600, py, run, state)
        need(err == b"", "original restore stderr empty")
        restored_raw, restored_files = verify_restored(run, saved)
        for name, row in restored_files.items():
            state["expected"]["toolchains/" + name] = row
        out, err, observer_command = run_command("objects",
            [sys.executable, "-I", "-S", "-B", str(run / "inputs" / BOUND_OBSERVER),
             "--repo", str(ROOT), "--restored", str(run / "toolchains"),
             "--prerequisites", str(run / "inputs" / QUALIFICATIONS),
             "--output", str(run / "objects")],
            ROOT, 2 * 1024 * 1024 * 1024, 600, py, run, state)
        need(err == b"", "original observer stderr empty")
        observer_raw, object_files, original_compile = verify_objects(run, saved, restored_raw, restored_files)
        for name, row in object_files.items():
            state["expected"]["objects/" + name] = row
        executable, build = native_build(run, state, before, saved)
        out, err, native_command = run_command("native-ABI",
            [executable["requested_path"]], run / "native/products",
            256 * 1024 * 1024, 120, executable, run, state)
        native_results = reader["verify_native_stdout"](out, err, MODULE)
        native_raw = serialized(native_results)
        retain_file(run, "observations/native-results.json", native_raw, state["expected"])
        need(len(state["commands"]) == 8 and state["ledger_rows"] == 16
             and all(row["spawn_attempts"] == 1 and row["process_starts"] == 1
                     and row["exit_code"] == 0 for row in state["commands"]),
             "eight exact direct processes, no retries; two nested original58c calls recorded separately")
        after, final_dpkg = scan_environment()
        need(after == before and final_dpkg == dpkg,
             "full installed tool/loader/header/package environment stable before and after")
        after_raw = serialized(after)
        retain_file(run, "environment/after.json", after_raw, state["expected"])
        source_reread(saved, run, setup, setup_raw)
        state["expected"]["invocations.jsonl"] = {**identity(state["ledger_raw"]), "mode": 0o600}
        need(len(state["expected"]) == RAW_FILE_COUNT - 1
             and run_inventory(run) == state["expected"],
             "all pre-report original files equal their first complete identity and mode")
        pre_budget = complete_output(output,
            {"run/" + name: row for name, row in state["expected"].items()}, setup_raw)
        report = {"schema": "heptakernel.linux-swab-integrated-validation-ci.v1",
            "status": "ORIGINAL_COMPILE_SMT_NATIVE_RESULTS_PREPARED", "module": MODULE,
            "repository": os.environ["GITHUB_REPOSITORY"], "source_commit": os.environ["GITHUB_SHA"],
            "source_ref": os.environ["GITHUB_REF"], "CI_run_id": os.environ.get("GITHUB_RUN_ID"),
            "CI_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "method_contract": FIXED_INPUTS[CONTRACT], "source_review_binding": ACTUAL_BINDING,
            "native_source_review": FIXED_INPUTS[NATIVE_REVIEW],
            "source_inputs": {name: identity(raw) for name, raw in saved.items()},
            "source_count": SOURCE_COUNT, "original_restoration_report": identity(restored_raw),
            "original_compile": original_compile,
            "SMT_result": {"receipt": identity(solver_raw), "original_stdout": solver_results["stdout"],
                           "original_stderr": solver_results["stderr"], "unsat": CONFIG["SMT_UNSAT"],
                           "negative_controls_sat": CONFIG["SMT_SAT"],
                           "original_query_count": CONFIG["SMT_query_count"],
                           "all_original_local_queries_accepted": True,
                           "scope": "unchanged full-domain byte-permutation bitvector counterexample queries and negative controls; native compiler correctness remains a finite ABI observation",
                           "universal_native_compiler_correctness_proven": False},
            "native_C_build": build,
            "native_C_ABI": {"receipt": identity(native_raw),
                "original_stdout": native_results["stdout"], "original_stderr": native_results["stderr"],
                "original_receipt": native_results["original_receipt"],
                "scope": "finite actual LP64 external C calls to the original58c HIA object",
                "ILP32_native_ABI_qualified": False, "universal_native_compiler_correctness_proven": False},
            "whole_environment_before": identity(before_raw), "whole_environment_after": identity(after_raw),
            "measured_toolchain": identity(measured_raw), "all_before_after_environment_bytes_equal": True,
            "OS_dependencies_observed_not_binary_archived": True,
            "dynamic_loader_selection_proven": False,
            "invocations": state["commands"], "invocation_ledger": identity(state["ledger_raw"]),
            "invocation_ledger_rows": state["ledger_rows"], "direct_processes": 8,
            "original58c_compiler_processes": 2,
            "GCC_build_driver_processes": 1, "GCC_internal_C_assembler_linker_process_count": None,
            "native_executable_processes": 1,
            "original_artifacts_excluding_parent": dict(state["expected"]),
            "original_raw_files_including_parent": RAW_FILE_COUNT,
            "pre_report_physical_budget": pre_budget,
            "archive_and_log_export": "NOT_YET_OBSERVED_AT_THIS_ORIGINAL_REPORT_WRITE",
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "HIA_source_model_entries": 0, "original_HIA_compiler_or_profile_changed": False,
            "old_composed_graph_effect_allowlist_changed": False,
            "kernel_provider_guest_or_active_boot_entries": 0, "runtime_replacement_qualified": False}
        prepared_raw = serialized(report)
        retain_file(run, "report.json", prepared_raw, state["expected"])
        need(run_inventory(run) == state["expected"], "complete original component file baseline")
        packet = output / "packet"
        packet.mkdir(mode=0o700)
        packet_expected = {}
        for name, count in GROUP_COUNTS.items():
            group_before = {path[len(name) + 1:]: row for path, row in state["expected"].items()
                            if path.startswith(name + "/")}
            need(len(group_before) == count and inventory(run / name) == group_before,
                 "exact original group baseline before archival: " + name)
            destination = packet / name
            destination.mkdir(mode=0o700)
            packed, manifest, manifest_raw = archive(run / name, destination)
            need(manifest["members"] == group_before and inventory(run / name) == group_before,
                 "complete group bytes/modes after archival")
            packet_expected[name + "/evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
            packet_expected[name + "/archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
        for name, value in (("invocations.jsonl", state["ledger_raw"]), ("report.json", prepared_raw)):
            save(packet / name, value)
            packet_expected[name] = {**identity(value), "mode": 0o600}
        need(len(packet_expected) == 18 and inventory(packet) == packet_expected,
             "eight intact nested groups and two original root receipts")
        physical = {"run/" + name: row for name, row in state["expected"].items()}
        physical.update({"packet/" + name: row for name, row in packet_expected.items()})
        complete_output(output, physical, setup_raw)
        packed, outer, outer_raw = archive(packet, output)
        need(outer["members"] == packet_expected and len(outer["members"]) == 18,
             "entire outer archive has18 members under original96 limit")
        physical["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
        physical["archive-manifest.json"] = {**identity(outer_raw), "mode": 0o600}
        need(len(physical) == PHYSICAL_FILE_COUNT, "precise original complete physical layout")
        budget = complete_output(output, physical, setup_raw)
        source_reread(saved, run, setup, setup_raw)
        plan = export_plan([("archive-manifest.json", outer_raw), ("run/report.json", prepared_raw),
                            ("run/objects/report.json", observer_raw),
                            ("run/observations/SMT-results.json", solver_raw),
                            ("run/streams/native-ABI.stdout", read(run / "streams/native-ABI.stdout"))])
        # All complete small exports are budgeted before the first marker.
        # Every raw file and all eight nested archives remain mandatory artifact data.
        for name, raw, encoded in plan:
            need(read(output / name) == raw, "original named export unchanged")
            publish_original_bytes(name, raw, encoded)
        complete_output(output, physical, setup_raw)
        source_reread(saved, run, setup, setup_raw)
        remaining_time()
        print(json.dumps({"status": "COMPLETE_SWAB_VALIDATION_EXPORT_FINISHED", "module": MODULE,
            "original_parent": identity(prepared_raw), "archive": identity(packed),
            "archive_manifest": identity(outer_raw), "outer_members": 18,
            "raw_original_files": RAW_FILE_COUNT, "direct_processes": 8, "original58c_compiler_calls": 2,
            "SMT_counterexample_queries_UNSAT": CONFIG["SMT_UNSAT"], "negative_controls_SAT": CONFIG["SMT_SAT"],
            "native_C_ABI_status": "NATIVE_ABI_PASS", "complete_artifact_required": True,
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "physical_budget": budget}, sort_keys=True), flush=True)
        return 0
    except BaseException as problem:
        # Verified original child outputs and a PREPARED parent, if written,
        # remain raw observations. A late archive/export failure is never
        # converted into CI or transport success and no process is retried.
        failure = {"schema": "heptakernel.linux-swab-integrated-ci-failure.v1",
            "status": "FAILED", "module": MODULE, "error": {"type": type(problem).__name__, "message": str(problem),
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
            encoded = export_plan([("failure.json", failure_raw)])
            for name, value, text in encoded:
                need(read(output / name) == value, "whole original failure receipt")
                publish_original_bytes(name, value, text)
        except BaseException as secondary:
            try:
                problem.add_note("failure receipt/export: " + repr(secondary))
            except BaseException:
                pass
        raise


if __name__ == "__main__":
    raise SystemExit(main())
