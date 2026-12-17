#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""INACTIVE SOURCE: original58c hweight, fixed SMT and finite native LP64 C ABI.

One measured OS environment; two unchanged original HIA compiler calls; one
solver query suite; one C build driver and one native ABI harness. No HIA model,
provider, guest, bootstrap, composed-graph policy change or kernel activation.
All original bytes and failures remain distinct from official CI/transport status.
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

ENTRY = "tools/check_linux_sw_hweight_integrated_ci.py"
WORKFLOW = ".github/workflows/linux-sw-hweight-integrated.yml"
CONTRACT = "compatibility/linux-sw-hweight-integrated-validation.json"
GATE = "REVIEWED_HWEIGHT_ORIGINAL58C_SMT_NATIVE_ONCE"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
OUTPUT_NAME = "heptakernel-sw-hweight-integrated-validation"
SETUP_NAME = "heptakernel-sw-hweight-integrated-environment"
SOURCE_PATH = "src/linux_sw_hweight.hepta.in"
ABI_PATH = "compatibility/linux-sw-hweight-abi.json"
RELATION_PATH = "compatibility/linux-sw-hweight-source-relation.json"
PROOF_PATH = "docs/linux-sw-hweight-proof.md"
SMT_PATH = "validation/linux-sw-hweight-source-8180/smt/counterexamples.smt2"
SMT_EXECUTION_PATH = "validation/linux-sw-hweight-P64-balanced-source-8180/counterexamples-balanced.smt2.in"
SMT_EQUIVALENCE_PROOF = "validation/linux-sw-hweight-P64-balanced-source-8180/equivalence-proof.md"
SMT_EQUIVALENCE_RELATION = "validation/linux-sw-hweight-P64-balanced-source-8180/source-relation.json"
SMT_EQUIVALENCE_MANIFEST = "validation/linux-sw-hweight-P64-balanced-source-8180/delivery-manifest.json"
SMT_EQUIVALENCE_REVIEW = "validation/linux-sw-hweight-P64-balanced-source-8180/independent-source-review.json"
SMT_ORIGINAL_FAILURE_STDOUT = "validation/linux-sw-hweight-P64-balanced-source-8180/inputs/original-failure/SMT.stdout"
SMT_ORIGINAL_FAILURE_STDERR = "validation/linux-sw-hweight-P64-balanced-source-8180/inputs/original-failure/SMT.stderr"
SMT_EQUIVALENCE_REVIEW_ID = {
  "bytes": 13093,
  "sha256": "9c3bf4f33a3d354302239b7c513816e8e97f4eaaa38b0390e90ed169ad36e764",
  "git_blob": "439ff311e4931327fd0bbaee3fc2352418e5112f"
}
SMT_REVISION_INPUTS = {
  "validation/linux-sw-hweight-P64-balanced-source-8180/counterexamples-balanced.smt2.in": {
    "bytes": 16809,
    "sha256": "f581c37eadabe1146f489630d2765dabddde1e990012f67a8764917690afabec",
    "git_blob": "81a296882e468a3fdf05de7ff3a92bc8eb958243"
  },
  "validation/linux-sw-hweight-P64-balanced-source-8180/equivalence-proof.md": {
    "bytes": 7698,
    "sha256": "eedb7b357d463054a45a241c06f6e88cc01158b965071dba22fdd3eacbb1c2a0",
    "git_blob": "ed340fd53e841359eb6d07aa3326c74df47b904a"
  },
  "validation/linux-sw-hweight-P64-balanced-source-8180/source-relation.json": {
    "bytes": 31501,
    "sha256": "5d780aee292f4e1186c357a2742770e8fca3740e5d11602af13f743678efb74f",
    "git_blob": "c777c44b21485d4e953213f1bcb06d0146b16f5a"
  },
  "validation/linux-sw-hweight-P64-balanced-source-8180/delivery-manifest.json": {
    "bytes": 5336,
    "sha256": "5979874a5ed5ff73bc516bf0ecb742513e6a4651d856485ed4fc0f76b838a833",
    "git_blob": "67e51aea8afda6a0744e2eaebcfcdfcfb3759055"
  },
  "validation/linux-sw-hweight-P64-balanced-source-8180/inputs/original-failure/SMT.stdout": {
    "bytes": 875,
    "sha256": "5c82d9e6f14df77654a7da10d39a8be9c3fe252ff32c41c0caf70388f234f4e1",
    "git_blob": "3e3ea4bf559cfb616a6dbf17a4a75bf1349e9019"
  },
  "validation/linux-sw-hweight-P64-balanced-source-8180/inputs/original-failure/SMT.stderr": {
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  }
}
METADATA_HEX_PATH = "validation/linux-sw-hweight-source-8180/expected-metadata.hex"
SOURCE_MANIFEST = "validation/linux-sw-hweight-source-8180/delivery-manifest.json"
SOURCE_REVIEW = "validation/linux-sw-hweight-source-8180/independent-source-review.json"
OBSERVER_REVIEW = "validation/linux-sw-hweight-compile-source-8180/independent-source-review.json"
BOUND_REVIEW = "validation/linux-sw-hweight-compile-bound-8180/independent-review.json"
UNBOUND_OBSERVER = "tools/check_linux_sw_hweight_objects.py.in"
BOUND_OBSERVER = "tools/check_linux_sw_hweight_objects_bound.py.in"
QUALIFICATIONS = "compatibility/linux-sw-hweight-compile-prerequisites.json"
COMPILE_CATALOG = "compatibility/linux-sw-hweight-compile-inputs.json"
NUMERIC_READER = "tools/check_linux_sw_hweight_numeric_results.py.in"
RESTORER = "tools/restore_linux_vm_commit_policy_views_compiler.py.in"
TOOL_MANIFEST = "validation/brk-mlock-original-compile-8180/archive-manifest.json"
TOOL_REPORT = "validation/brk-mlock-original-compile-8180/original-report.json"
VIEWS_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
EXPORTS = ("__sw_hweight8", "__sw_hweight16", "__sw_hweight32", "__sw_hweight64")
NATIVE_PREFIX = "tests/linux_sw_hweight_native/"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
TOOL_MAX_FILE = 256 * 1024 * 1024
TOOL_MAX_TOTAL = 2 * 1024 * 1024 * 1024
TOOL_MAX_ENTRIES = 32768
TOOL_CHUNK = 1024 * 1024
COLLECTOR_SECONDS = 2400
SOURCE_COUNT = 76
RAW_FILE_COUNT = 223
PHYSICAL_FILE_COUNT = 243
GROUP_COUNTS = {"inputs": 76, "setup": 7, "toolchains": 49, "objects": 42,
                "native": 25, "streams": 16, "environment": 4, "observations": 2}
FILE_MARKER = "HEPTAKERNEL_HWEIGHT_INTEGRATED_FILE_V1"
PART_MARKER = "HEPTAKERNEL_HWEIGHT_INTEGRATED_PART_V1"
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
ACTUAL_BINDING = {
  "bound_observer": {
    "path": "tools/check_linux_sw_hweight_objects_bound.py.in",
    "bytes": 27995,
    "sha256": "a7c52e8589477072ace17df21c242a0fbc0d5b5f1aa3f420b09c5f52a86301b4",
    "git_blob": "83009f348576dac9687911c1238d3130dc2b187f"
  },
  "qualifications": {
    "path": "compatibility/linux-sw-hweight-compile-prerequisites.json",
    "bytes": 2152,
    "sha256": "93e874f142fdd4bf42eb2944282367adc6261854b2a782413f635a65abd3b9b7",
    "git_blob": "b7a9da5a91978124cdae89259ddd9d981cd20a8d"
  },
  "source_review": {
    "path": "validation/linux-sw-hweight-source-8180/independent-source-review.json",
    "bytes": 8925,
    "sha256": "6ef9114f3a0ebe9cc1279d764fd55d0936a5bcd1fc23dcc0c721544d3d3d1dac",
    "git_blob": "fa61cc4ea9960ccb91b1074714bb86471d71bc46"
  },
  "observer_review": {
    "path": "validation/linux-sw-hweight-compile-source-8180/independent-source-review.json",
    "bytes": 5487,
    "sha256": "a621e5ded7c1595a4806f50c4371397b593a0f20c2043e7509f5f9a187e3a1a1",
    "git_blob": "689a8ea7d39b82b3e2e9083fcd7df5798b886810"
  },
  "bound_review": {
    "path": "validation/linux-sw-hweight-compile-bound-8180/independent-review.json",
    "bytes": 13516,
    "sha256": "eaf7fe8c34a0707d071cd898d9c47c8827fbf7179a810d950fd16c8872ef5f8b",
    "git_blob": "49ea6cbd9e8ffb53223cfcc915690a43280f3c9b"
  }
}
FIXED_INPUTS = {
  "compatibility/linux-sw-hweight-abi.json": {
    "bytes": 6696,
    "sha256": "9c0a928e88bf0008124b4197b4f8d532fcba7c2bcb2c9aa4fe034f0d867c1af9",
    "git_blob": "eeaadece8454304b3b973d6d88b026eac39b81c4"
  },
  "compatibility/linux-sw-hweight-compile-inputs.json": {
    "bytes": 8795,
    "sha256": "46e19cd8c2579dbf73dcd463c960dbd42a8b56bed97c58a2a75fad46c3520901",
    "git_blob": "7f6363560b7b45cdb6cdee10267a409793f0f062"
  },
  "compatibility/linux-sw-hweight-compile-prerequisites.json": {
    "bytes": 2152,
    "sha256": "93e874f142fdd4bf42eb2944282367adc6261854b2a782413f635a65abd3b9b7",
    "git_blob": "b7a9da5a91978124cdae89259ddd9d981cd20a8d"
  },
  "compatibility/linux-sw-hweight-integrated-validation.json": {
    "bytes": 10736,
    "sha256": "0f57ad59d3c0c9898f40741f56018adcd02c2179332be82843b30d69e4f96406",
    "git_blob": "8f04e5b30124b4c8c2423a90e11a2948f24293db"
  },
  "compatibility/linux-sw-hweight-source-relation.json": {
    "bytes": 13664,
    "sha256": "51c4314b234aad43de9e1a477e3ef5b587a28df11390e9672252927885e9b953",
    "git_blob": "50be03ce89b6879def38f61e00b43bc5ee9fb683"
  },
  "docs/linux-sw-hweight-proof.md": {
    "bytes": 9953,
    "sha256": "3ecb091f04472d022816768f28856094fcdfd93d7f673a8258e94ffb394c390c",
    "git_blob": "486514a9ebd2fbee3c4a407acd6f5cb71e855818"
  },
  "docs/linux-sw-hweight.md": {
    "bytes": 2196,
    "sha256": "556776847718503c7a135d508f86e207b37f76fabd7d0cd0f468bfcc205317b3",
    "git_blob": "87e25c946eba7ceadcc5291a778a0c6fde25e0af"
  },
  "src/linux_sw_hweight.hepta.in": {
    "bytes": 4691,
    "sha256": "051651e84a067ef546295e07ef6b11ef98ecd778b3b02fa86ce9abff9398f5df",
    "git_blob": "2fc055f0af984da347679e5cfc4051e595670785"
  },
  "tests/linux_sw_hweight_native/harness.c": {
    "bytes": 7947,
    "sha256": "84fe6f1bfbf5bd0b1ea9e00cd87525fbc8a6796c03b7f8778af30208a64abf0b",
    "git_blob": "7360d8271a66067397e3bfb4d1905cdc4d357157"
  },
  "tests/linux_sw_hweight_native/reference/hweight.c": {
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15"
  },
  "tests/linux_sw_hweight_native/reference/include/asm/types.h": {
    "bytes": 163,
    "sha256": "d350bd2b9eb12e6bd4353f3a29aaaf50a4bff7b0623300fff56336d2e0c325d2",
    "git_blob": "9a3e766269d834bb78140742eabc86671d53d1f4"
  },
  "tests/linux_sw_hweight_native/reference/include/linux/bitops.h": {
    "bytes": 206,
    "sha256": "1be8a9dd5f68bf9a30e1fa5a90e14e83f20c1df8518216cdb4ed91585b4773ad",
    "git_blob": "994b2919feb4ca1d9c77ae7c9c95f27d9a3bd70f"
  },
  "tests/linux_sw_hweight_native/reference/include/linux/export.h": {
    "bytes": 149,
    "sha256": "78b059eeb54ec124c780f37aacebb35302f5ab0d085f01c912187e0f2c453f44",
    "git_blob": "1b9c826537cc611a6519561aedced735bd0a52fd"
  },
  "tests/linux_sw_hweight_native/reference/linux_fast32.c": {
    "bytes": 383,
    "sha256": "19ff0c165662535170eefe4a8dc3b789e321fed32e05712395fd8299c58e0876",
    "git_blob": "24251c14f36c357dc7344e8f68e05b0b9c271e44"
  },
  "tests/linux_sw_hweight_native/reference/linux_fast64.c": {
    "bytes": 383,
    "sha256": "4de286a82b21dee704661e2d09d3722abfafb2f01c80952e0cb4865cb2475d7c",
    "git_blob": "872251e5aa3788f1d4f70a0208a06518eca129ad"
  },
  "tests/linux_sw_hweight_native/reference/linux_slow32.c": {
    "bytes": 341,
    "sha256": "1d00002f8335a7b7cd94271dddcb1138a4dcafddd1e585e08d81a95dee73b2e3",
    "git_blob": "c53a7e1f64905826a8042b46362a117b4f3829b5"
  },
  "tests/linux_sw_hweight_native/reference/linux_slow64.c": {
    "bytes": 341,
    "sha256": "98d57e5d266768fcd6fc051d7450a9d7bcefecf551369e8c74a84d27c881ed16",
    "git_blob": "d76237cdeb4c140c816bb2b354d080befe6fb278"
  },
  "tools/check_disk_init_shared_frame_objects.py": {
    "bytes": 24027,
    "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
    "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
  },
  "tools/check_linux_sw_hweight_numeric_results.py.in": {
    "bytes": 7388,
    "sha256": "85126c6c6fac33d4db3c8a50a1d7a0f93f78d3e03b9349dc0f7041d5fec756cd",
    "git_blob": "ed725a92b7a06b2044d7220bea002b8a728953d2"
  },
  "tools/check_linux_sw_hweight_objects_bound.py.in": {
    "bytes": 27995,
    "sha256": "a7c52e8589477072ace17df21c242a0fbc0d5b5f1aa3f420b09c5f52a86301b4",
    "git_blob": "83009f348576dac9687911c1238d3130dc2b187f"
  },
  "tools/check_linux_sw_hweight_objects.py.in": {
    "bytes": 27933,
    "sha256": "4eec7164a9759f6e8169ee3500d5f777c7d55aeb7258c8099b7e2b7d2084d1f8",
    "git_blob": "95b5f2e5d3cb4681a4b3e53b8b637592903db306"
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
  "validation/linux-sw-hweight-compile-bound-8180/independent-review.json": {
    "bytes": 13516,
    "sha256": "eaf7fe8c34a0707d071cd898d9c47c8827fbf7179a810d950fd16c8872ef5f8b",
    "git_blob": "49ea6cbd9e8ffb53223cfcc915690a43280f3c9b"
  },
  "validation/linux-sw-hweight-compile-bound-8180/source-relation.json": {
    "bytes": 2959,
    "sha256": "41303503661934ed08997d396dcbda2583b355dfbf89d4cf03ec51c9e59bb65c",
    "git_blob": "35881a4c0dd97487bc87282a1e4a53acc3a0961e"
  },
  "validation/linux-sw-hweight-compile-source-8180/independent-source-review.json": {
    "bytes": 5487,
    "sha256": "a621e5ded7c1595a4806f50c4371397b593a0f20c2043e7509f5f9a187e3a1a1",
    "git_blob": "689a8ea7d39b82b3e2e9083fcd7df5798b886810"
  },
  "validation/linux-sw-hweight-compile-source-8180/inputs/original/check_linux_vm_commit_policy_objects.py.in": {
    "bytes": 32516,
    "sha256": "947cf2d158ef5a0cfefb5678b4022a0b252831b30a4dad4fea65ebc301861d14",
    "git_blob": "37c3192d71850b00ed29487ea2eca3924be0170c"
  },
  "validation/linux-sw-hweight-compile-source-8180/source-relation.json": {
    "bytes": 49608,
    "sha256": "7f537712b6fa8cc1d1531c0b32bdd083211c8e5c4c8760d813711b3fe6d89523",
    "git_blob": "9b691d5bdcc87a2f5ecb7a90859ca86b9a7320c0"
  },
  "validation/linux-sw-hweight-integrated-ci-source-8180/inputs/compare-measured-ci-source.py.txt": {
    "bytes": 59451,
    "sha256": "00000def616504022fecf97766836dde2d07e78e483d417998d28edec3a5c7f1",
    "git_blob": "be304d952b92fc03cd3b32a026aa93bf21389dbe"
  },
  "validation/linux-sw-hweight-integrated-ci-source-8180/inputs/compare-measured-toolchain.json": {
    "bytes": 10943,
    "sha256": "c6b101f4ff0cb23c6f3c0550b63e4607b292a80323cb41c41767efc816d30c6c",
    "git_blob": "e613b820a8769f3951447a07231c1433b03d9c9d"
  },
  "validation/linux-sw-hweight-integrated-ci-source-8180/inputs/original-policy-model-ci.py.txt": {
    "bytes": 33095,
    "sha256": "bada26f34f755bb7b3c8e7ec45fedb1807ade254ae14bd45d2b85674fb5f6a80",
    "git_blob": "1db5420b06615d4df2b93f64a8ee132ed6ccdd5a"
  },
  "validation/linux-sw-hweight-integrated-ci-source-8180/inputs/original-read-compile-ci.py.txt": {
    "bytes": 109744,
    "sha256": "9d7fcb81992d05c7d999181f1f676313327e1506476b85ca13ac608ae2f249e5",
    "git_blob": "4ad9a7c961bea76299210c06abfb8810cf3f2a16"
  },
  "validation/linux-sw-hweight-source-8180/delivery-manifest.json": {
    "bytes": 7727,
    "sha256": "3b089bce279651714f72d9f2587d47585660a1ad32f6320d49913788d285ae2d",
    "git_blob": "a76cabb46cce4196aa8cb397d8fe93aa984a0358"
  },
  "validation/linux-sw-hweight-source-8180/expected-metadata.hex": {
    "bytes": 2625,
    "sha256": "29fef1f5875c327b78c1b7ec074772d3dbe12a4410776a5e20d8a1edaa62ccf7",
    "git_blob": "4e764e6b5bab44e253856d35af0ac018bb925cd3"
  },
  "validation/linux-sw-hweight-source-8180/fixed-inputs.json": {
    "bytes": 7108,
    "sha256": "a7f324878a990fc16121b425ba2a54f38c5d49930ee511a71aa357fb2b5b71e4",
    "git_blob": "78058a93d51292e4bed837f045b04b571c943a6f"
  },
  "validation/linux-sw-hweight-source-8180/history/independent-preliminary-findings-before-effect-correction.json": {
    "bytes": 5007,
    "sha256": "7f3588b91139fb52aadf1abad6f9375d064427b04748db161c81d99f204e9024",
    "git_blob": "99205d74f63a25191e620cbe54dc8559120ce9a2"
  },
  "validation/linux-sw-hweight-source-8180/independent-preliminary-findings.json": {
    "bytes": 6502,
    "sha256": "b307232822fe62a64bb64238547e2b92c56c869507eaf284ffd9d83cbebe39d1",
    "git_blob": "c58da8ddfd0fa6400a27ad2fe2ab10a60ca49fcf"
  },
  "validation/linux-sw-hweight-source-8180/independent-source-review.json": {
    "bytes": 8925,
    "sha256": "6ef9114f3a0ebe9cc1279d764fd55d0936a5bcd1fc23dcc0c721544d3d3d1dac",
    "git_blob": "fa61cc4ea9960ccb91b1074714bb86471d71bc46"
  },
  "validation/linux-sw-hweight-source-8180/inputs/linux/lib/hweight.c": {
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/generate_hia_selfhost.py": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/hia_selfhost_exports.py": {
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/hia_selfhost_names.py": {
    "bytes": 45863,
    "sha256": "09f5f8c2f2ef8220622be4daf9d921a8ca8d6264bb7e3de62e4dc5697a96efb7",
    "git_blob": "94c556243893e7e2aac74e5452bdd2ebe2324a18"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-sw-hweight-source-8180/inputs/original/link-views-bootstrap-report.json": {
    "bytes": 140141,
    "sha256": "af7824cc5dd781eb594d0517042e668eb43c5afe49d05edcd5d7638d6e1b99b6",
    "git_blob": "8a68197413aa12d3412e3557c551a394bc571b14"
  },
  "validation/linux-sw-hweight-source-8180/smt/counterexamples.smt2": {
    "bytes": 13414,
    "sha256": "0c99a26f9c5f4d1645ef6a5da599caca45139e22a52213b69671b2a0e57c9755",
    "git_blob": "b2a2ae3f5b6d99352913ca8266d289b5ff6c0594"
  },
  "validation/linux-sw-hweight-source-8180/smt/plan.json": {
    "bytes": 6917,
    "sha256": "55ce11b656e347d427edd6d28b8bac64ff966a95f78aac54343a4a5aaf1ae845",
    "git_blob": "472987539686eb17b3f8d5c7656405b0a0b29735"
  },
  "validation/linux-sw-hweight-source-8180/validation-plan.json": {
    "bytes": 6294,
    "sha256": "cb3646fe1643ec86550c3de2b76dfb07bc15605cd84a8881b4d8c82e536a4e33",
    "git_blob": "db8fb5b05177b1d7770c28b62bb13a0906157fae"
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

def source_inputs():
    need(isinstance(ACTUAL_BINDING, dict), "PENDING: genuine bound-observer review")
    need(isinstance(SMT_EQUIVALENCE_REVIEW_ID, dict),
         "PENDING: independent exact P64-equivalence source review")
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
    need(set(SMT_REVISION_INPUTS).isdisjoint(FIXED_INPUTS)
         and len(SMT_REVISION_INPUTS) == 6
         and SMT_EQUIVALENCE_REVIEW not in FIXED_INPUTS
         and SMT_EQUIVALENCE_REVIEW not in SMT_REVISION_INPUTS,
         "six additional data sources and one distinct real review")
    for name, expected in {**SMT_REVISION_INPUTS,
                           SMT_EQUIVALENCE_REVIEW: SMT_EQUIVALENCE_REVIEW_ID}.items():
        raw = read(safe_path(ROOT, name))
        need(identity(raw) == expected, "complete fixed SMT revision input: " + name)
        saved[name] = raw
    for name, variable in ((ENTRY, "EXPECTED_ENTRY_GIT_BLOB"),
                           (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, name))
        need(re.fullmatch(r"[0-9a-f]{40}", os.environ.get(variable, "")) is not None
             and identity(raw)["git_blob"] == os.environ[variable],
             "own exact current checkout blob: " + name)
        saved[name] = raw
    need(len(saved) == SOURCE_COUNT == 76, "67 original and seven revision inputs plus two HEAD sources")
    contract = exact_json(saved[CONTRACT])
    need(contract["schema"] == "heptakernel.linux-sw-hweight-integrated-validation-contract.v1"
         and contract["status"] == "SOURCE_ONLY_NOT_EXECUTED"
         and contract["container"] == CONTAINER and contract["package_versions"] == PACKAGE_VERSIONS
         and contract["original_HIA_compile"]["calls"] == 2
         and contract["original_HIA_compile"]["per_call_seconds"] == 120
         and contract["bounds"]["complete_output_and_external_setup_bytes_max"] == MAX_ARCHIVE_BYTES
         and contract["bounds"]["archive_regular_files_per_layer_max"] == MAX_ARCHIVE_FILES,
         "unchanged explicit integrated validation method and limits")
    source_review = exact_json(saved[SOURCE_REVIEW])
    observer_review = exact_json(saved[OBSERVER_REVIEW])
    bound_review = exact_json(saved[BOUND_REVIEW])
    need(source_review["schema"] == "heptakernel.linux-sw-hweight-independent-source-review.v1"
         and observer_review["schema"] ==
             "heptakernel.linux-sw-hweight-original-compile-independent-source-review.v1"
         and bound_review["schema"] == "heptakernel.linux-sw-hweight-compile-bound-independent-review.v1"
         and all(row["status"] == "STATIC_SOURCE_REVIEW_PASS" and row["blocking_findings"] == []
                 for row in (source_review, observer_review, bound_review)),
         "three genuine independent static reviews")
    for field, path in {"source": SOURCE_PATH, "abi": ABI_PATH, "source_relation": RELATION_PATH,
                        "proof": PROOF_PATH, "SMT_source": SMT_PATH,
                        "expected_metadata_hex": METADATA_HEX_PATH,
                        "source_manifest": SOURCE_MANIFEST}.items():
        need(exact_id(source_review[field]) == FIXED_INPUTS[path], "exact reviewed hweight source " + field)
    need(exact_id(observer_review["source"]) == FIXED_INPUTS[UNBOUND_OBSERVER]
         and exact_id(observer_review["source_catalog"]) == FIXED_INPUTS[COMPILE_CATALOG]
         and exact_id(bound_review["source"]) == FIXED_INPUTS[BOUND_OBSERVER]
         and exact_id(bound_review["qualifications"]) == FIXED_INPUTS[QUALIFICATIONS],
         "original unbound and actual literal-bound observer provenance")
    for role, path in {"bound_observer": BOUND_OBSERVER, "qualifications": QUALIFICATIONS,
                       "source_review": SOURCE_REVIEW, "observer_review": OBSERVER_REVIEW,
                       "bound_review": BOUND_REVIEW}.items():
        need(ACTUAL_BINDING[role]["path"] == path
             and exact_id(ACTUAL_BINDING[role]) == identity(saved[path]),
             "exact frozen source-review binding: " + role)
    qualifier = exact_json(saved[QUALIFICATIONS])
    need(qualifier["schema"] == "heptakernel.linux-sw-hweight-compile-prerequisites.v1"
         and qualifier["status"] == "INDEPENDENT_SOURCE_REVIEW_FROZEN"
         and qualifier["independent_source_review"]["path"] == SOURCE_REVIEW
         and qualifier["independent_source_review"]["identity"] == identity(saved[SOURCE_REVIEW]),
         "actual source qualification, not an execution receipt")
    before = b"PREREQUISITES_SHA = None"
    after = ("PREREQUISITES_SHA = '" + identity(saved[QUALIFICATIONS])["sha256"] + "'").encode("ascii")
    need(saved[UNBOUND_OBSERVER].count(before) == 1 and saved[BOUND_OBSERVER].count(after) == 1
         and saved[BOUND_OBSERVER].replace(after, before, 1) == saved[UNBOUND_OBSERVER],
         "whole one-literal observer inverse; all functions unchanged")
    catalog = exact_json(saved[COMPILE_CATALOG])
    need(catalog["schema"] == "heptakernel.linux-sw-hweight-original-compile-inputs.v1"
         and catalog["fixed_file_count"] == len(catalog["fixed_files"]) == 27
         and all(FIXED_INPUTS[row["path"]] == exact_id(row) for row in catalog["fixed_files"]),
         "original27 source closure is completely retained")
    # The old qualified SMT remains an original input. Only the separate
    # execution expression is revised, under its own independent source review.
    revision_review = exact_json(saved[SMT_EQUIVALENCE_REVIEW])
    need(revision_review["schema"] ==
             "heptakernel.linux-sw-hweight-P64-balanced-independent-source-review.v1"
         and revision_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and revision_review["blocking_findings"] == [],
         "actual independent exact equivalent-SMT review")
    for field, path in {
        "source": SMT_EXECUTION_PATH, "candidate": SMT_EXECUTION_PATH,
        "original_SMT": SMT_PATH, "proof": SMT_EQUIVALENCE_PROOF,
        "source_relation": SMT_EQUIVALENCE_RELATION,
        "source_manifest": SMT_EQUIVALENCE_MANIFEST,
        "original_numeric_reader": NUMERIC_READER,
        "original_failure_stdout": SMT_ORIGINAL_FAILURE_STDOUT,
        "original_failure_stderr": SMT_ORIGINAL_FAILURE_STDERR,
    }.items():
        need(revision_review[field]["path"] == path
             and exact_id(revision_review[field]) == identity(saved[path]),
             "full exact reviewed SMT revision identity: " + field)
    relation = exact_json(saved[SMT_EQUIVALENCE_RELATION])
    need(relation["schema"] == "heptakernel.linux-sw-hweight-P64-balanced-text-relation.v1"
         and relation["status"] == "SOURCE_ONLY_EQUIVALENT_EXPRESSION_NOT_EXECUTED"
         and exact_id(relation["original"]) == identity(saved[SMT_PATH])
         and exact_id(relation["candidate"]) == identity(saved[SMT_EXECUTION_PATH])
         and relation["query_count"] == 18 and relation["negative_controls"] == 4
         and relation["original_process_limit_seconds"] == 600,
         "frozen one-definition relation and original limits")
    before = relation["patch"]["before"].encode("ascii")
    after = relation["patch"]["after"].encode("ascii")
    anchor = b"(define-fun bits64 ((x (_ BitVec 64))) (_ BitVec 64)\n"
    need(before.startswith(anchor) and after.startswith(anchor)
         and saved[SMT_PATH].count(before) == 1
         and saved[SMT_EXECUTION_PATH].count(after) == 1
         and saved[SMT_PATH].replace(before, after, 1) == saved[SMT_EXECUTION_PATH]
         and saved[SMT_EXECUTION_PATH].replace(after, before, 1) == saved[SMT_PATH],
         "whole single-definition forward/inverse comparison, no runtime patch")
    need(b"(set-option :timeout 60000)\n" in saved[SMT_EXECUTION_PATH],
         "original sixty-second SMT query bound")
    original_lines = saved[SMT_ORIGINAL_FAILURE_STDOUT].splitlines()
    need(b"P64_bit_sum\nunknown\n" in saved[SMT_ORIGINAL_FAILURE_STDOUT]
         and original_lines.count(b"unknown") == 1
         and original_lines.count(b"unsat") == 13
         and original_lines.count(b"sat") == 4
         and saved[SMT_ORIGINAL_FAILURE_STDERR] == b"",
         "preserved historical unknown is not a successful result")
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
    need(result["schema"] == "heptakernel.linux-sw-hweight-original-objects.v1"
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
    signatures = {"exports": {name: [[code], code, 8, 0] for name, code in zip(EXPORTS, (3, 3, 3, 1))},
                  "imports": {}}
    need(profile["source"] == FIXED_INPUTS[SOURCE_PATH]
         and profile["source_abi"] == FIXED_INPUTS[ABI_PATH]
         and profile["expected_signatures"] == signatures
         and profile["source_argument_words_by_export"] == {name: 1 for name in EXPORTS}
         and profile["unchanged_original_profile_and_allowlist"] is True
         and profile["source_or_compiler_rewritten"] is False and profile["VM_compiler_used"] is False
         and profile["source_calls"] == profile["external_relocations"] == 0
         and profile["original_wrapper_internal_calls"] == 4
         and profile["complete_outputs_identical"] is True
         and profile["ordinary_metadata_complete_readback"] is True,
         "four exact scalar exports and unchanged original generic metadata gate")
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
    need(len(metadata) == 1312 and identity(metadata) == layout["metadata"]
         and layout["complete_canonical_layout_checked"] is True
         and layout["complete_metadata_checked"] is True
         and len(layout["export_spans"]) == 4
         and {row["name"] for row in layout["export_spans"]} == set(EXPORTS)
         and len(obj) >= 1824 and obj[-1824:-512] == metadata
         and int.from_bytes(obj[40:48], "little") == len(obj) - 512,
         "original canonical ELF receipt and all1312 actual metadata bytes")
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
    need(len(expected) == 36 and result["saved_input_copies"] == expected,
         "all36 actual original input snapshots")
    expected["ordinary/original.o"] = {**identity(obj), "mode": 0o600}
    for command in result["commands"]:
        for stream in ("stdout", "stderr"):
            expected["ordinary/" + command["label"] + "." + stream] = {**command[stream], "mode": 0o600}
    need(len(expected) == 41 and result["artifacts"] == expected,
         "all41 pre-report object products are the exact initial bytes")
    expected["report.json"] = {**identity(raw), "mode": 0o600}
    need(len(files) == 42 and files == expected, "all42 original files and modes")
    inputs = {str(run / "inputs" / BOUND_OBSERVER): FIXED_INPUTS[BOUND_OBSERVER],
              str(ROOT / COMPILE_CATALOG): FIXED_INPUTS[COMPILE_CATALOG],
              str(run / "inputs" / QUALIFICATIONS): FIXED_INPUTS[QUALIFICATIONS],
              str(ROOT / SOURCE_REVIEW): FIXED_INPUTS[SOURCE_REVIEW]}
    for row in exact_json(saved[COMPILE_CATALOG])["fixed_files"]:
        inputs[str(ROOT / row["path"])] = exact_id(row)
    for name, row in restored_files.items():
        inputs[str(run / "toolchains" / name)] = exact_id(row)
    need(len(inputs) == 80 and result["inputs"] == inputs, "all80 original observer inputs")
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
                        "original_toolchain_files": 43, "original_input_paths": 80,
                        "original_output_files": 42}


def native_build(run, state, measured, saved):
    root = run / "native"
    sources = {}
    for name, raw in saved.items():
        if name.startswith(NATIVE_PREFIX):
            relative = "src/" + name[len(NATIVE_PREFIX):]
            retain_file(run, "native/" + relative, raw, state["expected"])
            sources[relative] = identity(raw)
    need(len(sources) == 9, "harness, four adapters, three headers and unchanged Linux C")
    products = root / "products"
    products.mkdir(mode=0o700)
    target = products / "hweight-abi"
    files = [root / "src/harness.c"]
    files.extend(root / "src/reference" / (name + ".c") for name in
                 ("linux_slow64", "linux_fast64", "linux_slow32", "linux_fast32"))
    arguments = [TOOLS["gcc"], *C_FLAGS, "-I", str(root / "src/reference/include"),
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
    need(len(made) == 16 and len(intermediates) == 15
         and all(row["mode"] == 0o600 for row in intermediates.values())
         and sorted(Path(name).suffix for name in intermediates) ==
             sorted([".i", ".s", ".o"] * 5), "all five original C translation-unit intermediates")
    for unit in ("harness", "linux_slow64", "linux_fast64", "linux_slow32", "linux_fast32"):
        for suffix in (".i", ".s", ".o"):
            matches = [name for name in intermediates if name.endswith(unit + suffix)]
            need(len(matches) == 1, "unique complete original intermediate per translation unit")
    complete = hash_tool_file(target)
    executable = {"requested_path": str(target), "canonical_path": str(target), **complete}
    return executable, {"command": record, "C_source_inputs": sources,
                        "original_HIA_object": before, "products": made,
                        "native_build_driver_processes": 1,
                        "native_translation_units": 5,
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
    need(len(result) <= RAW_FILE_COUNT == 223 and total <= MAX_ARCHIVE_BYTES,
         "fixed aggregate original payload count and128MiB limit")
    return result


def complete_output(output, expected, setup_raw):
    observed, directories = set(), {"run", "run/scratch", "run/native", "run/native/products", "packet"}
    for name in expected:
        checked_name(name)
        directories.update(parent.as_posix() for parent in PurePosixPath(name).parents
                           if parent.as_posix() != ".")
    need(len(expected) <= PHYSICAL_FILE_COUNT == 243, "precise complete physical file count")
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
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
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
        measured = {"schema": "heptakernel.linux-sw-hweight-measured-toolchain.v1",
            "status": "MEASURED_BEFORE_TEST_BODIES",
            "method_contract": FIXED_INPUTS[CONTRACT],
            "whole_environment_before": identity(before_raw), "original_dpkg_status": identity(dpkg),
            "selected_tools": before["selected_tools"], "all_installed_packages": before["all_installed_packages"],
            "metadata_commands": metadata, "explicit_C_flags": list(C_FLAGS),
            "solver_argv": [TOOLS["z3"], "-smt2", str(run / "inputs" / SMT_EXECUTION_PATH)],
            "OS_raw_binaries_archived": False, "actual_dynamic_loader_selection_proven": False,
            "historical_original58c_qualification_modified": False}
        measured_raw = serialized(measured)
        retain_file(run, "environment/measured-toolchain.json", measured_raw, state["expected"])
        out, err, solver_command = run_command("SMT",
            [TOOLS["z3"], "-smt2", str(run / "inputs" / SMT_EXECUTION_PATH)], ROOT,
            1024 * 1024 * 1024, 600, before["selected_tools"]["z3"], run, state)
        solver_results = reader["verify_smt_stdout"](out, err)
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
        native_results = reader["verify_native_stdout"](out, err)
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
        need(len(state["expected"]) == RAW_FILE_COUNT - 1 == 222
             and run_inventory(run) == state["expected"],
             "all222 pre-report original files equal their first complete identity and mode")
        pre_budget = complete_output(output,
            {"run/" + name: row for name, row in state["expected"].items()}, setup_raw)
        report = {"schema": "heptakernel.linux-sw-hweight-integrated-validation-ci.v1",
            "status": "ORIGINAL_COMPILE_SMT_NATIVE_RESULTS_PREPARED",
            "repository": os.environ["GITHUB_REPOSITORY"], "source_commit": os.environ["GITHUB_SHA"],
            "source_ref": os.environ["GITHUB_REF"], "CI_run_id": os.environ.get("GITHUB_RUN_ID"),
            "CI_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "method_contract": FIXED_INPUTS[CONTRACT], "source_review_binding": ACTUAL_BINDING,
            "source_inputs": {name: identity(raw) for name, raw in saved.items()},
            "SMT_input_revision": {
                "original_qualified_SMT": identity(saved[SMT_PATH]),
                "executed_equivalent_SMT": identity(saved[SMT_EXECUTION_PATH]),
                "equivalence_proof": identity(saved[SMT_EQUIVALENCE_PROOF]),
                "source_relation": identity(saved[SMT_EQUIVALENCE_RELATION]),
                "source_manifest": identity(saved[SMT_EQUIVALENCE_MANIFEST]),
                "independent_review": identity(saved[SMT_EQUIVALENCE_REVIEW]),
                "historical_unknown_stdout": identity(saved[SMT_ORIGINAL_FAILURE_STDOUT]),
                "historical_stderr": identity(saved[SMT_ORIGINAL_FAILURE_STDERR]),
                "original_input_or_failure_rewritten": False,
                "query_count": 18, "per_query_timeout_ms": 60000,
                "solver_process_seconds": 600},
            "source_count": SOURCE_COUNT, "original_restoration_report": identity(restored_raw),
            "original_compile": original_compile,
            "SMT_result": {"receipt": identity(solver_raw), "original_stdout": solver_results["stdout"],
                           "original_stderr": solver_results["stderr"], "unsat": 14, "negative_controls_sat": 4,
                           "all_domain_bitvector_encoding_qualified": True,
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
        need(run_inventory(run) == state["expected"], "complete original223-file baseline")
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
        need(len(physical) == PHYSICAL_FILE_COUNT == 243, "precise original complete physical layout")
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
        print(json.dumps({"status": "COMPLETE_HWEIGHT_VALIDATION_EXPORT_FINISHED",
            "original_parent": identity(prepared_raw), "archive": identity(packed),
            "archive_manifest": identity(outer_raw), "outer_members": 18,
            "raw_original_files": 223, "direct_processes": 8, "original58c_compiler_calls": 2,
            "SMT_counterexample_queries_UNSAT": 14, "negative_controls_SAT": 4,
            "native_C_ABI_status": "NATIVE_ABI_PASS", "complete_artifact_required": True,
            "official_CI_success_observed": False, "remote_artifact_custody_verified": False,
            "physical_budget": budget}, sort_keys=True), flush=True)
        return 0
    except BaseException as problem:
        # Verified original child outputs and a PREPARED parent, if written,
        # remain raw observations. A late archive/export failure is never
        # converted into CI or transport success and no process is retried.
        failure = {"schema": "heptakernel.linux-sw-hweight-integrated-ci-failure.v1",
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
