#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain complete frozen generic LP64 mul/add/div numerical evidence.
The archive reader hashes every payload without extraction or target execution.
Original SOURCE_ONLY publication, failures, recoveries and later native evidence
remain separate observations. No compiler, C oracle, library or guest is run.
"""
from __future__ import annotations
import argparse, hashlib, io, json, os, re, stat, tarfile
from pathlib import Path
if not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.linux-muladd-div-retained-evidence.v1"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
SOURCE_COMMIT="7bf635d2f0cf70bbdac3853049dfb46809346b84"
SOURCE_FILES=[
  "src/linux_muladd_div_v1.hepta",
  "tools/author_linux_muladd_div_v1.py",
  "compatibility/native-linux-muladd-div-v1-abi.json",
  "compatibility/native-linux-muladd-div-v1-linux-source-lock.json",
  "docs/native-linux-muladd-div-v1.md",
  "tests/linux_reference/muladd_div_v1_locked/lib/math/div64.c",
  "tests/linux_reference/muladd_div_v1_locked/include/linux/math64.h",
  "tests/linux_reference/muladd_div_v1_locked/include/vdso/math64.h",
  "tests/linux_reference/muladd_div_v1_locked/include/asm-generic/div64.h",
  "tests/linux_muladd_div_v1_cases.py",
  "tests/linux_reference/muladd_div_v1.c",
  "tests/linux_reference/muladd_div_v1_shim/linux/types.h",
  "tests/linux_reference/muladd_div_v1_shim/linux/compiler.h",
  "tests/linux_reference/muladd_div_v1_shim/linux/math.h",
  "tests/linux_reference/muladd_div_v1_shim/linux/export.h",
  "tests/linux_reference/muladd_div_v1_shim/linux/bitops.h",
  "tests/linux_reference/muladd_div_v1_shim/linux/minmax.h",
  "tests/linux_reference/muladd_div_v1_shim/linux/log2.h",
  "tests/linux_reference/muladd_div_v1_shim/linux/math64.h",
  "tests/linux_reference/muladd_div_v1_shim/asm/div64.h",
  "tests/linux_reference/muladd_div_v1_shim/vdso/math64.h",
  "compatibility/native-linux-muladd-div-v1-host-reference-lock.json",
  "tests/test_linux_muladd_div_v1_native.py",
  "tests/replay_linux_muladd_div_v1.py",
  "tools/linux_muladd_div_v1.mk",
  "tools/retain_linux_muladd_div_v1_evidence.py"
]
ORIGINAL_SOURCE_PINS={
  "src/linux_muladd_div_v1.hepta": {
    "bytes": 6982,
    "sha256": "62bb1d1f3d0ef673b6b970fc944d41e1377f65cc2a4c49ae6986a7f878d4069a",
    "git_blob": "91cdc926ce92a5d50f5ace0a99df375d47dbd4ca"
  },
  "tools/author_linux_muladd_div_v1.py": {
    "bytes": 38672,
    "sha256": "4d73aa30230a2ab8d27fa8e245decd53e28170504e8d2fa3ba01d81dcfc54685",
    "git_blob": "00a1616ee65f0e9e5cb7c4d613af0b972856a9af"
  },
  "compatibility/native-linux-muladd-div-v1-abi.json": {
    "bytes": 4692,
    "sha256": "a5a9f018fd545177fbd0075417a88f19e8702d93274f42bc6de9f3d51ed14e2d",
    "git_blob": "59db2e1607074f4a69e569bd730e26bb89ebd614"
  },
  "compatibility/native-linux-muladd-div-v1-linux-source-lock.json": {
    "bytes": 3757,
    "sha256": "d2d3d561a20ba877ca294fba435a49f1021f1f171afba45614f8bbc47e8b19c6",
    "git_blob": "fc04db6a0a491e7021310e9e804ed987c91b41a2"
  },
  "docs/native-linux-muladd-div-v1.md": {
    "bytes": 10219,
    "sha256": "ede100e153b8b06c2d8becab8bfdc6ca839a8c40bb3a8a0eb7917fec6b5545ea",
    "git_blob": "beb821507038b7118cb5cc06917a19413784b2ea"
  },
  "tests/linux_reference/muladd_div_v1_locked/lib/math/div64.c": {
    "bytes": 8383,
    "sha256": "f27bd0c693458c929a770c48dd6020f504dd806e7e0295cb5f6150d518d6984b",
    "git_blob": "0b10ded09a9bc1a571e4c699c788c06d3f88000d"
  },
  "tests/linux_reference/muladd_div_v1_locked/include/linux/math64.h": {
    "bytes": 11555,
    "sha256": "818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4",
    "git_blob": "99189410d4bb73dd8ecaf63f998b87ca47d31506"
  },
  "tests/linux_reference/muladd_div_v1_locked/include/vdso/math64.h": {
    "bytes": 1325,
    "sha256": "3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75",
    "git_blob": "22ae212f8b28fe0323d3e5b707c09d516a282b83"
  },
  "tests/linux_reference/muladd_div_v1_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9",
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0"
  },
  "tests/linux_muladd_div_v1_cases.py": {
    "bytes": 14263,
    "sha256": "385ce12451b6ea86136a3c0ceb14fbeda2a3dd377a9aed3bb2818a655b63dc5e",
    "git_blob": "afef7cffacb89c30174871006bf6ee69bb451ea4"
  },
  "tests/linux_reference/muladd_div_v1.c": {
    "bytes": 2794,
    "sha256": "d71164d273c922df437c0211b2e354f99381dd92567ad71c752fbac93cd7de05",
    "git_blob": "d1171e21a366298d3202e64b6e04d77341c4f747"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/types.h": {
    "bytes": 946,
    "sha256": "8ac627dd0c948656e3d791acf10e6e7ce5cbed860dcb3d8e894ffce37f463e3c",
    "git_blob": "e66103a2126db51fc259d40b9d49c276f509ebbb"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/compiler.h": {
    "bytes": 467,
    "sha256": "2ae3e166df74a211f090155365fa799d89be43d4d55a30ae5a1ac39076a2eb32",
    "git_blob": "b676c92f89e79e2e9b5cae6ae1b189bb040753b2"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/math.h": {
    "bytes": 395,
    "sha256": "5e31a23966cfaf4e6c6eedfe6cfb48af84368cd423e8a8047863aee5f4990ec1",
    "git_blob": "f79f92f2d2fa929b7b49ca7e3b58926120f2f809"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/export.h": {
    "bytes": 151,
    "sha256": "83b5ec9e50ded0108779abe7c395de8f17a7ba0caaf750cc5672b6172b46d246",
    "git_blob": "b474769eeb3d5a48f15a2b78de9ef19b65a7aa2c"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/bitops.h": {
    "bytes": 219,
    "sha256": "6935680f8aadf769c582b15720ce5208fcf32047c51236cc98a893e192fe5e3d",
    "git_blob": "9878fbb97eb2ede0d39450b01e3416713497c56c"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/minmax.h": {
    "bytes": 197,
    "sha256": "69e306c1682dad9a18a4cbf10c468136c5a3ce64042e0600aa63bb948c209573",
    "git_blob": "4fe894894b1f94c8d0d9d91ba18cf9ea79bba6a6"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/log2.h": {
    "bytes": 217,
    "sha256": "ad2113ef03626acf1472b77d8ce9394242efc8eda52ae2aa4fec2a9a9401e484",
    "git_blob": "783f00def2093b7cf008d76cda489d174e3e9729"
  },
  "tests/linux_reference/muladd_div_v1_shim/linux/math64.h": {
    "bytes": 343,
    "sha256": "436ea8764e5648184332111985ac811cbb22e6690aabb84dd5ae8aed2cb83c44",
    "git_blob": "f141978a7be4c42806c04d7bec401cde3d7df1fa"
  },
  "tests/linux_reference/muladd_div_v1_shim/asm/div64.h": {
    "bytes": 284,
    "sha256": "188eb531e48883acde714a01a3efdd4ca62c3da824ebe0438b3b0302388b4546",
    "git_blob": "a7e1021f9dd5b29a9709fbe1fcf0fea3dc117b82"
  },
  "tests/linux_reference/muladd_div_v1_shim/vdso/math64.h": {
    "bytes": 209,
    "sha256": "38f5680cb85c438b94ae397378e7e74ea32cdf5e31d0121908659b584f6251b8",
    "git_blob": "3efb9618b1bb8d271c0ff02020d3117742d3be41"
  },
  "compatibility/native-linux-muladd-div-v1-host-reference-lock.json": {
    "bytes": 14405,
    "sha256": "415d32f13bf5253bfd22c6938a7bdb40138e214120aa2b4e1159110754be05dc",
    "git_blob": "72e60608459dc730fb9294be4fff19ad141da783"
  },
  "tests/test_linux_muladd_div_v1_native.py": {
    "bytes": 40314,
    "sha256": "f4c455f091f0b954b10e6d72901ec2757debf457539dc8c393234a217f2a283b",
    "git_blob": "4bcbe01a0f9e08c21c2bf72d2908992adb22d8cd"
  },
  "tests/replay_linux_muladd_div_v1.py": {
    "bytes": 18818,
    "sha256": "f25bfd998427af3b3c101282924fbfd6b585a6ad2acecd29cdea2c131798d217",
    "git_blob": "3dce716709dd292b86a3058a6d3606f372ec23d2"
  },
  "tools/linux_muladd_div_v1.mk": {
    "bytes": 1259,
    "sha256": "e1d1f54ac10cc7eec98994ea52110aa10af4ad9a615cc4079e7f7ad2ffc3f17c",
    "git_blob": "2670ea5944423da199513902d59395c520f308d1"
  }
}
EXPECTED_STACK={
  "native_linux_mul_u64_add_u64_div_u64_v1": {
    "body_bytes": 2968,
    "required_stack_bytes": 13024
  },
  "native_linux_mul_u64_u64_div_u64_roundup_v1": {
    "body_bytes": 3768,
    "required_stack_bytes": 15424
  },
  "native_linux_mul_u64_u64_div_u64_v1": {
    "body_bytes": 3736,
    "required_stack_bytes": 15328
  }
}
EXPECTED_EXPORTS={
  "native_linux_mul_u64_add_u64_div_u64_v1": {
    "effects": 8,
    "parameters": [
      1,
      1,
      1,
      1
    ]
  },
  "native_linux_mul_u64_u64_div_u64_roundup_v1": {
    "effects": 8,
    "parameters": [
      1,
      1,
      1
    ]
  },
  "native_linux_mul_u64_u64_div_u64_v1": {
    "effects": 8,
    "parameters": [
      1,
      1,
      1
    ]
  }
}
EXPECTED_VARIANTS={
  "correct": "62bb1d1f3d0ef673b6b970fc944d41e1377f65cc2a4c49ae6986a7f878d4069a",
  "drop-add-carry": "a87452fa416bcf7a0cc22277e2a4cecd1679df018352c9092ea8624cbb2d2cc0",
  "drop-remainder-carry": "e938f3fe55847322630fbeeb43f7b542e095897fdf32543914621b7740ba2caf",
  "roundup-drop-addend": "536f034a02a0e1784d7806f275e411e4ddd8f79c0f220e027d8e9871cf13e16f"
}
RELATIVE_FIELD_BINDINGS={
  "host-reference-lock-preflight-r1.json": [
    {
      "pointer": "/host_lock",
      "field": "local_path",
      "target": "compatibility/native-linux-muladd-div-v1-host-reference-lock.json"
    },
    {
      "pointer": "/source_lock",
      "field": "local_path",
      "target": "compatibility/native-linux-muladd-div-v1-linux-source-lock.json"
    }
  ],
  "original-c-source-review-r1.json": [
    {
      "pointer": "/originals/0",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/lib/math/div64.c"
    },
    {
      "pointer": "/originals/1",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/linux/math64.h"
    },
    {
      "pointer": "/originals/2",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/vdso/math64.h"
    },
    {
      "pointer": "/originals/3",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/asm-generic/div64.h"
    }
  ],
  "repo/compatibility/native-linux-muladd-div-v1-linux-source-lock.json": [
    {
      "pointer": "/files/0",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/lib/math/div64.c"
    },
    {
      "pointer": "/files/1",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/linux/math64.h"
    },
    {
      "pointer": "/files/2",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/vdso/math64.h"
    },
    {
      "pointer": "/files/3",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/asm-generic/div64.h"
    }
  ],
  "repo/compatibility/native-linux-muladd-div-v1-host-reference-lock.json": [
    {
      "pointer": "/compile_input_layout/include~1asm~1div64.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/asm/div64.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1bitops.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/bitops.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1compiler.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/compiler.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1export.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/export.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1log2.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/log2.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1math.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/math.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1math64.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/math64.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1minmax.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/minmax.h"
    },
    {
      "pointer": "/compile_input_layout/include~1linux~1types.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/types.h"
    },
    {
      "pointer": "/compile_input_layout/include~1vdso~1math64.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/vdso/math64.h"
    },
    {
      "pointer": "/compile_input_layout/muladd_div_v1_locked~1include~1asm-generic~1div64.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/asm-generic/div64.h"
    },
    {
      "pointer": "/compile_input_layout/muladd_div_v1_locked~1include~1linux~1math64.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/linux/math64.h"
    },
    {
      "pointer": "/compile_input_layout/muladd_div_v1_locked~1include~1vdso~1math64.h",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/vdso/math64.h"
    },
    {
      "pointer": "/compile_input_layout/muladd_div_v1_locked~1lib~1math~1div64.c",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/lib/math/div64.c"
    },
    {
      "pointer": "/compile_input_layout/oracle.c",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1.c"
    },
    {
      "pointer": "/host_shims/0",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/asm/div64.h"
    },
    {
      "pointer": "/host_shims/1",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/bitops.h"
    },
    {
      "pointer": "/host_shims/2",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/compiler.h"
    },
    {
      "pointer": "/host_shims/3",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/export.h"
    },
    {
      "pointer": "/host_shims/4",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/log2.h"
    },
    {
      "pointer": "/host_shims/5",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/math.h"
    },
    {
      "pointer": "/host_shims/6",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/math64.h"
    },
    {
      "pointer": "/host_shims/7",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/minmax.h"
    },
    {
      "pointer": "/host_shims/8",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/types.h"
    },
    {
      "pointer": "/host_shims/9",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_shim/vdso/math64.h"
    },
    {
      "pointer": "/host_wrapper",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1.c"
    },
    {
      "pointer": "/included_original",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/lib/math/div64.c"
    },
    {
      "pointer": "/included_original_headers/0",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/linux/math64.h"
    },
    {
      "pointer": "/included_original_headers/1",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/vdso/math64.h"
    },
    {
      "pointer": "/included_original_headers/2",
      "field": "local_path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/asm-generic/div64.h"
    },
    {
      "pointer": "/source_lock",
      "field": "local_path",
      "target": "compatibility/native-linux-muladd-div-v1-linux-source-lock.json"
    }
  ],
  "publication-source-only-r1.json": [
    {
      "pointer": "/files/0",
      "field": "path",
      "target": "src/linux_muladd_div_v1.hepta"
    },
    {
      "pointer": "/files/1",
      "field": "path",
      "target": "tools/author_linux_muladd_div_v1.py"
    },
    {
      "pointer": "/files/2",
      "field": "path",
      "target": "compatibility/native-linux-muladd-div-v1-abi.json"
    },
    {
      "pointer": "/files/3",
      "field": "path",
      "target": "compatibility/native-linux-muladd-div-v1-linux-source-lock.json"
    },
    {
      "pointer": "/files/4",
      "field": "path",
      "target": "docs/native-linux-muladd-div-v1.md"
    },
    {
      "pointer": "/files/5",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_locked/lib/math/div64.c"
    },
    {
      "pointer": "/files/6",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/linux/math64.h"
    },
    {
      "pointer": "/files/7",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/vdso/math64.h"
    },
    {
      "pointer": "/files/8",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_locked/include/asm-generic/div64.h"
    }
  ],
  "fixture-source-blobs-index-r1.json": [
    {
      "pointer": "/files/0",
      "field": "path",
      "target": "tests/linux_muladd_div_v1_cases.py"
    },
    {
      "pointer": "/files/1",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1.c"
    },
    {
      "pointer": "/files/2",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/types.h"
    },
    {
      "pointer": "/files/3",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/compiler.h"
    },
    {
      "pointer": "/files/4",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/math.h"
    },
    {
      "pointer": "/files/5",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/export.h"
    },
    {
      "pointer": "/files/6",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/bitops.h"
    },
    {
      "pointer": "/files/7",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/minmax.h"
    },
    {
      "pointer": "/files/8",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/log2.h"
    },
    {
      "pointer": "/files/9",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/linux/math64.h"
    },
    {
      "pointer": "/files/10",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/asm/div64.h"
    },
    {
      "pointer": "/files/11",
      "field": "path",
      "target": "tests/linux_reference/muladd_div_v1_shim/vdso/math64.h"
    },
    {
      "pointer": "/files/12",
      "field": "path",
      "target": "compatibility/native-linux-muladd-div-v1-host-reference-lock.json"
    }
  ]
}
HISTORICAL_EXTERNAL_FIELDS={
  "workspace-r2.json": [
    {
      "pointer": "/source_index_before",
      "path": "/home/qq/heptakernel-b6dee9659703/reciprocal-div-v1/repo/.git/index",
      "bytes": 3637864,
      "sha256": "66fee41ec2a7d8ca09a0acc1c9a20b08cfbcdbe620550ef96f09f89e90613f68"
    }
  ],
  "workspace-r3.json": [
    {
      "pointer": "/source_index_before",
      "path": "/home/qq/heptakernel-b6dee9659703/reciprocal-div-v1/repo/.git/index",
      "bytes": 3637864,
      "sha256": "66fee41ec2a7d8ca09a0acc1c9a20b08cfbcdbe620550ef96f09f89e90613f68"
    }
  ],
  "workspace-r4.json": [
    {
      "pointer": "/source_index_after",
      "path": "/home/qq/heptakernel-b6dee9659703/reciprocal-div-v1/repo/.git/index",
      "bytes": 3637864,
      "sha256": "66fee41ec2a7d8ca09a0acc1c9a20b08cfbcdbe620550ef96f09f89e90613f68"
    },
    {
      "pointer": "/source_index_before",
      "path": "/home/qq/heptakernel-b6dee9659703/reciprocal-div-v1/repo/.git/index",
      "bytes": 3637864,
      "sha256": "66fee41ec2a7d8ca09a0acc1c9a20b08cfbcdbe620550ef96f09f89e90613f68"
    }
  ],
  "qualification-dependencies-r1.json": [
    {
      "pointer": "/source_index_after",
      "path": "/home/qq/heptakernel-b6dee9659703/reciprocal-div-v1/repo/.git/index",
      "bytes": 3637864,
      "sha256": "66fee41ec2a7d8ca09a0acc1c9a20b08cfbcdbe620550ef96f09f89e90613f68"
    },
    {
      "pointer": "/source_index_before",
      "path": "/home/qq/heptakernel-b6dee9659703/reciprocal-div-v1/repo/.git/index",
      "bytes": 3637864,
      "sha256": "66fee41ec2a7d8ca09a0acc1c9a20b08cfbcdbe620550ef96f09f89e90613f68"
    }
  ]
}
HISTORICAL_HARNESS_FIELDS=[
  "/actual_read_source_inputs/tests~1test_linux_muladd_div_v1_native.py",
  "/closure/tests~1test_linux_muladd_div_v1_native.py",
  "/written_files/tests~1test_linux_muladd_div_v1_native.py"
]



PINNED_REPORTS={
    "/home/qq/heptakernel-b6dee9659703/ordinary-toolchain-integrity-r1/report.json":[28232,"4e39d06e136d8654fd95d4c3eb28319fa74fe998781d442ce435ea66ba4543b4"],
    "author-execution-guard-r1.json":[891,"ca380bac5f7835c9abbf1bd2414789726686942a1071f5f53c6850d316cc6c19"],
    "author-source-r1.json":[16672,"d5efbf35f323e3d035d61d5d9808cb565aa3a1b489860358907856a9715a00d9"],
    "build-r1/report.json":[2352,"3f45782789a73a58d7940171eee6aa0835ed3562f85b1d6f4f8d6c07be9950ec"],
    "build-r2/report.json":[8334,"edd9458a7e7f2a26665d44e98e0cfd6ea836bf166bec7e38dd778ffae9ba1994"],
    "cases-reference-selfcheck-r1.json":[9356,"9cd935431a4fcd8e93ca2e54a581faffc937d5ee5b59a0a75751c785f36d9004"],
    "fixture-lock-binding-and-source-review-r1.json":[10566,"4af3464f96915cac299ef36e486feac303bd47b309b0ba0cb0404318f3300dd5"],
    "fixture-source-blobs-index-r1.json":[3860,"550ae4ea42765d786b7f2bb333aa9dfe5a068e6e89ebdf14692fa0a546e5f90a"],
    "harness-preflight-r1.json":[52373,"40e691f2d96ac72c4d7281746f5c53635d83aabfb8b77013adc52c51844ac500"],
    "harness-preflight-r2.json":[53065,"016211b4fe0704e6d8231e26d85b2d5c2ed982831b6c85dd9812a218d9913b8f"],
    "host-reference-lock-preflight-r1.json":[5197,"0f68903e4738794a379c9a0d3af903f295cdae53642a2227ca824e989e838ac7"],
    "input-loss-audit-r1.json":[57689,"4de3335f1bce1807886af7e3a8368c000e7dc9dc5e56e51b42d9145ec1a8c502"],
    "input-restoration-r1.json":[28431,"95c82fa74b48cad2f18e55f2e8e8ddf434a4552327fccdce805652b22f0028eb"],
    "native-helper-inputs-r1.json":[7643,"52d8a77c4506a764947e03806a057980f67d9872754fe0c2693b88401ffd898d"],
    "native-r2/report.json":[3545,"8062bde945f3846fa2b7507d2df697c9f0e2defaf779cc26239df8fb38536f4f"],
    "native-r3/report.json":[99509,"e9da114d16d986a4c607bcb28ad8b6fcc8a4ef0a7b07c7cfc2521fbb10c64c49"],
    "original-c-source-review-r1.json":[7908,"088383e8c7e35bb5a1c5e20d736e652ced07ff22c2bf97920086b2868d1276f2"],
    "producer-replay-r1/report.json":[5373,"9fcfc7f899217b77c3ecb16fb87c54d9e8ce3565df15c2c25208cdf995e6cf85"],
    "producer-replay-r2/report.json":[101151,"cbf1d412b9d3c20b4f37c832572c8d94bb0130f07d1e135aeea3e19a60bba44d"],
    "publication-source-only-r1.json":[3815,"9adb9ee6efef09f1d83f3df216fdefd4d5e3c6e706f8bedb34aab2c69039b898"],
    "qualification-dependencies-r1.json":[46933,"53bc08f144af077e29486589e614ed2129c8d8a4b8ecfb5bd1c3bd015b488d5e"],
    "reader-correction-r2/report.json":[48916,"84a171aa6bb08dbd1aee76305e6b8faafaa2a8d9c22fc74c5310cc47847aafab"],
    "repo/compatibility/native-linux-muladd-div-v1-host-reference-lock.json":[14405,"415d32f13bf5253bfd22c6938a7bdb40138e214120aa2b4e1159110754be05dc"],
    "repo/compatibility/native-linux-muladd-div-v1-linux-source-lock.json":[3757,"d2d3d561a20ba877ca294fba435a49f1021f1f171afba45614f8bbc47e8b19c6"],
    "retainer-preparation-r1/source-preparation-plan-r2.json":[922320,"399e765ceb6bf183f72185cb38dfbd7a07e0835689c72a7a2766f554e18d2635"],
    "root-independent-review-r1.json":[7146,"525491d9b09d3d8f9a465ee5fa61db31aa41cba93b86cf986a53d5edc43b4730"],
    "root-native-replay-review-r2.json":[5804,"e2ecc31ecddf42c2e0a0d80ada07028b58d976e2fd262d0caaaece6a9f96aec7"],
    "root-replay-r1/report.json":[5637,"4d023e93757fad1b9a5595d60c700f1574e7cc8f60163b00814bff335a3682cc"],
    "root-replay-r2/report.json":[101708,"28c51256484002d28c7a3ed24b66f489d62499491af57cee77621bd188d381ad"],
    "terminal-provenance/root-build-r1.json":[18097,"30616e680f11e5bc805108aa5fdaf483d536f3da67821a229976b84ac46592f4"],
    "terminal-provenance/root-build-r2.json":[27101,"6755fe06d9d1cf1d53bef1280e60a30f68634c03c9f934cdc59e41b36004d31e"],
    "terminal-provenance/root-native-r1-import-failure.json":[6972,"2d99871826759ecb872d7cf2a6250238ba14b4b2bf7412f97abe7defaba4bd2a"],
    "terminal-provenance/root-native-r2-qualification-input-failure.json":[14684,"d1be8950168b8be04788a29bb084cb9b0269a97247ab14ea9c186d6150594d7c"],
    "workspace-r1.json":[2194,"d3eb909aea7e23601c72f02a76d332b1c90c1c9ba608abfb341c599717042f61"],
    "workspace-r2.json":[6057,"33bd470323c23a518bac26765aee69d4bf6ab78a12c78d961acb0ca5c5c7bc42"],
    "workspace-r3.json":[6187,"513bb66436ae5afbf1c067c83acc1fc4ef27db92bd22e1b3dbc283229a3de58f"],
    "workspace-r4.json":[21206,"d5d911f678b3b05dad98b00b901cd4d2e7c2ef414ddcbcf64a520a2d20cafbf2"]
}

PINNED_ACQUISITIONS={
    "/home/qq/heptakernel-b6dee9659703/ordinary-toolchain-integrity-r1/archive-binding-acquisition-r1.json":[10734,"1ab23b182dc921303b54114d872c76262dfad34f7110ae2555d7915cb4f576cb"],
    "/home/qq/heptakernel-b6dee9659703/ordinary-toolchain-integrity-r1/discovery-acquisition-r1.json":[479549,"cca4952feab04f840124aac5dc237b29e176a4d44574f4341929abb4509074dd"],
    "/home/qq/heptakernel-b6dee9659703/ordinary-toolchain-integrity-r1/receipt-writer-observations-r1.json":[14878,"69d326e6ee4307338b1f8f552964318550596d144d1092200947eda428ba9375"],
    "/home/qq/heptakernel-b6dee9659703/ordinary-toolchain-integrity-r1/required-files-audit-acquisition-r1.json":[76242,"fee2edb3aa6ab1255086d5256d0e74cb6e875e0bacaad8b611766dfd53d8f1bc"],
    "/home/qq/heptakernel-b6dee9659703/ordinary-toolchain-integrity-r1/restoration-acquisition-r1.json":[215109,"2d513008d64743f93aa7ab0c83be73c2de0594b4b4de18788bb2a084810c2666"],
    "cases-reference-selfcheck-acquisition-r1.json":[118941,"da84fb7a02b799801dc9a9348bcffe558803325af77e61f34083e576a02f8ab3"],
    "failed-depth-one-clone-r3/terminal-acquisition.json":[14687,"e7ccea275718ed03e84bd3c146b79f54ae96f959ec830f017162355423de0576"],
    "failed-local-clone-r2/terminal-acquisition.json":[13791,"f625dd939982f6fee7331088e20bffb6a1bb3c07c1d502b1dd37673cad9c255b"],
    "failed-public-fetch-r1/terminal-acquisition.json":[7785,"42b8ed91d53634d9db6597b1fa5eb445580dad050e5cd469ebc35ad828784ce2"],
    "fixture-source-blob-acquisition-r1.json":[86416,"2e7c9e63fe723dab7b89be0a3a496fab0e1ce05d324142bf6cf48fa6591e6ab4"],
    "host-reference-lock-acquisition-r1.json":[35686,"5ad3a2ad6502c16212f4cee45e80e873b30d910ae990c60f760e3b48656fbd46"],
    "input-restoration-originals-acquisition-r1.json":[572822,"be01a54a006c93cf6ac419672e58f9a5b140a2b2545a2b6f79712e5b606911bf"],
    "preparation-r4/acquisition-inputs.json":[62223,"15ea7fc59301791ae06616c3def105cb3d55a75ead208389702ba816e3c9f5f1"],
    "preparation-r4/terminal-acquisition.json":[14163,"94fb2cb1691f7c9b65831a504c6e27ff560af4083de03ae9e6eff9415b0a85a2"],
    "preparation-r5/qualification-read-acquisition.json":[190392,"aa08f18262e4dcd6b2e4e2f30b3a3f9dd2651e8ab6a85cacf2ab45a62b06518e"],
    "publication-source-only-api-receipts-r1.json":[244162,"39690a69bb9801a6585acacd4db0831a61a74b4c888509118900aeee760c4e05"],
    "reader-correction-r2/acquisition.json":[130231,"b4b3907079f676e483cd0d4911aebcb83a952177d78e2609f390d4cd92650938"],
    "retainer-preparation-r1/retention-framework-acquisition-r1.json":[64777,"9bf1a19125bf443d32483ccd140dc277dd7122190dc45ef9c9706561620df0d1"],
    "retainer-preparation-r1/skeleton-write-acquisition-r1.json":[541436,"0725d52bbacfc7b0ba7b3cc4d2823dbd377bbc7290bdbdb91381213525bb702a"],
    "retainer-preparation-r1/source-plan-acquisition-r1.json":[8753,"d225c7ef1f655fb710d28dd2423d3fd303248197213fdc2d71fc0168ae220574"],
    "retainer-preparation-r1/source-plan-acquisition-r2.json":[55132,"a601db09ae15caa41c824838ad31eef73ebbd549fb40b23d05031468cde3e5ac"],
    "source-review-acquisition-r1.json":[82619,"65f3a72af84a6d4a8e2106b93aa75499db05cb2ded853c080603e2afd6f601a9"],
    "terminal-provenance/harness-source-acquisition-r1.json":[148955,"06e32e460bd9ebce1bff3c8649fe70e67e7060043a9064635953af771f11cc9f"],
    "terminal-provenance/harness-source-acquisition-r2.json":[128020,"65831da2eb095b0d0a662f4abae33810e884bff258c13aa138aee10917c79e2e"],
    "terminal-provenance/native-helper-inputs-acquisition-r1.json":[12313,"2e0f0d8d1b12e61ac55ac11b7120c47162cdd5d62cf057ece8d3ced757f5fdb1"],
    "terminal-provenance/producer-replay-r1-failure.json":[19043,"9e1a1785895293f162c55ccab82b7689f81ebfbc41144de30b0d67e056424971"],
    "terminal-provenance/producer-replay-r2.json":[146894,"84b27e46e7abc7f39da3704062c803b4ce1043b5b02f6ff6221b69224eba3471"],
    "terminal-provenance/root-build-r1.json":[18097,"30616e680f11e5bc805108aa5fdaf483d536f3da67821a229976b84ac46592f4"],
    "terminal-provenance/root-build-r2.json":[27101,"6755fe06d9d1cf1d53bef1280e60a30f68634c03c9f934cdc59e41b36004d31e"],
    "terminal-provenance/root-import-diagnosis-r1.json":[19554,"03b2b9be9b5776404e080f3853d010111e819cc5a6528a3f515f712e2e06221b"],
    "terminal-provenance/root-input-loss-audit-r1.json":[10140,"ddfb510fe9bcc5c60674de110792ee0395abf55d2e857fc0fd056c6a6ac447ef"],
    "terminal-provenance/root-input-restoration-r1.json":[635745,"181f71871a1b94590d160dc9c36e6104f4eb628e8b88f18d79c8f93ad1635669"],
    "terminal-provenance/root-native-r1-import-failure.json":[6972,"2d99871826759ecb872d7cf2a6250238ba14b4b2bf7412f97abe7defaba4bd2a"],
    "terminal-provenance/root-native-r2-qualification-input-failure.json":[14684,"d1be8950168b8be04788a29bb084cb9b0269a97247ab14ea9c186d6150594d7c"],
    "terminal-provenance/root-native-r3.json":[120153,"9e5d1ba85082693b21cbacc8a1c4f988856912a739665a9537bed5b6c77c81a7"],
    "terminal-provenance/root-public-fetch-r1.json":[53274,"4bc86ba0e62b463c3149ba7e39f8c440ef312b04a675f3f3bd0fdb10310abb64"],
    "terminal-provenance/root-replay-r1-failure.json":[19873,"b824db61106e2453ca1ab3a30fe5da47f7e914fd442b47a731f485c8ab1f1873"],
    "terminal-provenance/root-replay-r2.json":[122833,"7eaa2475fe7ba05eb46dec30f6a7440d3cb58fa52098c973fc71acb72a6ca368"],
    "terminal-provenance/source-author-inputs-acquisition-r1.json":[81119,"1eb541870b5546beb3fb094fd29fb4086f6ecb7c09ebd1b4c8d549e2d539e2a7"]
}

EXPECTED_PRIMARY_JOBS={
    "1a2c20a965e-49c7-168c6":1,
    "1a2c215f356-49c7-16aa0":1,
    "1a2c217eff0-49c7-16af4":1,
    "1a2c21db51e-49c7-16c04":0,
    "1a2c224f9eb-49c7-16d12":0,
    "1a2c2265d43-49c7-16d56":0,
    "1a2c2275ef2-49c7-16d87":0,
    "1a2c22c2d56-49c7-16e40":0,
    "1a2c2341807-49c7-16f07":0,
    "1a2c23bf7d0-49c7-17079":0,
    "1a2c23d93fb-49c7-170cb":1,
    "1a2c2409062-49c7-17153":0,
    "1a2c242996d-49c7-171aa":0,
    "1a2c24353b1-49c7-171cb":0,
    "1a2c245229d-49c7-1720f":0,
    "1a2c24777e6-49c7-1727c":0,
    "1a2c249b246-49c7-172dc":1,
    "1a2c24f9750-49c7-17397":2,
    "1a2c25240b0-49c7-17414":0,
    "1a2c25516f5-49c7-17497":0,
    "1a2c2567232-49c7-174d9":0,
    "1a2c25722f4-49c7-17501":2,
    "1a2c25947f0-49c7-1755e":0,
    "1a2c25b5253-49c7-175c1":0,
    "1a2c2600c85-49c7-17693":0,
    "1a2c260de81-49c7-176c8":0,
    "1a2c2621399-49c7-1770b":0,
    "1a2c2653a69-49c7-17784":0,
    "1a2c2663995-49c7-177c7":0,
    "1a2c26743e9-49c7-177f2":0,
    "1a2c26a9fdd-49c7-17882":0,
    "1a2c26efc0b-49c7-1793a":2,
    "1a2c26fd6d5-49c7-1794a":2,
    "1a2c2774e4b-49c7-17a5f":0,
    "1a2c2785589-49c7-17a7d":0,
    "1a2c278da03-49c7-17a8c":0
}

NATIVE_REPORT="native-r3/report.json"

PRODUCER_REPLAY_REPORT="producer-replay-r2/report.json"

ROOT_REPLAY_REPORT="root-replay-r2/report.json"

SHARED_INTEGRITY_REPORT="/home/qq/heptakernel-b6dee9659703/ordinary-toolchain-integrity-r1/report.json"

PUBLISHED_DOCUMENTATION=[18583,"b2d791ecbe6747717edbc28949e54b419bcf555ebd52010dd21e2a7e337cd85c"]

EXPECTED_NATIVE_COUNTS={
    "ordinary_calls":9813,
    "subject_calls":9813,
    "total_hia_calls":9816,
    "protected_calls":0,
    "incorrect_variant_calls":3,
    "linux_wrapper_calls":9816,
    "linux_getter_calls":9816,
    "linux_original_algorithm_entries":9328,
    "linux_warning_requests":0,
    "actual_native_entry_calls":29448,
    "actual_call_events":58896
}

EXPECTED_ORDINARY={
    "accepted":9325,
    "by_export":{
    "native_linux_mul_u64_add_u64_div_u64_v1":5371,
    "native_linux_mul_u64_u64_div_u64_roundup_v1":2222,
    "native_linux_mul_u64_u64_div_u64_v1":2220
},
    "calls":9813,
    "classifications":{
    "accepted-exact-max":330,
    "accepted-finite-quotient":5783,
    "accepted-saturated-max":2154,
    "accepted-zero-quotient":1058,
    "refused-zero-divisor":488
},
    "families":{
    "every-full-u64-bit-position":1274,
    "exact-max-vs-saturated-max":279,
    "fixed-literal":34,
    "fixed-seed-full-width":3000,
    "high-word-vs-divisor-boundary":1364,
    "low-addition-carry-boundary":379,
    "low-high-32-cross-products":1058,
    "small-exhaustive":2297,
    "zero-product-and-addend":128
},
    "original_entries":9325,
    "refused":488,
    "warning_requests":0
}

EXPECTED_PHASES={
    "incorrect-HIA":3,
    "incorrect-getter":3,
    "incorrect-wrapper":3,
    "ordinary-HIA":9813,
    "ordinary-getter":9813,
    "ordinary-wrapper":9813
}

EXPECTED_SAVED_COUNTS={
    "saved_ordinary_calls":9813,
    "saved_protected_calls":0,
    "saved_incorrect_calls":3,
    "saved_total_hia_calls":9816,
    "saved_linux_wrapper_calls":9816,
    "saved_linux_getter_calls":9816,
    "saved_original_algorithm_entries":9328,
    "saved_warning_requests":0,
    "saved_actual_native_entry_calls":29448,
    "saved_actual_call_events":58896,
    "static_builds_recomputed":4,
    "static_export_paths_recomputed":12,
    "original_C_dependency_files":15,
    "new_subject_calls":0,
    "new_linux_wrapper_calls":0,
    "new_linux_getter_calls":0,
    "new_compiler_calls":0,
    "new_library_loads":0,
    "malformed_record_rejections":70
}

CORRECTED_READER={
    "path":"tests/replay_linux_muladd_div_v1_r2.py",
    "bytes":18824,
    "sha256":"f44c8e4ddc8f6ab2a50d0bfa1064bff2e1e2277fb287da3dead777d1c985c565",
    "git_blob":"5344c516d5c7be9d699e6b3164f9018838ceb001"
}

CORRECTED_MAKE={
    "path":"tools/linux_muladd_div_v1_replay_r2.mk",
    "bytes":495,
    "sha256":"6d07bf28985c6d90c7441959c8958ec18f9b5feddc0b576d08f4dda33afca106",
    "git_blob":"d1982a9be656b4d9cc2f4e26a06fce407b80b6bf"
}

REPORTS_RETAINED_WITHOUT_GENERIC_WALK=["retainer-preparation-r1/source-preparation-plan-r2.json"]

def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def dumps(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
def strict(raw):
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError("Duplicate key")
            value[key]=item
        return value
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
def raw_regular(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError("Expected ordinary independently owned file: "+str(path))
    raw=path.read_bytes()
    after=path.lstat()
    if (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError("File changed while reading: "+str(path))
    return raw
def identity(path):
    raw=raw_regular(path)
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git(raw))
def save(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as stream:stream.write(raw)
def canonical(name):
    if type(name) is not str or not name.startswith("/") or name=="/" or "\0" in name:
        raise ValueError("Expected canonical absolute path")
    if any(part in ("",".","..") for part in name[1:].split("/")) or str(Path(name))!=name:
        raise ValueError("Noncanonical path component")
    return Path(name)
def require(value,message):
    if not value:raise ValueError(message)
def allowed_path(path,roots):
    canonical(str(path))
    require(path==path.resolve(),"Symlink in retained path")
    require(any(path.is_relative_to(root) for root in roots),"Path outside explicit evidence roots: "+str(path))
def verify_archive(path,expected_sha256=None):
    path=Path(path).resolve();original=identity(path)
    if expected_sha256 is not None:require(original["sha256"]==expected_sha256,"Archive SHA differs")
    objects=None;manifest=None;seen=set();total=0
    with tarfile.open(path,"r:xz") as archive:
        for index,member in enumerate(archive):
            require(member.type==tarfile.REGTYPE and member.isfile() and not member.pax_headers,
                    "Nonordinary archive member")
            require(member.name not in seen and member.uid==0 and member.gid==0 and
                    member.mtime==0 and member.mode==0o644,"Archive metadata differs")
            seen.add(member.name)
            if index==0:
                require(member.name=="manifest.json" and 0<member.size<=64*1024*1024,"Invalid first manifest")
                manifest=strict(archive.extractfile(member).read())
                require(manifest["schema"]==SCHEMA,"Wrong archive schema")
                roots=[canonical(name) for name in manifest["owned_roots"]]
                canonical(manifest["original_work_root"]);canonical(manifest["original_repository_root"])
                require(roots and len(set(roots))==len(roots),"Invalid owned roots")
                objects={}
                for name,row in manifest["files"].items():
                    p=canonical(name)
                    require(any(p.is_relative_to(root) for root in roots),"Logical file escapes roots")
                    require(set(row)=={"bytes","sha256","git_blob","object"} and
                            type(row["bytes"]) is int and row["bytes"]>=0,"Invalid file record")
                    require(re.fullmatch("[0-9a-f]{64}",row["sha256"]) and
                            re.fullmatch("[0-9a-f]{40}",row["git_blob"]),"Invalid file identities")
                    require(row["object"]=="objects/"+row["sha256"],"Wrong object name")
                    if row["object"] in objects:require(objects[row["object"]]==row,"Inconsistent shared payload")
                    objects[row["object"]]=row
                for name,row in manifest["system_prerequisites"].items():
                    require(canonical(name).is_relative_to(Path("/usr")) and row["path"]==name and
                            type(row["bytes"]) is int and row["bytes"]>=0 and
                            re.fullmatch("[0-9a-f]{64}",row["sha256"]),"Invalid system prerequisite")
                continue
            require(member.name in objects,"Unexpected archive object")
            row=objects[member.name];require(member.size==row["bytes"],"Wrong member size")
            stream=archive.extractfile(member);h=hashlib.sha256()
            g=hashlib.sha1(b"blob "+str(member.size).encode()+b"\0");size=0
            while True:
                chunk=stream.read(1024*1024)
                if not chunk:break
                h.update(chunk);g.update(chunk);size+=len(chunk)
            require(size==member.size and h.hexdigest()==row["sha256"] and
                    g.hexdigest()==row["git_blob"],"Payload identity differs")
            total+=size
    require(manifest is not None and seen=={"manifest.json",*objects},"Incomplete member set")
    require(identity(path)==original,"Archive changed during reading")
    return dict(schema=SCHEMA,status="PASS",archive=original,
                logical_files=len(manifest["files"]),unique_objects=len(objects),
                logical_bytes=sum(row["bytes"] for row in manifest["files"].values()),
                unique_bytes=total,all_members_read=True,extracted_files=0,
                new_target_calls=0,new_compiler_calls=0,qualification=manifest["qualification"])


def equal(actual,expected,message):
    require(dumps(actual)==dumps(expected),message)

def pinned(work,name,pins):
    raw=raw_regular(work/name);size,digest=pins[name]
    require(len(raw)==size and sha(raw)==digest,"Pinned observation differs: "+name)
    return strict(raw)

def nested_objects(value):
    result=[];seen=set();texts=set()
    def visit(item,depth):
        if depth>40:raise ValueError("Excessively nested process receipt")
        if isinstance(item,str):
            if item in texts or not item.lstrip().startswith(("{","[")):return
            texts.add(item)
            try:decoded=strict(item)
            except (ValueError,TypeError):return
            visit(decoded,depth+1)
        elif isinstance(item,dict):
            if id(item) in seen:return
            seen.add(id(item));result.append(item)
            for child in item.values():visit(child,depth+1)
        elif isinstance(item,list):
            for child in item:visit(child,depth+1)
    visit(value,0);return result

def assemble_process_channel(reads,channel,size):
    require(type(size) is int and size>=0,"Invalid complete original log size")
    chunks=[]
    for read in reads:
        row=read[channel]
        require(type(row.get("offset")) is int and type(row.get("size")) is int and
                type(row.get("next_offset")) is int and type(row.get("eof")) is bool,
                "Invalid original stream coordinates")
        raw=bytes.fromhex(row["bytes_hex"])
        require(0<=row["offset"]<=row["next_offset"]<=size and
                row["size"]==size and len(raw)==row["next_offset"]-row["offset"] and
                raw.decode("utf-8")==row["text"],
                "Original stream bytes or coordinates differ")
        require(not row["eof"] or row["next_offset"]==size,
                "Original EOF conflicts with complete terminal size")
        chunks.append((row["offset"],raw,row["eof"]))
    require(chunks,"Missing original process stream")
    merged=bytearray()
    for offset,raw,eof in sorted(chunks,key=lambda row:(row[0],-len(row[1]))):
        require(offset<=len(merged),"Gap in original process stream")
        overlap=min(len(raw),len(merged)-offset)
        require(bytes(merged[offset:offset+overlap])==raw[:overlap],
                "Conflicting overlap in original process stream")
        merged.extend(raw[overlap:])
    raw=bytes(merged)
    require(len(raw)==size and any(eof for _,_,eof in chunks),
            "Incomplete original process stream")
    return {"bytes":size,"sha256":sha(raw),"bytes_hex":raw.hex(),"text":raw.decode("utf-8"),
            "assembly":"Contiguous identical-overlap union of original bounded tool reads.",
            "original_read_count":len(chunks)}

def process_bindings(documents,expected_jobs):
    observed=[]
    for document in documents.values():observed.extend(nested_objects(document))
    starts={};statuses={};streams={}
    for row in observed:
        if isinstance(row.get("job"),dict) and isinstance(row["job"].get("id"),str):
            starts.setdefault(row["job"]["id"],[]).append(row)
        job=row.get("job_id")
        if not isinstance(job,str):continue
        if {"exit_code","output_complete","log_bytes"}<=set(row):
            statuses.setdefault(job,[]).append(row)
        if {"stdout","stderr"}<=set(row) and all(isinstance(row[k],dict) for k in ("stdout","stderr")):
            streams.setdefault(job,[]).append(row)
    verified={}
    for job,exit_code in expected_jobs.items():
        launch=[row for row in starts.get(job,[]) if row["job"].get("launch_state")=="launched"]
        final=[row for row in statuses.get(job,[])
               if row.get("output_complete") is True and row.get("exit_code")==exit_code
               and row.get("timed_out") is False
               and all(row["log_bytes"][channel]["seen"]==row["log_bytes"][channel]["stored"]
                       and row["log_synced"][channel] is True
                       and row["log_truncated"][channel] is False
                       and row["log_errors"][channel] is None
                       for channel in ("stdout","stderr"))]
        require(launch and final,"Missing complete required process: "+job)
        status=final[-1];reads=streams.get(job,[])
        require(reads,"Missing original stdout/stderr reads: "+job)
        assembled={channel:assemble_process_channel(reads,channel,status["log_bytes"][channel]["stored"])
                   for channel in ("stdout","stderr")}
        verified[job]={"start":launch[-1],"status":status,"original_output_reads":reads,
                       "verified_stream_assembly":assembled,"expected_exit_code":exit_code}
    all_final={}
    for job,rows in statuses.items():
        complete=[row for row in rows if row.get("output_complete") is True and type(row.get("exit_code")) is int]
        if complete:all_final[job]=complete[-1]
    return {"schema":"heptakernel.muladd-div-original-preparation-observations.v1",
            "verified_required_processes":verified,"observed_complete_terminal_statuses":all_final,
            "preserved_prior_nonzero_processes":{k:v for k,v in all_final.items() if v["exit_code"]!=0},
            "launches_without_complete_terminal_in_selected_documents":sorted(set(starts)-set(all_final)),
            "new_target_calls":0,"new_compiler_calls":0,
            "scope":"Original immutable process observations; prior failures are retained and are not relabeled as successes."}



def pointer_part(value):
    return value.replace("~","~0").replace("/","~1")
def pointer_value(document,pointer):
    require(pointer.startswith("/"),"A fixed nonempty JSON pointer is required")
    current=document
    for part in pointer[1:].split("/"):
        part=part.replace("~1","/").replace("~0","~")
        if isinstance(current,list):
            require(re.fullmatch("0|[1-9][0-9]*",part),"Invalid fixed list index")
            current=current[int(part)]
        else:
            require(isinstance(current,dict) and part in current,"Missing fixed schema field")
            current=current[part]
    return current
def relative_name(value):
    require(type(value) is str and value and not value.startswith("/") and
            all(p not in ("",".","..") for p in value.split("/")) and
            str(Path(value))==value,"Noncanonical relative inventory name")
    return value
def verify_source_publication(work,reports):
    repo=work/"repo"
    require(not os.path.lexists(repo/".git"),"The original workspace is a fixed-input snapshot, not a clone")
    ledgers=(reports["publication-source-only-r1.json"],reports["fixture-source-blobs-index-r1.json"])
    names=set()
    for ledger in ledgers:
        for row in ledger["files"]:
            name=relative_name(row["path"]);require(name not in names,"Duplicate source-only path")
            names.add(name);raw=raw_regular(repo/name)
            require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git(raw)==row["git_blob"],
                    "Frozen SOURCE_ONLY bytes differ")
    expected=set(ORIGINAL_SOURCE_PINS)-{
        "tests/test_linux_muladd_div_v1_native.py",
        "tests/replay_linux_muladd_div_v1.py","tools/linux_muladd_div_v1.mk"}
    require(names==expected and len(names)==22,"Original SOURCE_ONLY publication inventory differs")
    original=reports["root-independent-review-r1.json"]["source_publication"]
    require(original["commit"]==SOURCE_COMMIT and original["publication_stage"]=="SOURCE_ONLY" and
            original["files"]==22 and original["bytes"]==126648 and
            original["all_complete_bytes_equal"] is True,
            "Original root publication readback review differs")
    commit_reply=strict(raw_regular(work/"retainer-preparation-r1/source-commit-response.json"))
    commit=commit_reply["structuredContent"]["commit"]
    require(commit["sha"]==SOURCE_COMMIT and
            {row["filename"] for row in commit["files"]}==names,
            "Actual source commit metadata differs")
    old=work/"harness-source-r1/tests/test_linux_muladd_div_v1_native.py"
    current=repo/"tests/test_linux_muladd_div_v1_native.py"
    old_raw=raw_regular(old);current_raw=raw_regular(current)
    old_fragment=b"wrapper_entry_counter_observed=True,warning_request_counter_observed=True,"
    new_fragment=b"wrapper_entry_counter_observed=True,warning_upper_word_observed=True,\n           warning_request_counter_present=False,"
    require(old_raw.count(old_fragment)==1 and old_raw.replace(old_fragment,new_fragment)==current_raw,
            "The historical harness scope correction differs")
    require(len(old_raw)==40269 and sha(old_raw)==
            "41afe03ff5dd6b8d0bc3b0a866bb3ec641ee80142c6bfc79157fe355100c4fb5",
            "Historical full harness bytes differ")
    return {"commit":SOURCE_COMMIT,"stage":"SOURCE_ONLY","source_files":22,
            "complete_source_bytes":126648,
            "metadata_reply":identity(work/"retainer-preparation-r1/source-commit-response.json"),
            "original_root_readback_review":identity(work/"root-independent-review-r1.json"),
            "native_evidence_is_a_separate_publication":True,
            "source_only_credit_does_not_satisfy_native_qualification":True,
            "historical_harness":identity(old),"qualified_harness":identity(current),
            "only_reviewed_scope_metadata_changed":True}


class Collector:
    def __init__(self,work,reports):
        self.work=work
        self.repo=work/"repo"
        profiles=work.parent/"toolchains-v2/profiles"
        self.roots=(work,profiles/"core",profiles/"disjoint",
                    work.parent/"ordinary-toolchain-integrity-r1",
                    work.parent/"reciprocal-div-v1/publication-r1/repo/validation/native-linux-reciprocal-div-v1-20261228")
        self.files={};self.system={};self.objects={}
        self.relative={};self.historical={};self.relocated={}
        self.relative_expected={}
        self.historical_expected={}
        for document,rows in RELATIVE_FIELD_BINDINGS.items():
            for row in rows:
                key=(document,row["pointer"])
                require(key not in self.relative_expected,"Repeated relative field specification")
                value=pointer_value(reports[document],row["pointer"])
                require(value[row["field"]]==row["target"],
                        "Fixed relative schema field differs")
                self.relative_expected[key]=(row,value)
        for document,rows in HISTORICAL_EXTERNAL_FIELDS.items():
            for row in rows:
                key=(document,row["pointer"])
                require(key not in self.historical_expected,"Repeated historical field")
                value=pointer_value(reports[document],row["pointer"])
                require(value["path"]==row["path"] and value["bytes"]==row["bytes"] and
                        value["sha256"]==row["sha256"] and value["git_blob"]==
                        "23a1c1c3c6410a88015fa914c0d7f6bea5518e90",
                        "Historical external index observation differs")
                self.historical_expected[key]=(row,value)
        self.harness_expected={
            ("harness-preflight-r1.json",pointer) for pointer in HISTORICAL_HARNESS_FIELDS}
    def add(self,path,expected=None):
        path=canonical(str(path))
        require(path==path.resolve(),"Symlink in retained identity path")
        if path.is_relative_to(Path("/usr")):
            raw=path.read_bytes()
            row={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
            if expected is not None:
                require(all(row[key]==expected[key] for key in row),
                        "Changed pinned system prerequisite")
            if str(path) in self.system:
                equal(self.system[str(path)],row,"System prerequisite changed during retention")
            self.system[str(path)]=row
            return
        allowed_path(path,self.roots)
        raw=raw_regular(path)
        row={"bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw),
             "object":"objects/"+sha(raw)}
        if expected is not None:
            require(row["bytes"]==expected["bytes"] and row["sha256"]==expected["sha256"],
                    "Changed frozen identity: "+str(path))
            for key in ("git_blob","computed_git_blob"):
                if key in expected:require(row["git_blob"]==expected[key],
                                            "Changed frozen Git identity: "+str(path))
        if str(path) in self.files:
            equal(self.files[str(path)],row,"Retained file changed: "+str(path))
        self.files[str(path)]=row
        if row["sha256"] in self.objects:
            require(raw_regular(self.objects[row["sha256"]])==raw,"Payload collision")
        else:self.objects[row["sha256"]]=path
    def walk(self,document,value,pointer=""):
        if isinstance(value,dict):
            if {"bytes","sha256"}<=set(value) and ("path" in value or "local_path" in value):
                key=(document,pointer)
                if key in self.relative_expected:
                    specification,original=self.relative_expected[key]
                    equal(value,original,"Relative source field changed during retention")
                    name=relative_name(specification["target"])
                    target=self.repo/name
                    self.add(target,value)
                    self.relative[document+":"+pointer]={
                        "source_document":identity(self.work/document),
                        "json_pointer":pointer,"path_field":specification["field"],
                        "original_record":value,"verified_target":identity(target),
                        "resolution":"Only this pinned schema field resolves under the original frozen input snapshot."}
                elif key in self.historical_expected:
                    specification,original=self.historical_expected[key]
                    equal(value,original,"Historical external observation changed")
                    self.historical[document+":"+pointer]={
                        "source_document":identity(self.work/document),"json_pointer":pointer,
                        "original_record":value,
                        "role":"Historical external clone-source index observation.",
                        "current_file_read_or_copied":False,
                        "not_a_current_qualification_source_input":True}
                elif key in self.harness_expected:
                    expected_path=self.repo/"tests/test_linux_muladd_div_v1_native.py"
                    require(value["path"]==str(expected_path) and value["bytes"]==40269 and
                            value["sha256"]==
                            "41afe03ff5dd6b8d0bc3b0a866bb3ec641ee80142c6bfc79157fe355100c4fb5",
                            "Historical preflight harness field differs")
                    retained=self.work/"harness-source-r1/tests/test_linux_muladd_div_v1_native.py"
                    self.add(retained,value)
                    self.relocated[document+":"+pointer]={
                        "source_document":identity(self.work/document),"json_pointer":pointer,
                        "original_record":value,"retained_original_bytes":identity(retained),
                        "reason":"The full original harness was retained before its reviewed scope-metadata correction.",
                        "historical_path_field_rewritten":False,
                        "historical_source_claimed_equal_to_current":False}
                else:
                    require(type(value.get("path")) is str and Path(value["path"]).is_absolute(),
                            "Unbound relative or implicit source identity at "+document+":"+pointer)
                    self.add(value["path"],value)
            for name,child in value.items():
                self.walk(document,child,pointer+"/"+pointer_part(name))
        elif isinstance(value,list):
            for index,child in enumerate(value):
                self.walk(document,child,pointer+"/"+str(index))
    def finish_bindings(self):
        require(len(self.relative)==len(self.relative_expected),
                "Not every declared relative field was bound")
        require(len(self.historical)==len(self.historical_expected),
                "Not every historical external field was retained")
        require(len(self.relocated)==len(self.harness_expected)==3,
                "All three historical harness identity fields must remain explicit")


def historical_preparation(work,reports):
    repo=work/"repo"
    initial=reports["workspace-r4.json"]
    expanded=reports["qualification-dependencies-r1.json"]
    helper=reports["native-helper-inputs-r1.json"]
    require(initial["status"]=="PASS" and initial["baseline_file_count"]==41 and
            len(initial["baseline_files"])==41 and
            expanded["status"]=="PASS" and expanded["baseline_file_count"]==41 and
            expanded["union_file_count"]==49 and expanded["new_fixed_base_input_count"]==8 and
            len(expanded["all_fixed_inputs"])==49 and
            helper["status"]=="PASS" and helper["previous_fixed_input_count"]==49 and
            helper["union_fixed_input_count"]==50,
            "Historical 41-to-49-to-50 fixed-input stages differ")
    require(initial["complete_git_clone"] is False and initial["git_repository_present"] is False and
            expanded["complete_git_clone"] is False and expanded["git_repository_present"] is False,
            "The independent fixed-input snapshot was relabeled as a clone")
    fixed=expanded["all_fixed_inputs"]
    for name,row in fixed.items():
        path=repo/relative_name(name);raw=raw_regular(path)
        require(row["base_commit"]==BASE_COMMIT and row["base_git_blob"]==git(raw) and
                row["bytes"]==len(raw) and row["sha256"]==sha(raw),
                "A fixed snapshot input differs from its original base Git object")
    require(set(initial["baseline_files"])<=set(fixed) and
            set(fixed)-set(initial["baseline_files"])==set(expanded["new_fixed_base_inputs"]),
            "The eight-input qualification extension differs")
    gate=helper["added_gate_source"]
    require(gate["path"]==str(repo/"src/hia_view_prelink24.hepta") and
            gate["base_commit"]==BASE_COMMIT and
            gate["base_git_blob"]==git(raw_regular(repo/"src/hia_view_prelink24.hepta")),
            "The separate fixed gate-source addition differs")
    for name,value in (("workspace-r1.json","FAILED"),("workspace-r2.json","FAIL"),("workspace-r3.json","FAIL")):
        require(reports[name]["status"]==value,"A historical clone failure was relabeled")
    failure=reports["terminal-provenance/root-build-r1.json"]["verified_failure"]
    success=reports["terminal-provenance/root-build-r2.json"]["successful_build"]
    require(failure["status"]=="FAIL_BEFORE_GATE_COMPILATION" and failure["exit_code"]==1 and
            failure["subject_compiler_invocations"]==2 and failure["gate_compiler_invocations"]==0 and
            failure["subject_calls"]==0 and failure["subject_library_loads"]==0,
            "Failed correct-build attempt counters differ")
    require(success["status"]=="COMPILED" and success["subject_compiler_invocations"]==2 and
            success["gate_compiler_invocations"]==1 and success["subject_calls"]==0 and
            success["subject_library_loads"]==0,
            "Successful correct-build attempt counters differ")
    equal(reports["terminal-provenance/root-build-r2.json"]["preserved_failure"],failure,
          "The original failed-build identity was rewritten in the successful acquisition")
    preflight=reports["harness-preflight-r2.json"]
    require(preflight["status"]=="PASS" and preflight["closure_count"]==74 and
            preflight["actual_read_source_input_count"]==74 and
            preflight["scope_metadata_only_revision"] is True and
            preflight["reader_and_make_bytes_unchanged"] is True,
            "Corrected preflight scope or source closure differs")
    for name,row in preflight["actual_read_source_inputs"].items():
        raw=raw_regular(repo/relative_name(name))
        require(row["bytes"]==len(raw) and row["sha256"]==sha(raw) and row["git_blob"]==git(raw),
                "Current source bytes differ from the corrected preflight")
    loss=reports["input-loss-audit-r1.json"]
    restoration=reports["input-restoration-r1.json"]
    missing=["compatibility/hia-user-views-toolchain-lock.json",
             "compatibility/hia-vm-views-toolchain-lock.json",
             "src/hia_view_prelink.hepta","tools/check_stack_unsigned_core_arithmetic.py"]
    require(loss["expected_inputs"]==74 and loss["missing"]==missing and
            loss["unchanged_count"]==70 and loss["modified"]==[] and
            loss["native_r1_output_directory_exists"] is False,
            "The observed four-file disappearance incident differs")
    require(loss["attribution"]==
            "Unexplained file disappearance between prior successful checks and native import; no actor inferred.",
            "The disappearance was assigned an unsupported cause")
    require(restoration["status"]=="PASS" and restoration["fixed_commit"]==BASE_COMMIT and
            restoration["native_failure_job"]=="1a2c24f9750-49c7-17397" and
            len(restoration["restored"])==4 and len(restoration["all_74_current_inputs"])==74 and
            restoration["cause"]==
            "Not attributed; restore only absent files to the exact previously frozen Git/sha256 identities.",
            "Exact fixed-byte restoration or its stated scope differs")
    for value in (loss,restoration):
        require(value["new_compiler_calls"]==value["new_target_calls"]==0,
                "Data-only incident audit/restoration counters differ")
    require(restoration["public_entry_import_check"]["returncode"]==0 and
            restoration["public_entry_import_check"]["stderr_bytes"]==0,
            "The original import-only observation was not successful")
    import_failure=reports["terminal-provenance/root-native-r1-import-failure.json"]
    qualification_failure=reports["terminal-provenance/root-native-r2-qualification-input-failure.json"]
    require(import_failure["job"]=="1a2c24f9750-49c7-17397" and
            qualification_failure["job"]=="1a2c25722f4-49c7-17501",
            "The two failed native-entry attempts were merged or substituted")
    for value in (import_failure,qualification_failure):
        require(value["new_compiler_calls"]==value["new_target_calls"]==0,
                "Original pre-target failure acquisition counters differ")
    failed_report=reports["native-r2/report.json"]
    require(failed_report["status"]=="FAIL" and
            failed_report["phase_counts_observed"]=={} and failed_report["artifacts"]=={},
            "The second native-entry failure report was rewritten")
    return {
        "workspace_kind":"independent-fixed-input-snapshot",
        "complete_git_clone":False,"baseline_commit":BASE_COMMIT,
        "initial_fixed_inputs":41,"qualification_fixed_inputs":49,"gate_complete_fixed_inputs":50,
        "corrected_preflight_source_inputs":74,"preserved_failed_clone_attempts":3,
        "failed_correct_build":failure,"successful_correct_build":success,
        "earlier_native_entry_failures":{
            "import_failure":identity(work/"terminal-provenance/root-native-r1-import-failure.json"),
            "qualification_input_failure":identity(work/"terminal-provenance/root-native-r2-qualification-input-failure.json"),
            "second_failure_original_report":identity(work/"native-r2/report.json")},
        "source_input_loss_and_restoration":{
            "loss":identity(work/"input-loss-audit-r1.json"),
            "restoration":identity(work/"input-restoration-r1.json"),
            "missing_at_incident":4,"unchanged_at_incident":70,"modified_at_incident":0,
            "restored_exact_original_files":4,"cause_attributed":False},
        "source_preparation_plan":identity(work/"retainer-preparation-r1/source-preparation-plan-r2.json"),
        "source_preparation_plan_is_not_current_shared_profile_qualification":True}


def shared_recovery(work,reports):
    report=reports[SHARED_INTEGRITY_REPORT]
    require(report["status"]=="PASS_EXACT_HISTORICAL_RECOVERY" and
            report["required_count"]==35 and report["after_matching_count"]==35 and
            report["shared_extant_files_modified"]==0 and report["source_reports_unchanged"] is True and
            report["qualification_matches_existing_build_report"] is True and
            report["seed_self_body_equal"] is True,
            "Shared compiler input recovery differs from its exact historical qualification")
    expected=[str(work.parent/"toolchains-v2/profiles/disjoint/candidate"/name)
              for name in ("candidate-seed.hepta","candidate-self.hepta")]
    equal(report["shared_files_created"],expected,"Only the two recorded missing files may have been restored")
    for key in ("compiler_calls","native_calls","library_loads","guest_calls"):
        equal(report[key],0,"Shared recovery exceeded ordinary file/static validation scope")
    require(report["stopped_branches_touched"] is False,"Recovery scope changed")
    equal(report["qualification"],reports["build-r2/report.json"]["compiler_qualification"],
          "The restored qualification differs from the original successful build")
    before=identity(work.parent/"ordinary-toolchain-integrity-r1/required-files-before.json")
    require(all(before[key]==report["before_required_identity_audit"][key]
                for key in ("bytes","sha256","git_blob")),
            "The original pre-recovery inventory bytes differ")
    previous_manifest=strict(raw_regular(Path(report["manifest"]["path"])))
    require(len(report["member_bindings"])==2,"Both archive-to-source bindings are required")
    for row in report["member_bindings"]:
        require(row["original_path"] in expected,"Unexpected recovered shared source")
        original=previous_manifest["files"][row["original_path"]]
        require(original["object"]==row["archive_member"] and
                all(original[key]==row["identity"][key] for key in ("bytes","sha256","git_blob")),
                "The published prior archive member binding differs")
        current=identity(Path(row["original_path"]))
        require(all(current[key]==row["identity"][key] for key in ("bytes","sha256","git_blob")),
                "Recovered shared source bytes differ")
    return {
        "report":identity(Path(SHARED_INTEGRITY_REPORT)),
        "complete_recovery_root":str(work.parent/"ordinary-toolchain-integrity-r1"),
        "prior_archive":report["archive"],"prior_manifest":report["manifest"],
        "restored_original_paths":report["shared_files_created"],"required_inputs":35,
        "matching_inputs_after_recovery":35,"existing_shared_files_modified":0,
        "original_qualification_equal":True,"new_compiler_calls":0,"new_target_calls":0,
        "current_native_result_not_inferred_from_static_recovery":True}


def native_qualification(work,reports):
    native=reports[NATIVE_REPORT]
    require(native["schema"]=="heptakernel.linux-muladd-div-native.v1" and
            native["status"]=="PASS" and native["correct_build_reused"] is True,
            "Successful actual native qualification and build reuse are required")
    require(native["build_report"]["path"]==str(work/"build-r2/report.json"),
            "The original successful correct build must be reused")
    for key,value in EXPECTED_NATIVE_COUNTS.items():
        equal(native[key],value,"Actual native observation differs: "+key)
    equal(native["ordinary_summary"],EXPECTED_ORDINARY,"Actual ordinary summary differs")
    equal(native["phase_counts"],EXPECTED_PHASES,"Actual call phase counts differ")
    equal(native["phase_counts_observed"],EXPECTED_PHASES,"Retained event phase counts differ")
    scope=native["scope"]
    for key in ("default_runtime_adopted","physical_memory_operations",
                "counter_thread_safety_claimed","kernel_warning_output_integrated",
                "warning_request_counter_present"):
        require(scope[key] is False,"Qualification scope differs: "+key)
    require("warning_request_counter_observed" not in scope,
            "The corrected harness must not claim an actual WARN counter")
    for key in ("input_buffers","buffer_root_bytes","guard_bytes","protected_calls",
                "guest_calls","undefined_original_calls_on_refusal"):
        equal(scope[key],0,"Unexpected component execution scope")
    for key in ("original_C_userspace_only","wrapper_entry_counter_observed",
                "warning_upper_word_observed","serial_wrapper_getter_pairing",
                "legal_maximum_and_refusal_share_value","generic_LP64_only"):
        require(scope[key] is True,"Required ordinary scalar qualification boundary differs: "+key)
    require(scope["full_linux_acceptance"]=="HOLD" and scope["exact_numerator_bits"]==128 and
            scope["actual_C_dependency_files"]==15 and scope["original_entry_admission"]==
            "d>0 independently of returned value",
            "Original-C defined-domain or admission contract differs")
    equal(scope["scalar_argument_words_by_export"],
          {name:len(row["parameters"]) for name,row in EXPECTED_EXPORTS.items()},
          "Scalar ABI arities differ")
    require(len(native["inputs"])==74,"Frozen actual qualification source closure differs")
    for name,row in native["inputs"].items():
        name=relative_name(name)
        source=work/"repo"/name
        saved=Path(native["output"])/"source-inputs"/name
        raw=raw_regular(source)
        require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and
                raw==raw_regular(saved),"Saved native source input differs")
    reference=native["linux_reference"]
    require(reference["status"]=="PASS" and reference["exit_code"]==0 and
            reference["loaded_text_bound_to_elf"] is True and
            reference["upstream_commit"]=="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "Actual original-C compilation or loaded-text observation differs")
    host=reports["repo/compatibility/native-linux-muladd-div-v1-host-reference-lock.json"]
    dependencies=reference["dependency_manifest"]
    require(len(reference["files"])==dependencies["resolved_count"]==len(dependencies["inputs"])==15 and
            set(reference["files"])==set(dependencies["inputs"])==
            set(dependencies["relative_inputs"])==set(host["compile_input_layout"]),
            "The actual original-C dependency inventory is not the exact fifteen locked inputs")
    equal(reference["dependency_file"],dependencies["file"],
          "The raw compiler dependency-file identity differs")
    for name,row in dependencies["inputs"].items():
        name=relative_name(name)
        require(row["path"]==str(Path(reference["output"])/name),
                "Dependency identity path differs from the actual compile input")
        declaration=host["compile_input_layout"][name]
        raw=raw_regular(work/"repo"/relative_name(declaration["local_path"]))
        require(raw==raw_regular(Path(row["path"])) and len(raw)==declaration["bytes"] and
                sha(raw)==declaration["sha256"] and git(raw)==declaration["git_blob"],
                "Actual C input bytes differ from the original lock")
    for name in (PRODUCER_REPLAY_REPORT,ROOT_REPLAY_REPORT):
        value=reports[name]
        require(value["status"]=="PASS","Saved replay did not pass: "+name)
        for key,count in EXPECTED_SAVED_COUNTS.items():
            equal(value[key],count,"Saved replay observation differs: "+name+":"+key)
        equal(value["saved_by_export"],EXPECTED_ORDINARY["by_export"],
              "Saved per-export case counts differ")
        equal(value["saved_classifications"],EXPECTED_ORDINARY["classifications"],
              "Saved admission/result classifications differ")
        equal(value["scope"],scope,"Saved replay scope changed")
        guard=value["execution_guard"]
        require(len(guard["blocked_execution_probes"])==4 and
                len(guard["decoder_processes"])==4 and
                guard["decoder_processes"]==guard["decoder_posix_spawns"],
                "Original saved-reader execution guards or decoders differ")
    return native


def reader_revision(work,reports):
    canonical_name="tests/replay_linux_muladd_div_v1.py"
    old=work/"repo"/canonical_name
    corrected=work/"repo"/CORRECTED_READER["path"]
    temporary_make=work/"repo"/CORRECTED_MAKE["path"]
    old_raw=raw_regular(old);new_raw=raw_regular(corrected)
    before=b'    acquisition.same(set(category_rows),set(wanted_categories),"Shared-MAX coverage missing")\n'
    after=b'    acquisition.same(sorted(category_rows),sorted(wanted_categories),"Shared-MAX coverage missing")\n'
    require(old_raw.count(before)==1 and new_raw==old_raw.replace(before,after,1),
            "The complete reader revision is not exactly the approved single-line correction")
    for path,pin in ((corrected,CORRECTED_READER),(temporary_make,CORRECTED_MAKE)):
        actual=identity(path)
        require(all(actual[key]==pin[key] for key in ("bytes","sha256","git_blob")),
                "The actual corrected saved-reader source or Make bytes changed")
    published=ROOT/canonical_name
    require(raw_regular(published)==new_raw,
            "The canonical publication reader must equal the actually executed corrected reader")
    require(raw_regular(ROOT/"tools/linux_muladd_div_v1.mk")==
            raw_regular(work/"repo/tools/linux_muladd_div_v1.mk"),
            "The canonical public Make entry changed")
    revision=reports["reader-correction-r2/report.json"]
    require(revision["status"]=="PASS_EXACT_SINGLE_LINE_AND_FROZEN_INPUTS" and
            revision["original_comparison_TypeError_reproduced"] is True and
            revision["original_native_input_count"]==74 and
            revision["original_native_input_closure_unchanged"] is True and
            revision["original_native_report_unchanged"] is True and
            revision["original_reader_and_make_unchanged"] is True and
            revision["corrected_driver_in_original_native_input_closure"] is False and
            revision["sorted_comparison_check_count"]==22,
            "The original pure reader-revision observations differ")
    for key in ("corrected_reader_executed","native_harness_imported","original_C_executed","HIA_interpretation"):
        require(revision[key] is False,"The pure source check was relabeled as an execution")
    for key in ("new_compiler_calls","new_guest_calls","new_subject_library_loads","new_target_calls"):
        equal(revision[key],0,"The reader source-check scope differs")
    equal(revision["original_native_inputs_before"],revision["original_native_inputs_after"],
          "The source-check observation changed original inputs")
    for name in ("producer-replay-r1/report.json","root-replay-r1/report.json"):
        value=reports[name]
        require(value["status"]=="FAIL" and value["error"]==
                "TypeError('Object of type set is not JSON serializable')",
                "The original failed saved-reader attempt differs")
        expected=identity(old)
        equal(value["replay_driver"],{key:expected[key] for key in ("path","bytes","sha256")},
              "The failed replay did not use the original reader")
        require("malformed_record_rejections" not in value,
                "The failed replay was assigned a completed malformed-control count")
    expected=identity(corrected)
    for name in (PRODUCER_REPLAY_REPORT,ROOT_REPLAY_REPORT):
        equal(reports[name]["replay_driver"],
              {key:expected[key] for key in ("path","bytes","sha256")},
              "The successful replay did not bind the actual corrected driver")
    return {
        "original_reader":identity(old),"executed_corrected_reader":identity(corrected),
        "published_canonical_reader":identity(published),"temporary_replay_make":identity(temporary_make),
        "published_canonical_make":identity(ROOT/"tools/linux_muladd_div_v1.mk"),
        "complete_source_relation":"Exactly one set/set comparison line replaced with sorted/sorted; all other bytes equal.",
        "full_single_line_diff":revision["diff"],
        "original_native_74_input_snapshot_unchanged":True,
        "corrected_driver_was_outside_original_native_input_closure":True,
        "original_native_report_rewritten":False,
        "original_reader_was_not_replaced_in_runtime_snapshot":True,
        "published_reader_is_separately_qualified_saved_driver":True,
        "source_checks":identity(work/"reader-correction-r2/report.json"),
        "prior_failed_replays":[identity(work/name) for name in
                               ("producer-replay-r1/report.json","root-replay-r1/report.json")],
        "malformed_controls_not_completed_by_prior_failed_replays":True,
        "successful_replays":[identity(work/PRODUCER_REPLAY_REPORT),identity(work/ROOT_REPLAY_REPORT)],
        "new_native_calls_for_reader_correction":0}



def readme(summary,native):
    q=summary["qualification"]
    stacks=summary["per_export_stack"]
    lines=[
        "# Native HIA generic LP64 multiply/add/divide evidence",
        "",
        "Three scalar HIA exports reproduce the defined numerical behavior of the fixed Linux "
        "generic multiply-add-divide function and its divide/roundup macro adapters. All original "
        "raw u64 arguments remain in the saved journals. A zero divisor is refused before entering "
        "the original C function or evaluating the roundup adapter.",
        "",
        "UINT64_MAX is shared by zero-divisor refusal, an accepted exact maximum, and accepted "
        "saturation. Admission is determined by d > 0 and the separately observed original-entry "
        "counter. The returned value alone cannot identify admission.",
        "",
        "## Actual ordinary observations",
        "",
        f"Correct HIA calls: {q['ordinary_correct_HIA_calls']:,}. Incorrect-implementation calls: "
        f"{q['incorrect_HIA_calls']:,}. All HIA calls: {q['all_HIA_calls']:,}. The separately recorded "
        f"C wrapper and getter each have {q['C_wrapper_calls']:,} calls. The wrapper/getter observations "
        f"report {q['wrapper_observed_original_algorithm_entries']:,} original-algorithm entries.",
        "",
        f"The complete attempt/return event count is {q['actual_attempt_return_events']:,}. The "
        f"{q['aggregate_HIA_wrapper_getter_entry_calls']:,} aggregate machine-entry count combines "
        "HIA, C-wrapper and getter operations; it is not an HIA-only count.",
        "",
        "The getter's upper 32-bit word is observed as zero. This host wrapper has no WARN-request "
        "counter. Original report fields containing the legacy warning name remain byte preserved; "
        "the corrected scope and this package identify that field as the fixed upper word. No "
        "kernel warning delivery or concurrent counter safety is claimed.",
        "",
        "## Original C and static qualification",
        "",
        "All four complete original files at gregkh/linux commit "
        "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d are retained: lib/math/div64.c and "
        "the linux/math64.h, vdso/math64.h and asm-generic/div64.h headers. The original C is "
        "included unchanged once. Ten explicitly locked shims and the wrapper complete the exact "
        "15 compiler inputs. The actual -MD dependency file, compile command and streams, complete "
        "ELF, and loaded text are retained. The selected host is generic LP64 with native 128-bit "
        "integer support; no 32-bit or architecture-specific override qualification is inferred.",
        "",
        "The correct implementation and three single-site incorrect variants retain full HIA "
        "sources, both compiler outputs, objects, admission evidence and complete libraries. The "
        "variants drop an addition carry, drop the division remainder carry, or omit the roundup "
        "addend. The unchanged author also has 20 source-only malformed-template refusals. Those "
        "source checks are separate from actual native observations.",
        "",
        "| Export | Body bytes | Entry peak | Policy bytes | Limit |",
        "| --- | ---: | ---: | ---: | ---: |"]
    for name,row in stacks.items():
        lines.append(f"| {name} | {row['body_bytes']} | {row['entry_peak_bytes']} | "
                     f"{row['required_policy_bytes']} | {row['limit_bytes']} |")
    lines.extend([
        "",
        "Every retained variant preserves the original policy: three times the entry peak plus "
        "4,096 bytes, with a 65,536-byte limit.",
        "",
        f"Producer and independent root saved replays each pass four static builds, twelve export "
        f"paths, {q['malformed_record_rejections_each']} malformed-record refusals and four execution "
        "blocking probes. They perform no new subject, wrapper, getter, compiler or library-load "
        "calls. The complete 74-file original qualification snapshot is retained.",
        "",
        "## Earlier publication and failed attempts",
        "",
        "The 22 original source-only files were already published at HeptaKernel commit "
        "7bf635d2f0cf70bbdac3853049dfb46809346b84. That original event remains SOURCE_ONLY; "
        "this later native evidence has a separate publication identity. The original workspace "
        "is a fixed-input snapshot, not a complete Git clone.",
        "",
        "Three failed clone attempts remain intact. The fixed input set grew through the original "
        "41-file snapshot, the 49-file qualification expansion and the separate gate-source addition "
        "to 50 files. The first correct-build attempt had two actual subject compilations before "
        "failing on the absent gate source. The later successful build had two subject compilations "
        "and one gate compilation; the native campaign reuses that original successful build.",
        "",
        "Two earlier public native-entry attempts failed before compiler or component execution: "
        "one during import after four snapshot inputs disappeared, and one during qualification "
        "after two shared compiler source files disappeared. The failed reports and complete original "
        "process streams remain separate. The four snapshot files were restored from the same fixed "
        "Git objects, and both shared compiler files were restored from the exact previously published "
        "reciprocal evidence archive. All 74 snapshot inputs and all 35 required shared inputs were "
        "checked afterward. No actor or cause is assigned to the disappearances. The complete recovery "
        "evidence and previous archive/manifest are retained.",
        "",
        "The old harness and its original preflight are preserved. The reviewed revision changed "
        "only the inaccurate warning-counter scope label. All three historical identity fields "
        "explicitly bind the retained old bytes; they are not rewritten to claim equality with the "
        "new harness.",
        "",
        "## Saved-reader correction and publication",
        "",
        "Both first saved-replay attempts failed before completing malformed-record controls: "
        "the original reader passed Python sets to a JSON equality helper. The only source correction "
        "replaces set/set with sorted/sorted on that comparison line. Complete old and new sources, "
        "the single-line diff, the reproduced TypeError and 22 pure key-set equivalence checks remain "
        "in the archive.",
        "",
        "The native campaign still binds the original 74 input files, including the old reader and "
        "original Make file. The corrected driver was added under a separate r2 filename in the same "
        "runtime snapshot and independently identified in both successful r2 reports. Every old input "
        "identity remained checked. No native call was repeated for this repair.",
        "",
        "Publication maps the complete actually executed r2 bytes to the canonical reader filename "
        "in a separate staging directory. The canonical Make file is unchanged. The original runtime "
        "reader and reports remain historical evidence; they are not overwritten, and the final "
        "published reader is not claimed to have been an original native input.",
        "",
        "## Retained bytes and reader",
        "",
        "Archive SHA256: "+summary["archive"]["sha256"],
        "",
        f"Archive bytes: {summary['archive']['bytes']:,}. Logical files: {summary['logical_files']:,}. "
        f"Unique payloads: {summary['unique_objects']:,}.",
        "",
        "The content-addressed archive preserves complete original files, reports, journals, failed "
        "attempts, acquisitions and raw unsigned-integer text. Only explicitly named relative schema "
        "fields are resolved; generic relative identity paths remain refused. Historical external Git "
        "index observations remain metadata and are not silently read as current runtime inputs.",
        "",
        "Run the public retainer with --verify-archive and --expected-sha256 to read and verify every "
        "archive member without extraction or relocation. This mode checks complete retained bytes; "
        "it does not rerun the native campaign, original C or proof gates. /usr tools remain explicit "
        "pinned system prerequisites.",
        "",
        "Full Linux acceptance remains HOLD. This component does not establish default kernel "
        "adoption, guest execution, privileged memory operation, device integration or concurrent "
        "observation-counter safety.",
        ""])
    return "\n".join(lines)


def package(work,output):
    work=work.resolve();output=output.resolve()
    require(ROOT==work/"publication-r1/repo","Use the independent publication staging snapshot")
    require(output.is_relative_to(ROOT/"validation") and not output.exists(),
            "Use a fresh validation output under publication staging")
    reports={name:pinned(work,name,PINNED_REPORTS) for name in PINNED_REPORTS}
    for name,pin in ORIGINAL_SOURCE_PINS.items():
        raw=raw_regular(work/"repo"/name)
        require(len(raw)==pin["bytes"] and sha(raw)==pin["sha256"] and git(raw)==pin["git_blob"],
                "Frozen original source changed: "+name)
        if name not in ("docs/native-linux-muladd-div-v1.md","tests/replay_linux_muladd_div_v1.py"):
            require(raw==raw_regular(ROOT/name),"Publication changed qualified source bytes: "+name)
    doc=identity(ROOT/"docs/native-linux-muladd-div-v1.md")
    require([doc["bytes"],doc["sha256"]]==PUBLISHED_DOCUMENTATION,
            "Final reviewed documentation differs")
    preparation=historical_preparation(work,reports)
    source_publication=verify_source_publication(work,reports)
    recovery=shared_recovery(work,reports)
    native=native_qualification(work,reports)
    reader_lineage=reader_revision(work,reports)
    documents={name:pinned(work,name,PINNED_ACQUISITIONS) for name in PINNED_ACQUISITIONS}
    terminal=process_bindings(documents,EXPECTED_PRIMARY_JOBS)
    process_observations={
        "schema":"heptakernel.muladd-div-complete-process-documents.v1",
        "documents":{name:{"identity":identity(work/name),
                           "original_utf8":raw_regular(work/name).decode("utf-8")}
                     for name in PINNED_ACQUISITIONS},
        "original_unsigned_integer_text_preserved":True,"earlier_failed_attempts_retained":True,
        "new_target_calls":0,"new_compiler_calls":0,
        "scope":"Original immutable requests, API results, complete process streams and terminal states."}
    collection=Collector(work,reports)
    for name,value in reports.items():
        if name not in REPORTS_RETAINED_WITHOUT_GENERIC_WALK:
            collection.walk(name,value)
    for name in SOURCE_FILES:collection.add(ROOT/name)
    for name,pin in ORIGINAL_SOURCE_PINS.items():collection.add(work/"repo"/name,pin)
    required_folders={
        "build-r1","build-r2","terminal-provenance","retainer-preparation-r1",
        "failed-public-fetch-r1","failed-local-clone-r2","failed-depth-one-clone-r3",
        "preparation-r4","preparation-r5","preparation-r6","harness-source-r1","reader-correction-r2",
        "producer-replay-r1","root-replay-r1","native-r2",
        Path(NATIVE_REPORT).parts[0],Path(PRODUCER_REPLAY_REPORT).parts[0],
        Path(ROOT_REPLAY_REPORT).parts[0]}
    for folder in required_folders:
        require((work/folder).is_dir(),"Missing complete evidence folder: "+folder)
    retained_folders=[]
    for directory in sorted(work.iterdir()):
        if not directory.is_dir() or directory.name in ("repo","publication-r1"):continue
        require(not directory.is_symlink(),"Symlink in acquisition directory")
        retained_folders.append(directory.name)
        for path in sorted(directory.rglob("*")):
            require(not path.is_symlink(),"Symlink in acquisition evidence")
            if path.is_file():collection.add(path)
    for path in sorted(work.iterdir()):
        if path.is_file():collection.add(path)
    profiles=work.parent/"toolchains-v2/profiles"
    for name in ("core","disjoint"):
        require((profiles/name).is_dir(),"Missing retained compiler profile")
        for path in sorted((profiles/name).rglob("*")):
            require(not path.is_symlink(),"Symlink in retained compiler profile")
            if path.is_file():collection.add(path)
    shared=work.parent/"ordinary-toolchain-integrity-r1"
    require(shared.is_dir(),"Missing complete shared-profile recovery evidence")
    for path in sorted(shared.rglob("*")):
        require(not path.is_symlink(),"Symlink in shared-profile recovery evidence")
        if path.is_file():collection.add(path)
    paths=[Path(native["build_report"]["path"])]+[Path(row["build"]["path"]) for row in native["controls"]]
    require(len(paths)==len(set(paths))==4,"The correct and three incorrect builds are required")
    builds=[]
    for index,path in enumerate(paths):
        build=strict(raw_regular(path))
        variant="correct" if index==0 else native["controls"][index-1]["variant"]
        require(build["status"]=="COMPILED" and build["subject_calls"]==0 and
                variant in EXPECTED_VARIANTS and build["source"]["sha256"]==EXPECTED_VARIANTS[variant],
                "A retained static build or variant identity differs")
        equal(build["stack"],EXPECTED_STACK,"Static stack identity differs")
        equal(build["exports"],EXPECTED_EXPORTS,"Static export ABI identity differs")
        collection.walk(str(path.relative_to(work)),build)
        link=path.parent/"link.json"
        collection.walk(str(link.relative_to(work)),strict(raw_regular(link)))
        builds.append({"variant":variant,"report":identity(path),"source":build["source"],
                       "stack":build["stack"],"exports":build["exports"]})
    for name,row in native["inputs"].items():collection.add(work/"repo"/relative_name(name),row)
    collection.finish_bindings()


    source_binding={
        "original_source_pins":ORIGINAL_SOURCE_PINS,"qualification_inputs":74,
        "qualification_input_snapshot":str(Path(native["output"])/"source-inputs"),
        "original_source_only_publication":source_publication,
        "native_evidence_publication_is_separate":True,
        "native_evidence_commit_not_fabricated_before_publication":True,
        "original_qualified_source_bytes_unchanged":True,
        "published_reader_revision":reader_lineage,
        "published_reader_claimed_identical_to_original_native_input":False,
        "historical_preflight_source_was_not_rewritten":True,
        "original_source_only_documentation":identity(work/"repo/docs/native-linux-muladd-div-v1.md"),
        "published_documentation":doc,"saved_replays_bind_original_frozen_snapshot":True,
        "saved_replay_reexecuted_by_retainer":False}
    qualified={
        "ordinary_correct_HIA_calls":native["ordinary_calls"],
        "incorrect_HIA_calls":native["incorrect_variant_calls"],"all_HIA_calls":native["total_hia_calls"],
        "C_wrapper_calls":native["linux_wrapper_calls"],"C_getter_calls":native["linux_getter_calls"],
        "wrapper_observed_original_algorithm_entries":native["linux_original_algorithm_entries"],
        "observed_getter_upper_word_sum":native["linux_warning_requests"],
        "actual_warning_request_counter_present":False,
        "original_report_warning_field_names_preserved":True,
        "actual_attempt_return_events":native["actual_call_events"],
        "aggregate_HIA_wrapper_getter_entry_calls":native["actual_native_entry_calls"],
        "aggregate_entry_count_is_not_an_HIA_only_count":True,
        "ordinary_summary":native["ordinary_summary"],"phase_counts":native["phase_counts"],
        "producer_and_root_saved_replays":2,"static_builds_each":4,"static_export_paths_each":12,
        "malformed_record_rejections_each":reports[ROOT_REPLAY_REPORT]["malformed_record_rejections"],
        "execution_blocking_probes_each":4,"actual_C_dependency_files":15,
        "source_only_malformed_template_rejections":20,
        "new_target_calls_in_retainer":0,"new_compiler_calls_in_retainer":0}
    manifest={
        "schema":SCHEMA,"files":collection.files,"system_prerequisites":collection.system,
        "owned_roots":list(map(str,collection.roots)),"original_work_root":str(work),
        "original_repository_root":str(work/"repo"),"publication_repository_root":str(ROOT),
        "qualification":qualified,"scope":native["scope"],"source_binding":source_binding,
        "historical_preparation":preparation,"shared_profile_recovery":recovery,
        "retained_folders":retained_folders,
        "relative_field_bindings":collection.relative,
        "historical_external_observations":collection.historical,
        "historical_harness_identity_bindings":collection.relocated,
        "generic_relative_identity_paths_allowed":False,
        "historical_missing_observations_not_rewritten_as_present":True,
        "all_original_reports_pinned":PINNED_REPORTS,
        "all_original_acquisitions_pinned":PINNED_ACQUISITIONS,"static_builds":builds,
        "portability":"Complete owned bytes with original paths; /usr tools remain pinned prerequisites. No extraction or relocation.",
        "archive_reader_scope":"Full member identities only. No target, compiler, C/getter, library load or original proof-gate reexecution."}
    output.mkdir(parents=True,exist_ok=False)
    manifest_raw=dumps(manifest);save(output/"manifest.json",manifest_raw)
    archive=output/"evidence.tar.xz"
    with tarfile.open(archive,"x:xz",preset=6,format=tarfile.USTAR_FORMAT) as stream:
        entries=[("manifest.json",None,manifest_raw)]+[
            ("objects/"+key,collection.objects[key],None) for key in sorted(collection.objects)]
        for name,path,inline in entries:
            raw=inline if path is None else raw_regular(path)
            if path is not None:require(sha(raw)==name[8:],"Payload changed before packing")
            info=tarfile.TarInfo(name)
            info.size=len(raw);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
            stream.addfile(info,io.BytesIO(raw))
    verified=verify_archive(archive)
    for name,row in collection.files.items():
        raw=raw_regular(Path(name))
        require(len(raw)==row["bytes"] and sha(raw)==row["sha256"],
                "Owned original changed during retention")
    save(output/"native-report.json",raw_regular(work/NATIVE_REPORT))
    save(output/"saved-replay-report.json",raw_regular(work/PRODUCER_REPLAY_REPORT))
    save(output/"process-observations.json",dumps(process_observations))
    save(output/"terminal-statuses.json",dumps(terminal))


    stacks={name:{"body_bytes":row["body_bytes"],"entry_peak_bytes":row["body_bytes"]+8,
                  "required_policy_bytes":row["required_stack_bytes"],"limit_bytes":65536}
            for name,row in EXPECTED_STACK.items()}
    require(all(row["entry_peak_bytes"]*3+4096==row["required_policy_bytes"]<=65536
                for row in stacks.values()),"The original stack policy changed")
    summary=dict(verified,manifest=identity(output/"manifest.json"),
                 source_files={name:identity(ROOT/name) for name in SOURCE_FILES},
                 all_four_static_builds=builds,per_export_stack=stacks,
                 native_report=identity(work/NATIVE_REPORT),
                 producer_saved_replay=identity(work/PRODUCER_REPLAY_REPORT),
                 root_saved_replay=identity(work/ROOT_REPLAY_REPORT),
                 source_binding=source_binding,historical_preparation=preparation,
                 shared_profile_recovery=recovery,
                 scope=native["scope"],all_owned_originals_unchanged=True,
                 explicit_relative_field_bindings=len(collection.relative),
                 historical_external_observations=len(collection.historical),
                 historical_harness_identity_bindings=len(collection.relocated),
                 required_process_bindings=len(terminal["verified_required_processes"]),
                 archive_reader_reexecutes_qualification=False)
    save(output/"summary.json",dumps(summary))
    save(output/"README.md",readme(summary,native).encode("utf-8"))
    expected_artifacts={"manifest.json","evidence.tar.xz","native-report.json",
                        "saved-replay-report.json","process-observations.json",
                        "terminal-statuses.json","summary.json","README.md"}
    require({path.name for path in output.iterdir()}==expected_artifacts,
            "The eight-artifact publication inventory differs")
    def row(name,path):
        value=identity(path)
        return {"repository_path":name,"local_path":value["path"],"bytes":value["bytes"],
                "sha256":value["sha256"],"git_blob":value["git_blob"]}
    publication={
        "schema":"heptakernel.linux-muladd-div-publication.v1",
        "files":[row(name,ROOT/name) for name in SOURCE_FILES]+[
            row(str(path.relative_to(ROOT)),path) for path in sorted(output.iterdir())],
        "source_file_count":len(SOURCE_FILES),"artifact_count":8,
        "source_only_commit":SOURCE_COMMIT,"native_evidence_commit":None,
        "source_binding":source_binding,"all_local_paths_in_publication_staging":True,
        "git_refs_updated":0}
    save(work/"publication-r1/publication-inventory-r1.json",dumps(publication))
    print(json.dumps({key:value for key,value in summary.items()
                      if key not in ("source_files","scope","source_binding","qualification",
                                     "all_four_static_builds","historical_preparation","shared_profile_recovery")},sort_keys=True))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-archive",type=Path)
    parser.add_argument("--expected-sha256")
    args=parser.parse_args()
    if args.verify_archive:
        require(args.work is None and args.output is None,"Archive verification accepts no destination")
        print(json.dumps(verify_archive(args.verify_archive,args.expected_sha256),sort_keys=True))
    else:
        require(args.work is not None and args.output is not None and args.expected_sha256 is None,
                "Packaging requires --work and --output")
        package(args.work,args.output)
if __name__=="__main__":main()
