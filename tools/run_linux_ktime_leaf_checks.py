#!/usr/bin/env python3
"""Run one pinned Linux time leaf source/model suite in a fresh private stage."""
from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import importlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import sysconfig
import traceback
import unittest

SOURCE_COMMIT = "022573e669bf7903cffde2afdc11a3c57410c787"
SCHEMA = "heptakernel.linux-ktime-leaf-source-entry.v1"
IDENTITY_FIELDS = ("bytes", "mode", "sha256", "git_blob")
FORBIDDEN = {"subprocess.Popen", "os.system", "os.posix_spawn", "os.posix_spawnp",
             "os.exec", "os.fork", "os.forkpty", "pty.spawn",
             "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function"}
COMPONENTS = {
  "hweight": {
    "tests": [
      [
        "tests/test_linux_hweight_v1.py",
        "Controls",
        16
      ]
    ],
    "expected_vectors": 79700,
    "text_module": "linux_hweight_v1_text",
    "evidence_env": None,
    "evidence_kind": "hweight_bool_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-hweight-v1-abi.json",
      "compatibility/native-linux-hweight-v1-linux-source-lock.json",
      "docs/native-linux-hweight-v1.md",
      "src/linux_hweight_v1.hepta",
      "tests/fixtures/linux_hweight_v1/author-parent.py.txt",
      "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt",
      "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt",
      "tests/fixtures/linux_hweight_v1/literals.py.txt",
      "tests/fixtures/linux_hweight_v1/scalar-parent.hepta.txt",
      "tests/fixtures/linux_hweight_v1/typed-parent.py.txt",
      "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json",
      "tests/linux_hweight_v1_cases.py",
      "tests/linux_hweight_v1_reference.py",
      "tests/linux_hweight_v1_text.py",
      "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h",
      "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/hweight_locked/include/asm-generic/bitops/arch_hweight.h",
      "tests/linux_reference/hweight_locked/include/asm-generic/bitops/const_hweight.h",
      "tests/linux_reference/hweight_locked/include/asm-generic/bitops/hweight.h",
      "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/hweight_locked/include/linux/bitops.h",
      "tests/linux_reference/hweight_locked/include/linux/types.h",
      "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h",
      "tests/linux_reference/hweight_locked/include/uapi/linux/types.h",
      "tests/linux_reference/hweight_locked/lib/hweight.c",
      "tests/test_linux_hweight_v1.py",
      "tools/author_linux_hweight_v1.py"
    ],
    "expected_tests": 16,
    "source_commit": "fb50257fde6996eadb76a4e875bb69d26220eb4f"
  },
  "kstrtobool": {
    "tests": [
      [
        "tests/test_linux_kstrtobool_v1.py",
        "Controls",
        16
      ]
    ],
    "expected_vectors": 66052,
    "text_module": "linux_kstrtobool_v1_text",
    "evidence_env": None,
    "evidence_kind": "hweight_bool_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-kstrtobool-v1-abi.json",
      "compatibility/native-linux-kstrtobool-v1-linux-source-lock.json",
      "src/linux_kstrtobool_v1.hepta",
      "tests/fixtures/linux_kstrtobool_v1/typed-parent.py.txt",
      "tests/linux_kstrtobool_v1_cases.py",
      "tests/linux_kstrtobool_v1_reference.py",
      "tests/linux_kstrtobool_v1_text.py",
      "tests/linux_reference/kstrtobool_locked/include/linux/errno.h",
      "tests/linux_reference/kstrtobool_locked/include/linux/kstrtox.h",
      "tests/linux_reference/kstrtobool_locked/include/linux/stddef.h",
      "tests/linux_reference/kstrtobool_locked/include/linux/types.h",
      "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno-base.h",
      "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno.h",
      "tests/linux_reference/kstrtobool_locked/include/uapi/linux/errno.h",
      "tests/linux_reference/kstrtobool_locked/lib/kstrtox.c",
      "tests/test_linux_kstrtobool_v1.py",
      "tools/author_linux_kstrtobool_v1.py"
    ],
    "expected_tests": 16,
    "source_commit": "fb50257fde6996eadb76a4e875bb69d26220eb4f"
  },
  "kstrtoll": {
    "tests": [
      [
        "tests/test_linux_kstrtoll_v1.py",
        "Controls",
        19
      ]
    ],
    "expected_vectors": 12764,
    "text_module": "linux_kstrtoll_v1_text",
    "evidence_env": None,
    "evidence_kind": "kstr_conversions_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-kstrtoll-v1-abi.json",
      "compatibility/native-linux-kstrtoll-v1-linux-source-lock.json",
      "src/linux_kstrtoll_v1.hepta",
      "tests/fixtures/linux_kstrtoll_v1/hia-parent.hepta.txt",
      "tests/fixtures/linux_kstrtoll_v1/typed-parent.py.txt",
      "tests/linux_kstrtoll_v1_cases.py",
      "tests/linux_kstrtoll_v1_reference.py",
      "tests/linux_kstrtoll_v1_text.py",
      "tests/linux_reference/kstrtoll_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/kstrtoll_locked/include/linux/args.h",
      "tests/linux_reference/kstrtoll_locked/include/linux/ctype.h",
      "tests/linux_reference/kstrtoll_locked/include/linux/errno.h",
      "tests/linux_reference/kstrtoll_locked/include/linux/kstrtox.h",
      "tests/linux_reference/kstrtoll_locked/include/linux/overflow.h",
      "tests/linux_reference/kstrtoll_locked/include/linux/types.h",
      "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/errno-base.h",
      "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/errno.h",
      "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/types.h",
      "tests/linux_reference/kstrtoll_locked/include/uapi/linux/errno.h",
      "tests/linux_reference/kstrtoll_locked/include/uapi/linux/types.h",
      "tests/linux_reference/kstrtoll_locked/lib/ctype.c",
      "tests/linux_reference/kstrtoll_locked/lib/kstrtox.c",
      "tests/linux_reference/kstrtoll_locked/lib/kstrtox.h",
      "tests/linux_reference/kstrtoll_locked/lib/test-kstrtox.c",
      "tests/test_linux_kstrtoll_v1.py",
      "tools/author_linux_kstrtoll_v1.py"
    ],
    "expected_tests": 19,
    "source_commit": "fcb6944cc3db143cd5380722760fc877704ba921"
  },
  "kstrto32": {
    "tests": [
      [
        "tests/test_linux_kstrto32_v1.py",
        "Controls",
        22
      ]
    ],
    "expected_vectors": 18670,
    "text_module": "linux_kstrto32_v1_text",
    "evidence_env": None,
    "evidence_kind": "kstr_conversions_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-kstrto32-v1-abi.json",
      "compatibility/native-linux-kstrto32-v1-linux-source-lock.json",
      "src/linux_kstrto32_v1.hepta",
      "tests/fixtures/linux_kstrto32_v1/signed-hia-parent.hepta.txt",
      "tests/fixtures/linux_kstrto32_v1/typed-parent.py.txt",
      "tests/fixtures/linux_kstrto32_v1/unsigned-hia-parent.hepta.txt",
      "tests/linux_kstrto32_v1_cases.py",
      "tests/linux_kstrto32_v1_reference.py",
      "tests/linux_kstrto32_v1_text.py",
      "tests/linux_reference/kstrto32_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/kstrto32_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/kstrto32_locked/include/linux/args.h",
      "tests/linux_reference/kstrto32_locked/include/linux/ctype.h",
      "tests/linux_reference/kstrto32_locked/include/linux/errno.h",
      "tests/linux_reference/kstrto32_locked/include/linux/kstrtox.h",
      "tests/linux_reference/kstrto32_locked/include/linux/overflow.h",
      "tests/linux_reference/kstrto32_locked/include/linux/types.h",
      "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno-base.h",
      "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno.h",
      "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/types.h",
      "tests/linux_reference/kstrto32_locked/include/uapi/linux/errno.h",
      "tests/linux_reference/kstrto32_locked/include/uapi/linux/types.h",
      "tests/linux_reference/kstrto32_locked/lib/ctype.c",
      "tests/linux_reference/kstrto32_locked/lib/kstrtox.c",
      "tests/linux_reference/kstrto32_locked/lib/kstrtox.h",
      "tests/linux_reference/kstrto32_locked/lib/test-kstrtox.c",
      "tests/test_linux_kstrto32_v1.py",
      "tools/author_linux_kstrto32_v1.py"
    ],
    "expected_tests": 22,
    "source_commit": "fcb6944cc3db143cd5380722760fc877704ba921"
  },
  "kstrtoull": {
    "tests": [
      [
        "tests/test_linux_kstrtoull_v1.py",
        "Controls",
        14
      ]
    ],
    "expected_vectors": 6351,
    "text_module": "linux_kstrtoull_v1_text",
    "evidence_env": None,
    "evidence_kind": "kstrtoull_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-kstrtoull-v1-abi.json",
      "compatibility/native-linux-kstrtoull-v1-linux-source-lock.json",
      "src/linux_kstrtoull_v1.hepta",
      "tests/fixtures/linux_kstrtoull_v1/typed-parent.py.txt",
      "tests/linux_kstrtoull_v1_cases.py",
      "tests/linux_kstrtoull_v1_reference.py",
      "tests/linux_kstrtoull_v1_text.py",
      "tests/linux_reference/kstrtoull_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/kstrtoull_locked/include/linux/args.h",
      "tests/linux_reference/kstrtoull_locked/include/linux/ctype.h",
      "tests/linux_reference/kstrtoull_locked/include/linux/errno.h",
      "tests/linux_reference/kstrtoull_locked/include/linux/kstrtox.h",
      "tests/linux_reference/kstrtoull_locked/include/linux/overflow.h",
      "tests/linux_reference/kstrtoull_locked/include/linux/types.h",
      "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/errno-base.h",
      "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/errno.h",
      "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/types.h",
      "tests/linux_reference/kstrtoull_locked/include/uapi/linux/errno.h",
      "tests/linux_reference/kstrtoull_locked/include/uapi/linux/types.h",
      "tests/linux_reference/kstrtoull_locked/lib/ctype.c",
      "tests/linux_reference/kstrtoull_locked/lib/kstrtox.c",
      "tests/linux_reference/kstrtoull_locked/lib/kstrtox.h",
      "tests/linux_reference/kstrtoull_locked/lib/test-kstrtox.c",
      "tests/test_linux_kstrtoull_v1.py",
      "tools/author_linux_kstrtoull_v1.py"
    ],
    "expected_tests": 14,
    "source_commit": "26cb28a62d0de1dd3aec6d1ab337b019046f8dfd"
  },
  "ktime_order": {
    "tests": [
      [
        "tests/test_linux_ktime_order_v1_models.py",
        "KtimeOrderTests",
        19
      ]
    ],
    "expected_vectors": 8475,
    "text_module": "linux_ktime_order_v1_text",
    "evidence_env": "",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-jiffies64-v1-abi.json",
      "compatibility/native-linux-ktime-order-v1-abi.json",
      "compatibility/native-linux-ktime-order-v1-linux-source-lock.json",
      "docs/native-linux-ktime-order-v1.md",
      "src/linux_ktime_order_v1.hepta",
      "src/linux_time64_values_v1.hepta",
      "tests/linux_ktime_order_v1_cases.py",
      "tests/linux_ktime_order_v1_reference.py",
      "tests/linux_ktime_order_v1_text.py",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/test_linux_ktime_order_v1_models.py",
      "tools/author_linux_ktime_order_v1.py"
    ],
    "expected_tests": 19
  },
  "ktime_set": {
    "tests": [
      [
        "tests/test_linux_ktime_set_v1.py",
        "KtimeSetTests",
        14
      ]
    ],
    "expected_vectors": 9498,
    "text_module": "linux_ktime_set_v1_text",
    "evidence_env": "",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-ktime-set-v1-abi.json",
      "compatibility/native-linux-ktime-set-v1-linux-source-lock.json",
      "docs/native-linux-ktime-set-v1.md",
      "src/linux_ktime_order_v1.hepta",
      "src/linux_ktime_set_v1.hepta",
      "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
      "tests/linux_ktime_set_v1_cases.py",
      "tests/linux_ktime_set_v1_reference.py",
      "tests/linux_ktime_set_v1_text.py",
      "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
      "tests/linux_reference/ktime_delta_locked/Makefile",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/time64_locked/include/linux/time64.h",
      "tests/test_linux_ktime_set_v1.py",
      "tools/author_linux_ktime_set_v1.py"
    ],
    "expected_tests": 14
  },
  "ktime_add_safe": {
    "tests": [
      [
        "tests/test_linux_ktime_add_safe_v1.py",
        "KtimeAddSafeTests",
        14
      ]
    ],
    "expected_vectors": 12033,
    "text_module": "linux_ktime_add_safe_v1_text",
    "evidence_env": "HEPTA_KTIME_ADD_SAFE_EVIDENCE",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-ktime-add-safe-v1-abi.json",
      "compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json",
      "docs/native-linux-ktime-add-safe-v1.md",
      "src/linux_ktime_add_safe_v1.hepta",
      "src/linux_ktime_order_v1.hepta",
      "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
      "tests/linux_ktime_add_safe_v1_cases.py",
      "tests/linux_ktime_add_safe_v1_reference.py",
      "tests/linux_ktime_add_safe_v1_text.py",
      "tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/time64_locked/include/linux/time64.h",
      "tests/test_linux_ktime_add_safe_v1.py",
      "tools/author_linux_ktime_add_safe_v1.py"
    ],
    "expected_tests": 14
  },
  "ktime_delta": {
    "tests": [
      [
        "tests/test_author_linux_ktime_delta_v1.py",
        "DeltaSource",
        12
      ],
      [
        "tests/test_linux_ktime_delta_v1_models.py",
        "DeltaModels",
        14
      ]
    ],
    "expected_vectors": 3314,
    "text_module": "",
    "evidence_env": "",
    "evidence_kind": "delta_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-ktime-delta-v1-abi.json",
      "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json",
      "compatibility/native-linux-ktime-units-v1-abi.json",
      "docs/native-linux-ktime-delta-v1.md",
      "src/linux_ktime_delta_v1.hepta",
      "src/linux_ktime_units_v1.hepta",
      "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt",
      "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt",
      "tests/linux_ktime_delta_v1_cases.py",
      "tests/linux_ktime_delta_v1_interpreter.py",
      "tests/linux_ktime_delta_v1_reference.py",
      "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
      "tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst",
      "tests/linux_reference/ktime_delta_locked/Makefile",
      "tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_delta_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_delta_locked/include/linux/types.h",
      "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_delta_locked/include/vdso/time64.h",
      "tests/test_author_linux_ktime_delta_v1.py",
      "tests/test_linux_ktime_delta_v1_models.py",
      "tools/author_linux_ktime_delta_v1.py"
    ],
    "expected_tests": 26
  },
  "clocksource_delta": {
    "tests": [
      [
        "tests/test_linux_clocksource_delta_v1.py",
        "ClocksourceDeltaTests",
        9
      ]
    ],
    "expected_vectors": 19900,
    "text_module": "linux_clocksource_delta_v1_text",
    "evidence_env": "",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-clocksource-delta-v1-abi.json",
      "compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json",
      "docs/native-linux-clocksource-delta-v1.md",
      "src/linux_clocksource_delta_v1.hepta",
      "src/linux_ktime_order_v1.hepta",
      "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
      "tests/linux_clocksource_delta_v1_cases.py",
      "tests/linux_clocksource_delta_v1_reference.py",
      "tests/linux_clocksource_delta_v1_text.py",
      "tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/test_linux_clocksource_delta_v1.py",
      "tools/author_linux_clocksource_delta_v1.py"
    ],
    "expected_tests": 9
  },
  "clocksource_cyc2ns": {
    "tests": [
      [
        "tests/test_linux_clocksource_cyc2ns_v1.py",
        "ClocksourceCyc2nsTests",
        14
      ]
    ],
    "expected_vectors": 4964,
    "text_module": "linux_clocksource_cyc2ns_v1_text",
    "evidence_env": "",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json",
      "compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json",
      "docs/native-linux-clocksource-cyc2ns-v1.md",
      "src/linux_clocksource_cyc2ns_v1.hepta",
      "src/linux_time64_values_v1.hepta",
      "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
      "tests/linux_clocksource_cyc2ns_v1_cases.py",
      "tests/linux_clocksource_cyc2ns_v1_reference.py",
      "tests/linux_clocksource_cyc2ns_v1_text.py",
      "tests/linux_clocksource_delta_v1_text.py",
      "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/test_linux_clocksource_cyc2ns_v1.py",
      "tools/author_linux_clocksource_cyc2ns_v1.py"
    ],
    "expected_tests": 14,
    "source_commit": "f955b63efb95b891090e258785383ce2fcad6728"
  },
  "clock_mult_shift": {
    "tests": [
      [
        "tests/test_author_linux_clock_mult_shift_v1.py",
        "ClockMultShiftAuthorControls",
        10
      ],
      [
        "tests/test_linux_clock_mult_shift_v1.py",
        "ClockMultShiftControls",
        14
      ]
    ],
    "expected_vectors": 2178,
    "text_module": "linux_clock_mult_shift_v1_text",
    "evidence_env": "HEPTA_CLOCK_MULT_CONTROL_WORK",
    "evidence_kind": "mult_shift_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-clock-mult-shift-v1-abi.json",
      "compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json",
      "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json",
      "docs/native-linux-clock-mult-shift-v1.md",
      "src/linux_clock_mult_shift_v1.hepta",
      "tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt",
      "tests/linux_clock_mult_shift_v1_cases.py",
      "tests/linux_clock_mult_shift_v1_reference.py",
      "tests/linux_clock_mult_shift_v1_text.py",
      "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c",
      "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/test_author_linux_clock_mult_shift_v1.py",
      "tests/test_linux_clock_mult_shift_v1.py",
      "tools/author_linux_clock_mult_shift_v1.py"
    ],
    "expected_tests": 24,
    "source_commit": "af6e10858a9cce163da9afbdfb676c46fcf1adff"
  },
  "clocksource_limits": {
    "tests": [
      [
        "tests/test_author_linux_clocksource_limits_v1.py",
        "ClocksourceLimitsAuthorControls",
        10
      ],
      [
        "tests/test_linux_clocksource_limits_v1.py",
        "ClocksourceLimitsControls",
        16
      ]
    ],
    "expected_vectors": 4910,
    "text_module": "linux_clocksource_limits_v1_text",
    "evidence_env": "HEPTA_CLOCK_LIMITS_CONTROL_WORK",
    "evidence_kind": "limits_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-clocksource-limits-v1-abi.json",
      "compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json",
      "docs/native-linux-clocksource-limits-v1-draft.md",
      "docs/native-linux-clocksource-limits-v1-review.md",
      "docs/native-linux-clocksource-limits-v1.md",
      "src/linux_clocksource_limits_v1.hepta",
      "tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt",
      "tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt",
      "tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt",
      "tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt",
      "tests/linux_clocksource_limits_v1_cases.py",
      "tests/linux_clocksource_limits_v1_reference.py",
      "tests/linux_clocksource_limits_v1_text.py",
      "tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h",
      "tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h",
      "tests/linux_reference/clocksource_limits_locked/include/linux/types.h",
      "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h",
      "tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c",
      "tests/test_author_linux_clocksource_limits_v1.py",
      "tests/test_linux_clocksource_limits_v1.py",
      "tools/author_linux_clocksource_limits_v1.py"
    ],
    "expected_tests": 26,
    "source_commit": "4ef759d77e60c8cca551a38a84182d50e715d5a6"
  },
  "clockevent_delta2ns": {
    "tests": [
      [
        "tests/test_linux_clockevent_delta2ns_v1.py",
        "ClockeventDelta2nsControls",
        19
      ]
    ],
    "expected_vectors": 7278,
    "text_module": "linux_clockevent_delta2ns_v1_text",
    "evidence_env": "",
    "evidence_kind": "clockevent_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-clockevent-delta2ns-v1-abi.json",
      "compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json",
      "src/linux_clock_mult_shift_v1.hepta",
      "src/linux_clockevent_delta2ns_v1.hepta",
      "tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt",
      "tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt",
      "tests/linux_clockevent_delta2ns_v1_cases.py",
      "tests/linux_clockevent_delta2ns_v1_reference.py",
      "tests/linux_clockevent_delta2ns_v1_text.py",
      "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
      "tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h",
      "tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/test_linux_clockevent_delta2ns_v1.py",
      "tools/author_linux_clockevent_delta2ns_v1.py"
    ],
    "expected_tests": 19,
    "source_commit": "409d2744f1816f20276b6516d328558ab82154a5"
  },
  "nsecs_to_jiffies_hz": {
    "tests": [
      [
        "tests/test_linux_nsecs_to_jiffies_hz_v1.py",
        "NsecsToJiffiesHzControls",
        21
      ]
    ],
    "expected_vectors": 14828,
    "text_module": "linux_nsecs_to_jiffies_hz_v1_text",
    "evidence_env": None,
    "evidence_kind": "nsecs_jiffies_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-nsecs-to-jiffies-hz-v1-abi.json",
      "compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json",
      "src/linux_nsecs_to_jiffies_hz_v1.hepta",
      "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/clockevent_text.parent.py.txt",
      "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/linux_clock_mult_shift_v1.hepta.txt",
      "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/literal_goldens.py.txt",
      "tests/linux_nsecs_to_jiffies_hz_v1_cases.py",
      "tests/linux_nsecs_to_jiffies_hz_v1_reference.py",
      "tests/linux_nsecs_to_jiffies_hz_v1_text.py",
      "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
      "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h",
      "tests/linux_reference/time64_locked/kernel/time/time.c",
      "tests/test_linux_nsecs_to_jiffies_hz_v1.py",
      "tools/author_linux_nsecs_to_jiffies_hz_v1.py"
    ],
    "expected_tests": 21,
    "source_commit": "19b550485241f2966ebacbd75d9573d58379bf5e"
  },
  "jiffies64_to_units_hz": {
    "tests": [
      [
        "tests/test_linux_jiffies64_to_units_hz_v1.py",
        "Jiffies64ToUnitsHzControls",
        26
      ]
    ],
    "expected_vectors": 27122,
    "text_module": "linux_jiffies64_to_units_hz_v1_text",
    "evidence_env": None,
    "evidence_kind": "jiffies64_units_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json",
      "compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json",
      "src/linux_jiffies64_to_units_hz_v1.hepta",
      "tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1.hepta.txt",
      "tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1_text.py.txt",
      "tests/fixtures/linux_jiffies64_to_units_hz_v1/literal_goldens.py.txt",
      "tests/linux_jiffies64_to_units_hz_v1_cases.py",
      "tests/linux_jiffies64_to_units_hz_v1_reference.py",
      "tests/linux_jiffies64_to_units_hz_v1_text.py",
      "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
      "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
      "tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h",
      "tests/linux_reference/time64_locked/kernel/time/time.c",
      "tests/test_linux_jiffies64_to_units_hz_v1.py",
      "tools/author_linux_jiffies64_to_units_hz_v1.py"
    ],
    "expected_tests": 26,
    "source_commit": "f6babc32ea9e817d4aaa794de80a91e70e83fe25"
  },
  "jiffies_to_units_hz": {
    "tests": [
      [
        "tests/test_linux_jiffies_to_units_hz_v1.py",
        "JiffiesToUnitsHzControls",
        28
      ]
    ],
    "expected_vectors": 41121,
    "text_module": "linux_jiffies_to_units_hz_v1_text",
    "evidence_env": None,
    "evidence_kind": "jiffies_word_units_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-jiffies-to-units-hz-v1-abi.json",
      "compatibility/native-linux-jiffies-to-units-hz-v1-linux-source-lock.json",
      "src/linux_jiffies_to_units_hz_v1.hepta",
      "tests/fixtures/linux_jiffies_to_units_hz_v1/linux_jiffies64_to_units_hz_v1_text.py.txt",
      "tests/fixtures/linux_jiffies_to_units_hz_v1/linux_jiffies64_to_units_hz_v1.hepta.txt",
      "tests/fixtures/linux_jiffies_to_units_hz_v1/literal_goldens.py.txt",
      "tests/linux_jiffies_to_units_hz_v1_cases.py",
      "tests/linux_jiffies_to_units_hz_v1_reference.py",
      "tests/linux_jiffies_to_units_hz_v1_text.py",
      "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
      "tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc",
      "tests/linux_reference/jiffies_word_units_locked/include/linux/const.h",
      "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/const.h",
      "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/kernel.h",
      "tests/linux_reference/jiffies_word_units_locked/include/vdso/const.h",
      "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h",
      "tests/linux_reference/time64_locked/kernel/time/time.c",
      "tests/test_linux_jiffies_to_units_hz_v1.py",
      "tools/author_linux_jiffies_to_units_hz_v1.py"
    ],
    "expected_tests": 28,
    "source_commit": "f6babc32ea9e817d4aaa794de80a91e70e83fe25"
  },
  "units_to_jiffies_hz": {
    "tests": [
      [
        "tests/test_linux_units_to_jiffies_hz_v1.py",
        "UnitsToJiffiesHzControls",
        26
      ]
    ],
    "expected_vectors": 52473,
    "text_module": "linux_units_to_jiffies_hz_v1_text",
    "evidence_env": None,
    "evidence_kind": "units_jiffies_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-units-to-jiffies-hz-v1-abi.json",
      "compatibility/native-linux-units-to-jiffies-hz-v1-linux-source-lock.json",
      "src/linux_units_to_jiffies_hz_v1.hepta",
      "tests/fixtures/linux_units_to_jiffies_hz_v1/author_linux_jiffies_to_units_hz_v1.py.txt",
      "tests/fixtures/linux_units_to_jiffies_hz_v1/fixed_point_constants.py.txt",
      "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1.hepta.txt",
      "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1_text.py.txt",
      "tests/fixtures/linux_units_to_jiffies_hz_v1/literal_goldens.py.txt",
      "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
      "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
      "tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc",
      "tests/linux_reference/jiffies_word_units_locked/include/linux/const.h",
      "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/const.h",
      "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/kernel.h",
      "tests/linux_reference/jiffies_word_units_locked/include/vdso/const.h",
      "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
      "tests/linux_reference/ktime_delta_locked/Makefile",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h",
      "tests/linux_reference/time64_locked/kernel/time/time.c",
      "tests/linux_reference/units_jiffies_locked/include/linux/limits.h",
      "tests/linux_reference/units_jiffies_locked/include/vdso/limits.h",
      "tests/linux_units_to_jiffies_hz_v1_cases.py",
      "tests/linux_units_to_jiffies_hz_v1_reference.py",
      "tests/linux_units_to_jiffies_hz_v1_text.py",
      "tests/test_linux_units_to_jiffies_hz_v1.py",
      "tools/author_linux_units_to_jiffies_hz_v1.py"
    ],
    "expected_tests": 26,
    "source_commit": "13a140b7e0fdf224098b2bfb66eae792caafd4e0"
  },
  "jiffies_clock_hz": {
    "tests": [
      [
        "tests/test_linux_jiffies_clock_hz_v1.py",
        "JiffiesClockSourceControls",
        26
      ]
    ],
    "expected_vectors": 53892,
    "text_module": "linux_jiffies_clock_hz_v1_text",
    "evidence_env": None,
    "evidence_kind": "jiffies_clock_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-jiffies-clock-hz-v1-abi.json",
      "compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json",
      "src/linux_jiffies_clock_hz_v1.hepta",
      "tests/compiler_reference/gcc_14_2_locked/gcc/doc/implement-c.texi",
      "tests/fixtures/linux_jiffies_clock_hz_v1/author_linux_units_to_jiffies_hz_v1.py.txt",
      "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1.hepta.txt",
      "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1_text.py.txt",
      "tests/fixtures/linux_jiffies_clock_hz_v1/literal_goldens.py.txt",
      "tests/fixtures/linux_jiffies_clock_hz_v1/profile_goldens.py.txt",
      "tests/fixtures/linux_jiffies_clock_hz_v1/whole-parent-inverse.json",
      "tests/linux_jiffies_clock_hz_v1_cases.py",
      "tests/linux_jiffies_clock_hz_v1_reference.py",
      "tests/linux_jiffies_clock_hz_v1_text.py",
      "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
      "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
      "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h",
      "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/Kbuild",
      "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/posix_types.h",
      "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/Kbuild",
      "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types.h",
      "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types_64.h",
      "tests/linux_reference/jiffies_clock_locked/include/asm-generic/param.h",
      "tests/linux_reference/jiffies_clock_locked/include/linux/time64.h",
      "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/Kbuild",
      "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/param.h",
      "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/posix_types.h",
      "tests/linux_reference/jiffies_clock_locked/include/uapi/linux/posix_types.h",
      "tests/linux_reference/jiffies_clock_locked/include/vdso/jiffies.h",
      "tests/linux_reference/jiffies_clock_locked/scripts/Makefile.asm-headers",
      "tests/linux_reference/ktime_delta_locked/Makefile",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h",
      "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h",
      "tests/linux_reference/time64_locked/kernel/time/time.c",
      "tests/test_linux_jiffies_clock_hz_v1.py",
      "tools/author_linux_jiffies_clock_hz_v1.py"
    ],
    "expected_tests": 26,
    "source_commit": "3c7ac1990802abe9cb454a1453e825d578123b0b"
  }
}
SOURCE_PIN_TABLE = {
  "docs/native-linux-hweight-v1.md": {
    "bytes": 6310,
    "sha256": "53ebf09ceb96b940eccf7abef08c100cf72bada7c9f3c81cf4fd2cce1d1626ca",
    "git_blob": "2a5d836a07f1f4aa5ce0408eae58c03fcf9a0b99",
    "mode": 420
  },
  "compatibility/native-linux-hweight-v1-abi.json": {
    "bytes": 3679,
    "sha256": "16c62e0ce88fc3d9721ebaa82a31e71eafa510afe93fa864c1ef8fb5c0429515",
    "git_blob": "1ed3c9ae6bb6ff10138acbc0784d2f2715a45858",
    "mode": 420
  },
  "compatibility/native-linux-hweight-v1-linux-source-lock.json": {
    "bytes": 10577,
    "sha256": "6ee19440c5f9a11785ab2e3c3173743de0f6784d7a9b0616a3b9e0d9cacd969f",
    "git_blob": "661973c9e80cdbeb21e0a0f642022e55db0db3f0",
    "mode": 420
  },
  "compatibility/native-linux-kstrtobool-v1-abi.json": {
    "bytes": 3438,
    "sha256": "a95bcd60b085389be775dd7ccd2c3980f6dab0d5b5b403d8d5dc5e512c01cf02",
    "git_blob": "71b1cb60933597298859c9ff77b09f90be37a833",
    "mode": 420
  },
  "compatibility/native-linux-kstrtobool-v1-linux-source-lock.json": {
    "bytes": 4350,
    "sha256": "5c63005055e009519fb1e4aa49556e000d8aa00cb98793a796589ae35879f731",
    "git_blob": "b4591b750a4bd3e3f5ddc75a6b5a5e19f525ee30",
    "mode": 420
  },
  "src/linux_hweight_v1.hepta": {
    "bytes": 5304,
    "sha256": "4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14",
    "git_blob": "b5d5c752783c2c50595201db64ed5c0ea4309623",
    "mode": 420
  },
  "src/linux_kstrtobool_v1.hepta": {
    "bytes": 4172,
    "sha256": "dede57a061cdf4c350c0653606da81cc36dc40af3957dee323368099e38e4234",
    "git_blob": "27083aabf94fa35b1e6a37c56c4d716c1ad1d7ed",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/author-parent.py.txt": {
    "bytes": 17035,
    "sha256": "2c538056ac99820649dd4473632556e10d9560856a152988512871a015f93da3",
    "git_blob": "9fcb3eb19f62f503ccc8e1786b38af88001a8d5e",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/hia_selfhost_effects.py.txt": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/hia_selfhost_exports.py.txt": {
    "bytes": 6932,
    "sha256": "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382",
    "git_blob": "59d0e454e7c562d962b821b5417b03de64dfaa0b",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/literals.py.txt": {
    "bytes": 7224,
    "sha256": "d4e2ad4488fd43e7a8b2bbd4ca0092aef12d3555adcbe9c6e7913972b6064cc8",
    "git_blob": "ca267fafe1ddff618c1b53ba8a9a2686784dac6e",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/scalar-parent.hepta.txt": {
    "bytes": 2164,
    "sha256": "575fa928aedcb307fe86925616880757de759aad5b28561bcd8addaa62fe8e21",
    "git_blob": "e7725df0953c87efdb0219b11d1d778c532d70e6",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/typed-parent.py.txt": {
    "bytes": 5239,
    "sha256": "5a7ebf741a7948dd62191a3097d1780ee8147054b1708353857c7f8b15e299a9",
    "git_blob": "c73c4e69047c6f31a9f0c27fc45bc0bb150a26e2",
    "mode": 420
  },
  "tests/fixtures/linux_hweight_v1/typed-whole-inverse.json": {
    "bytes": 5685,
    "sha256": "fe3d1ed7dad9e4bc1df6d24bdb3f198d15fdc0ae7c644d3239a8add36eaf218a",
    "git_blob": "884be68316a0133a717ad64441c0ede4b852bbf9",
    "mode": 420
  },
  "tests/fixtures/linux_kstrtobool_v1/typed-parent.py.txt": {
    "bytes": 18285,
    "sha256": "8306afd641b764dc4e60ef1a5d5e84fff49334a5f74d66c60070f4ae6693f654",
    "git_blob": "62f83a92a418104e354504fdd6a48ee9caddffc3",
    "mode": 420
  },
  "tests/linux_hweight_v1_cases.py": {
    "bytes": 2808,
    "sha256": "d303cbd2dc51395ae37441f79ecdf3e40910e2ecbf43e8c0dd3cb0ffba1b7182",
    "git_blob": "594bbfef597dc3f7da0a94767816e515de8f7360",
    "mode": 420
  },
  "tests/linux_hweight_v1_reference.py": {
    "bytes": 1307,
    "sha256": "464b20092b5de23ba6bd0047d8a67a704ced23d491b28a7f73b4156aec57a966",
    "git_blob": "f37b31b7c40099683d018c56399a4e003dcf9767",
    "mode": 420
  },
  "tests/linux_hweight_v1_text.py": {
    "bytes": 5486,
    "sha256": "8749da8ffd3266e903fd0709ed5ae8a75ae22df3f9fb9d103a78a6bcba1def33",
    "git_blob": "2283ce9993640278031a45ca5ff251e8832f6ae6",
    "mode": 420
  },
  "tests/linux_kstrtobool_v1_cases.py": {
    "bytes": 4823,
    "sha256": "2a6a437622f68ffea197a236573a518dbbdddfe80ffcc5184b0ad76570db639f",
    "git_blob": "8ab2ed7dc0024c8871ad1f5a64868151a76c1836",
    "mode": 420
  },
  "tests/linux_kstrtobool_v1_reference.py": {
    "bytes": 1584,
    "sha256": "da6933d67c34407d4216adcd4d93545b012d08fd56e100f5844477da137d7414",
    "git_blob": "c94384245f7c2f19dfd0e1d2baf9dbae22a9ccc1",
    "mode": 420
  },
  "tests/linux_kstrtobool_v1_text.py": {
    "bytes": 17464,
    "sha256": "33c6797c64b15e664d625333018b708b13d19b5b71b30fdb0f56aeb0717434c5",
    "git_blob": "64b8419728d498a6788b06e7b69e4628c4fecb22",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/arch/x86/include/asm/bitops.h": {
    "bytes": 11342,
    "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008",
    "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitops/arch_hweight.h": {
    "bytes": 555,
    "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5",
    "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitops/const_hweight.h": {
    "bytes": 1711,
    "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4",
    "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitops/hweight.h": {
    "bytes": 254,
    "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33",
    "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/linux/bitops.h": {
    "bytes": 10494,
    "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209",
    "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/asm-generic/types.h": {
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/hweight_locked/lib/hweight.c": {
    "bytes": 1971,
    "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445",
    "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/include/linux/errno.h": {
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/include/linux/kstrtox.h": {
    "bytes": 6840,
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171",
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/include/linux/stddef.h": {
    "bytes": 6009,
    "sha256": "be64ec13fdb2d724c1830ebcd04854612ccab9593e2d829011c8352f73a378b2",
    "git_blob": "e1851c50c89b521437492c28b18c966e23fd08d6",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno-base.h": {
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/include/uapi/asm-generic/errno.h": {
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/include/uapi/linux/errno.h": {
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  "tests/linux_reference/kstrtobool_locked/lib/kstrtox.c": {
    "bytes": 14368,
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8",
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420
  },
  "tests/test_linux_hweight_v1.py": {
    "bytes": 35253,
    "sha256": "97614c632cae5c4bb6e540b40d3a435d5925431625ddfc91331992422c647c16",
    "git_blob": "0201c7a53a9ed6035f5cc1828d838b6be041d03c",
    "mode": 420
  },
  "tests/test_linux_kstrtobool_v1.py": {
    "bytes": 41506,
    "sha256": "3fde4827a65926b47ea93b88c6cfa7763476cb9e89485d64fdb88f752c60c673",
    "git_blob": "5ad99c9c8964147327e9554afe26c2869937a71f",
    "mode": 420
  },
  "tools/author_linux_hweight_v1.py": {
    "bytes": 26472,
    "sha256": "f4fe61aaaa3f5e07d585a7e543157fc81c64dc2ae813a6ba62006d3b1f320bb8",
    "git_blob": "e240982cfd3592aad2b83033c1dbe4c254c4619c",
    "mode": 420
  },
  "tools/author_linux_kstrtobool_v1.py": {
    "bytes": 21073,
    "sha256": "1eafcba3ad4bfadb5d68520bf29ab6e249efa8ac727d9cc0cfeb4d460518e714",
    "git_blob": "1d46d67f3553e0db5b3f1a25ef8fb4b6509b5918",
    "mode": 420
  },
  "compatibility/native-linux-kstrtoll-v1-abi.json": {
    "bytes": 4207,
    "sha256": "179d72f91d3caec3575453e9a3f1856985925530cece1876dd1b85558063be8d",
    "git_blob": "1e5ef7bfdf5f42fb9a8ff4e5c72dc1085bbe4fe4",
    "mode": 420
  },
  "compatibility/native-linux-kstrtoll-v1-linux-source-lock.json": {
    "bytes": 9141,
    "sha256": "b67ccb37ac8e8f6a03da56f24bd905f8eab53bc854d1dd7b020b8eb00276fe25",
    "git_blob": "2bb6b22734628c1b279a81e0e563624573a47ad9",
    "mode": 420
  },
  "src/linux_kstrtoll_v1.hepta": {
    "bytes": 16300,
    "sha256": "b0446946b982b4eeb04975e2a3ea5c2bd347157e1b075314232b725090a37259",
    "git_blob": "11b607515db47e0d8a22a383c1922107e8e9b145",
    "mode": 420
  },
  "tests/fixtures/linux_kstrtoll_v1/hia-parent.hepta.txt": {
    "bytes": 14965,
    "sha256": "7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88",
    "git_blob": "a87252559eed7a75df1cb85fc1a9c509abd03924",
    "mode": 420
  },
  "tests/fixtures/linux_kstrtoll_v1/typed-parent.py.txt": {
    "bytes": 18285,
    "sha256": "8306afd641b764dc4e60ef1a5d5e84fff49334a5f74d66c60070f4ae6693f654",
    "git_blob": "62f83a92a418104e354504fdd6a48ee9caddffc3",
    "mode": 420
  },
  "tests/linux_kstrtoll_v1_cases.py": {
    "bytes": 8035,
    "sha256": "ef8e1cf2312d0c9caf44741adb1684f707bfcb50b91da41bcc23a46f1365803b",
    "git_blob": "a538af00260ddb5d9fc5537814192e853daf62ee",
    "mode": 420
  },
  "tests/linux_kstrtoll_v1_reference.py": {
    "bytes": 2623,
    "sha256": "8f735d709591314fc61795be91d46e92c1383cd81523d72ec312033d3fe55a65",
    "git_blob": "76e2d137e82284dd97f306d73319a28d56b656a6",
    "mode": 420
  },
  "tests/linux_kstrtoll_v1_text.py": {
    "bytes": 18279,
    "sha256": "ddb45f13dc5e80c09ab6d3fc4dc5466079529ff3b24389faa418648c3778eb69",
    "git_blob": "ded39232756db9f831060b54c5d5859d4e7cec0d",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/linux/args.h": {
    "bytes": 1021,
    "sha256": "7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd",
    "git_blob": "0562dc51435e2dc1930f74ea435abd853f755cd6",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/linux/ctype.h": {
    "bytes": 1912,
    "sha256": "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50",
    "git_blob": "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/linux/errno.h": {
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/linux/kstrtox.h": {
    "bytes": 6840,
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171",
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/linux/overflow.h": {
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/errno-base.h": {
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/errno.h": {
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/uapi/asm-generic/types.h": {
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/uapi/linux/errno.h": {
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/lib/ctype.c": {
    "bytes": 1426,
    "sha256": "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59",
    "git_blob": "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/lib/kstrtox.c": {
    "bytes": 14368,
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8",
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/lib/kstrtox.h": {
    "bytes": 833,
    "sha256": "7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c",
    "git_blob": "73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b",
    "mode": 420
  },
  "tests/linux_reference/kstrtoll_locked/lib/test-kstrtox.c": {
    "bytes": 22514,
    "sha256": "44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab",
    "git_blob": "9255234752db0314ee34d730788636e79792ddb1",
    "mode": 420
  },
  "tests/test_linux_kstrtoll_v1.py": {
    "bytes": 68466,
    "sha256": "0c597ec08fef9f8047267798af74aa8143b836444f83022e7fd594c317d6ff55",
    "git_blob": "f041451cfe82f6b96180d3ebaa70b172dbda51e6",
    "mode": 420
  },
  "tools/author_linux_kstrtoll_v1.py": {
    "bytes": 42590,
    "sha256": "ebe63cce1950cac063a978c55ecf14043576a3ba64fca017b01891ce09d80e33",
    "git_blob": "f347194a7613a8ec2ec0704f6c9129625cc4fad7",
    "mode": 420
  },
  "compatibility/native-linux-kstrto32-v1-abi.json": {
    "bytes": 4938,
    "sha256": "45483e5ceb3afbc64732fb53be185a511c5659661e3401aba1dea2e9eeb80f50",
    "git_blob": "860a103d75e29546ada27d52e409179086be2722",
    "mode": 420
  },
  "compatibility/native-linux-kstrto32-v1-linux-source-lock.json": {
    "bytes": 10497,
    "sha256": "735b76aa1af2ffd042061f8a7f83aeead117fdf31b63ea38d237c7ef3f4bd05f",
    "git_blob": "91002b68b8e4b81d1fa0cf9eef77c8e171005a79",
    "mode": 420
  },
  "src/linux_kstrto32_v1.hepta": {
    "bytes": 27284,
    "sha256": "7e05b6c07a0316929cd1c532125765bf76bf07378bc7c237001899567db3ea0e",
    "git_blob": "5db1ee6459db9410976cb4618c34b3b6708d240f",
    "mode": 420
  },
  "tests/fixtures/linux_kstrto32_v1/signed-hia-parent.hepta.txt": {
    "bytes": 16300,
    "sha256": "b0446946b982b4eeb04975e2a3ea5c2bd347157e1b075314232b725090a37259",
    "git_blob": "11b607515db47e0d8a22a383c1922107e8e9b145",
    "mode": 420
  },
  "tests/fixtures/linux_kstrto32_v1/typed-parent.py.txt": {
    "bytes": 18279,
    "sha256": "ddb45f13dc5e80c09ab6d3fc4dc5466079529ff3b24389faa418648c3778eb69",
    "git_blob": "ded39232756db9f831060b54c5d5859d4e7cec0d",
    "mode": 420
  },
  "tests/fixtures/linux_kstrto32_v1/unsigned-hia-parent.hepta.txt": {
    "bytes": 14965,
    "sha256": "7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88",
    "git_blob": "a87252559eed7a75df1cb85fc1a9c509abd03924",
    "mode": 420
  },
  "tests/linux_kstrto32_v1_cases.py": {
    "bytes": 12494,
    "sha256": "17b88217ad77146d64cd9d70b471ff7d47ff954ef369923ee4f882a921b29b0d",
    "git_blob": "bc98f4e76a23825d9a14592a73882c6ba1097b1e",
    "mode": 420
  },
  "tests/linux_kstrto32_v1_reference.py": {
    "bytes": 3074,
    "sha256": "102f7a1eafcf348d5cd8f50d46f48c621c7ce966cd174b5c47d93803564a715c",
    "git_blob": "498f62dbfb6755e483900be4936e38c515cdede0",
    "mode": 420
  },
  "tests/linux_kstrto32_v1_text.py": {
    "bytes": 18938,
    "sha256": "5beeafdeb64d0424117e5014a0ece62ec3898cd4b1ce309a628310f0a585e19e",
    "git_blob": "4665d989e19b084eb3ff7979b57755acd52c75dd",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/linux/args.h": {
    "bytes": 1021,
    "sha256": "7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd",
    "git_blob": "0562dc51435e2dc1930f74ea435abd853f755cd6",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/linux/ctype.h": {
    "bytes": 1912,
    "sha256": "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50",
    "git_blob": "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/linux/errno.h": {
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/linux/kstrtox.h": {
    "bytes": 6840,
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171",
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/linux/overflow.h": {
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno-base.h": {
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/errno.h": {
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/uapi/asm-generic/types.h": {
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/uapi/linux/errno.h": {
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/lib/ctype.c": {
    "bytes": 1426,
    "sha256": "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59",
    "git_blob": "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/lib/kstrtox.c": {
    "bytes": 14368,
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8",
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/lib/kstrtox.h": {
    "bytes": 833,
    "sha256": "7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c",
    "git_blob": "73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b",
    "mode": 420
  },
  "tests/linux_reference/kstrto32_locked/lib/test-kstrtox.c": {
    "bytes": 22514,
    "sha256": "44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab",
    "git_blob": "9255234752db0314ee34d730788636e79792ddb1",
    "mode": 420
  },
  "tests/test_linux_kstrto32_v1.py": {
    "bytes": 164772,
    "sha256": "ce4ee9c802aa6054dccc4f0135b171107fb932d04896abdeaedc479ac8e3f0c5",
    "git_blob": "7c35df55f0b886b16dbb4799a3b1ff93e1486e4c",
    "mode": 420
  },
  "tools/author_linux_kstrto32_v1.py": {
    "bytes": 56779,
    "sha256": "19babd6f6f396ae80c9771fa50f2a7fcad56b7280cf69dae0c24d8983f6ab1eb",
    "git_blob": "1310ec2f5e1eeaac6f63810f1c6fe8f90ba2bab2",
    "mode": 420
  },
  "compatibility/native-linux-kstrtoull-v1-abi.json": {
    "bytes": 3448,
    "sha256": "85f117cdb4a04e3eab98f3b3d66cf8543bd388e7367e7abf283611c1e4e0669b",
    "git_blob": "73f4f7d9951255606b1af18b46c81cd511d69c8c",
    "mode": 420
  },
  "compatibility/native-linux-kstrtoull-v1-linux-source-lock.json": {
    "bytes": 8758,
    "sha256": "5baa7aa1d56622c183d668bf1ec315aa63ff3029ae6088b603900e6da6427503",
    "git_blob": "908f202ec96af17ad02593e919efea0d87ded2ee",
    "mode": 420
  },
  "src/linux_kstrtoull_v1.hepta": {
    "bytes": 14965,
    "sha256": "7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88",
    "git_blob": "a87252559eed7a75df1cb85fc1a9c509abd03924",
    "mode": 420
  },
  "tests/fixtures/linux_kstrtoull_v1/typed-parent.py.txt": {
    "bytes": 19398,
    "sha256": "a9e23bb40c1171190f95536588ef59eb7fc7edfc7c352eb10c701be848a2b8b7",
    "git_blob": "942f37cf93f4536049bc220722d349343e1b5dab",
    "mode": 420
  },
  "tests/linux_kstrtoull_v1_cases.py": {
    "bytes": 5370,
    "sha256": "e91ab87bdfcb6b1ee276c82df82662b57c22b695e161a119a6076b845afd4597",
    "git_blob": "dff405fcf80950256b6f8c39ddb877729ec34546",
    "mode": 420
  },
  "tests/linux_kstrtoull_v1_reference.py": {
    "bytes": 2340,
    "sha256": "ccfeef01774335781ff44746692d8f9e308f9f0fe1c8c507044726d6a6c0d1aa",
    "git_blob": "fb81c63d6e03db5d50895d2773ffc927941b5a80",
    "mode": 420
  },
  "tests/linux_kstrtoull_v1_text.py": {
    "bytes": 18285,
    "sha256": "8306afd641b764dc4e60ef1a5d5e84fff49334a5f74d66c60070f4ae6693f654",
    "git_blob": "62f83a92a418104e354504fdd6a48ee9caddffc3",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/linux/args.h": {
    "bytes": 1021,
    "sha256": "7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd",
    "git_blob": "0562dc51435e2dc1930f74ea435abd853f755cd6",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/linux/ctype.h": {
    "bytes": 1912,
    "sha256": "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50",
    "git_blob": "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/linux/errno.h": {
    "bytes": 1481,
    "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6",
    "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/linux/kstrtox.h": {
    "bytes": 6840,
    "sha256": "5f3dec3121a7aa0d1ae3ad9b7001f502bb056a136e2f2e296c408fd6cabea171",
    "git_blob": "b41b9736886ff043f13bceb676e829603f128548",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/linux/overflow.h": {
    "bytes": 20051,
    "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d",
    "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/errno-base.h": {
    "bytes": 1612,
    "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c",
    "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/errno.h": {
    "bytes": 5826,
    "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be",
    "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/uapi/asm-generic/types.h": {
    "bytes": 248,
    "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35",
    "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/uapi/linux/errno.h": {
    "bytes": 23,
    "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261",
    "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/lib/ctype.c": {
    "bytes": 1426,
    "sha256": "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59",
    "git_blob": "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/lib/kstrtox.c": {
    "bytes": 14368,
    "sha256": "b2b52e31906d7a0e7231d5abf4713a13c91bf398ffa39fcc0ea937187cb606e8",
    "git_blob": "bac1c057e1b0daade671176d252c0e4a1ae73c89",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/lib/kstrtox.h": {
    "bytes": 833,
    "sha256": "7af24f296c90d0fb561f5f8d5daa893e315042d16c21af71d79e0f03e3ee3a8c",
    "git_blob": "73dee79fd8ed2ad72aaae8b9c27ec55054fd2e2b",
    "mode": 420
  },
  "tests/linux_reference/kstrtoull_locked/lib/test-kstrtox.c": {
    "bytes": 22514,
    "sha256": "44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab",
    "git_blob": "9255234752db0314ee34d730788636e79792ddb1",
    "mode": 420
  },
  "tests/test_linux_kstrtoull_v1.py": {
    "bytes": 45925,
    "sha256": "f50d5e8e5ae43a5b8f2a0a903814586fa2839d0abca8620b8fc5e86a834a882b",
    "git_blob": "437f663c1cb5e7adf06d22992b7b97319d4e322a",
    "mode": 420
  },
  "tools/author_linux_kstrtoull_v1.py": {
    "bytes": 39808,
    "sha256": "7062803d07bf77a3ab284c8aa265c95c658403e608ea1531ef90b559dfa4c3e1",
    "git_blob": "fa5a0e2dfe90c447ff295cb28a6b7b33eca313e6",
    "mode": 420
  },
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  "compatibility/native-linux-jiffies64-v1-abi.json": {
    "bytes": 8537,
    "mode": 420,
    "sha256": "9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c",
    "git_blob": "e74305e0da57fde8f6985e6f80996251d2d85c68"
  },
  "compatibility/native-linux-ktime-order-v1-abi.json": {
    "bytes": 5078,
    "mode": 420,
    "sha256": "3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8",
    "git_blob": "327b01bd195d4e446e854519caeed5394ee3a0f4"
  },
  "compatibility/native-linux-ktime-order-v1-linux-source-lock.json": {
    "bytes": 4592,
    "mode": 420,
    "sha256": "8c1bf201044020303973b890cff38c7f49ffc225c4152da9a6c9a4ee0f8ef1d1",
    "git_blob": "d458c19067be5885d77e7ead58beae2fdc7f4793"
  },
  "docs/native-linux-ktime-order-v1.md": {
    "bytes": 7119,
    "mode": 420,
    "sha256": "0e2c861b8007c0a7d942eb07166673cfa72c974ee256716809fb4d56d573c536",
    "git_blob": "dc5923f9112cf11d1db98c829ea50e52bca86bb2"
  },
  "src/linux_ktime_order_v1.hepta": {
    "bytes": 1589,
    "mode": 420,
    "sha256": "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce",
    "git_blob": "75c9d406932ce08f9b860eca087eb98d181d1707"
  },
  "src/linux_time64_values_v1.hepta": {
    "bytes": 19589,
    "mode": 420,
    "sha256": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1",
    "git_blob": "e47232fcc904c97aa5c8feffaf68f7e855a2cfc0"
  },
  "tests/linux_ktime_order_v1_cases.py": {
    "bytes": 3254,
    "mode": 420,
    "sha256": "3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c",
    "git_blob": "0e111c071d65ee6df8a0d1e4b19fc0ea2ba42374"
  },
  "tests/linux_ktime_order_v1_reference.py": {
    "bytes": 1701,
    "mode": 420,
    "sha256": "89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95",
    "git_blob": "cca16992976d79fc277cb335b28f927390863e7b"
  },
  "tests/linux_ktime_order_v1_text.py": {
    "bytes": 10415,
    "mode": 420,
    "sha256": "7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403",
    "git_blob": "b3a2966ff488aa31e6b71286f534ff658a8d62ee"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "mode": 420,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  "tests/test_linux_ktime_order_v1_models.py": {
    "bytes": 16800,
    "mode": 420,
    "sha256": "4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828",
    "git_blob": "3a67c6fb2875b6b08a6dd8ef9ebbec339f519068"
  },
  "tools/author_linux_ktime_order_v1.py": {
    "bytes": 16489,
    "mode": 420,
    "sha256": "89fa315d31c89f45d4fc424558464c38c292423afc943cc5c6c35b4ca6b3c7a4",
    "git_blob": "fb1bd8dc157ab1cdc1145e2fa9775ed735787060"
  },
  "compatibility/native-linux-ktime-set-v1-abi.json": {
    "bytes": 1981,
    "mode": 420,
    "sha256": "30c4f7be43bd93604a59b25cb3bde00af7680b60d40f56a7e75e465bdf44ec96",
    "git_blob": "e8d424ab770064e6b2fc53418294469375e52a68"
  },
  "compatibility/native-linux-ktime-set-v1-linux-source-lock.json": {
    "bytes": 8685,
    "mode": 420,
    "sha256": "f136a71f9b7150170832ac7f6d318cb6a343b031d6c4b4953f4e04a4d6073b2c",
    "git_blob": "1fcea1a714d3d8570c1072dd96b2dc4f5d9263c1"
  },
  "docs/native-linux-ktime-set-v1.md": {
    "bytes": 2849,
    "mode": 420,
    "sha256": "daccfe54f68e861fab294a7e21d8f08cd5cb374dd2c4cfaa6715038c63d669d8",
    "git_blob": "d79527697f3b5fed085db890309e7ab4bca096d8"
  },
  "src/linux_ktime_set_v1.hepta": {
    "bytes": 783,
    "mode": 420,
    "sha256": "a92c713d265e1d10cfbbf9a3f99e00b7bbbf2eb1aeb21984836c44acfd825d2e",
    "git_blob": "7a8d29052afeaf15b689fadb4c88492e9b14e909"
  },
  "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "mode": 420,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "mode": 420,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d"
  },
  "tests/linux_ktime_set_v1_cases.py": {
    "bytes": 1888,
    "mode": 420,
    "sha256": "b3d27e169eba64f328a7317614bd8a65ca5e1639d154dda2eac54dfc02ede39d",
    "git_blob": "18ecc46f1d93d895ba77cd945788a4ecfbabb136"
  },
  "tests/linux_ktime_set_v1_reference.py": {
    "bytes": 958,
    "mode": 420,
    "sha256": "7ce0a5bc12e841a68cb168744ef74a6059175f70b9e9908f393ee38402bb654c",
    "git_blob": "e4f0e46cf1c2e41f0fa3373c2307d1f578e851a3"
  },
  "tests/linux_ktime_set_v1_text.py": {
    "bytes": 10458,
    "mode": 420,
    "sha256": "90ade3e48d5f3775c3b70b398daf9fad7fa62d6c93f88ac5fbf1c716bd0ddc95",
    "git_blob": "2a907e45adbe54dc8f18d6edd48cb3c3694c739c"
  },
  "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt": {
    "bytes": 10220,
    "mode": 420,
    "sha256": "717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0",
    "git_blob": "bee3b1bca9a7b46bcf9911f036c3280e77b4405a"
  },
  "tests/linux_reference/ktime_delta_locked/Makefile": {
    "bytes": 81061,
    "mode": 420,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
    "bytes": 426,
    "mode": 420,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"
  },
  "tests/linux_reference/time64_locked/include/linux/time64.h": {
    "bytes": 4793,
    "mode": 420,
    "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
    "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e"
  },
  "tests/test_linux_ktime_set_v1.py": {
    "bytes": 15711,
    "mode": 420,
    "sha256": "418b0aea1cce30ea2ef613da7ef487c2fc0aaf4787fede804b17612c2f143fc7",
    "git_blob": "2bee0808394e004c25486ea62ac59f9a2cf6a162"
  },
  "tools/author_linux_ktime_set_v1.py": {
    "bytes": 17333,
    "mode": 420,
    "sha256": "1129dc062be42f3db083ddd5c8d9fd437a3a5d765e663e3c3bf939f9b6dcd03f",
    "git_blob": "a85546e2cf12bb09ae96f5358ccdece414d94fb8"
  },
  "compatibility/native-linux-ktime-add-safe-v1-abi.json": {
    "bytes": 1823,
    "mode": 420,
    "sha256": "dd42312729fb78557c8a03dc646c9039bf31c04c1c2d902770e3021701342110",
    "git_blob": "fd382934400a01c92e82bd1309508b84a5634396"
  },
  "compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json": {
    "bytes": 8256,
    "mode": 420,
    "sha256": "4ef6fe7ba245cd8ab38f1f6eae49462c89478005ca697e0181f518f0dbe10097",
    "git_blob": "df82d3a449b766c06291ef2b9ec5e224c851d4ec"
  },
  "docs/native-linux-ktime-add-safe-v1.md": {
    "bytes": 6259,
    "mode": 420,
    "sha256": "c8314cc64125ede64a8f8051c28382460c5cbe4ef6f2d71bff08d1483574df02",
    "git_blob": "7fc095084ae6fba563aac9f1a663545a5151356b"
  },
  "src/linux_ktime_add_safe_v1.hepta": {
    "bytes": 1188,
    "mode": 420,
    "sha256": "e00c810fb366814c6f401cfbaece8d8b17390704a6defe66f98b6244e27650d0",
    "git_blob": "4e53a2202828dd3503eb8a18dbed42c368c47b97"
  },
  "tests/linux_ktime_add_safe_v1_cases.py": {
    "bytes": 1776,
    "mode": 420,
    "sha256": "f8fa680b81783265c6c3b62b84f84949c73734d0b916d798fca6c727304ddbfe",
    "git_blob": "4dfc94c5747061dc3f2d9005372f56a77128d77d"
  },
  "tests/linux_ktime_add_safe_v1_reference.py": {
    "bytes": 899,
    "mode": 420,
    "sha256": "a169726d4f9b5193bab5d968fb0cf05a9cc56f488128007e9755b0e13d8d6494",
    "git_blob": "2fb4906dff979ba8cebe16ced915663837af124b"
  },
  "tests/linux_ktime_add_safe_v1_text.py": {
    "bytes": 10319,
    "mode": 420,
    "sha256": "696abcbfc48dff698244c8d74a119d442d057020473326d019149cbbe81f9c0d",
    "git_blob": "946c2b7b371eeb6470b4ac9e96a7c67602f87718"
  },
  "tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c": {
    "bytes": 79019,
    "mode": 420,
    "sha256": "c0d90e9ca887aade1f4173b8a1ba0f24464bcc458cc18472bd6652bd60c93991",
    "git_blob": "cbf1693c86b3873f6ac5ed04bae7edccee485f88"
  },
  "tests/test_linux_ktime_add_safe_v1.py": {
    "bytes": 16283,
    "mode": 420,
    "sha256": "3293db2044729044df17309296d6e312e7ca35c1d31ce70cd4a2beab703d0709",
    "git_blob": "a100cbaa630b8983688491def3785d2188cb734f"
  },
  "tools/author_linux_ktime_add_safe_v1.py": {
    "bytes": 17133,
    "mode": 420,
    "sha256": "ce3c8fb2010e54c6d79f45c109e1c0ae6ed04b9a4fd5d9691f03d7251e1d90b2",
    "git_blob": "b357d7a79a4e66dff6cf2718a0490c4df2909e8d"
  },
  "compatibility/native-linux-ktime-delta-v1-abi.json": {
    "bytes": 7113,
    "mode": 420,
    "sha256": "1fe140a81a2c792ef9b89daf91f0fb73bbfa3dd7966c5524817356c99667b6eb",
    "git_blob": "b39dca8faf6a7acbc44ae188673929118eaf7a05"
  },
  "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json": {
    "bytes": 6780,
    "mode": 420,
    "sha256": "0f8391ab88c0e3d9c388f5784ad4835af556634b1946c684bc95b67df7068ad3",
    "git_blob": "1ba54abcc85a8e65393874f027d2ff1754bfb0b1"
  },
  "compatibility/native-linux-ktime-units-v1-abi.json": {
    "bytes": 5845,
    "mode": 420,
    "sha256": "98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312",
    "git_blob": "cb580b9b44493a3af2bf58a7c5441c7169070ab3"
  },
  "docs/native-linux-ktime-delta-v1.md": {
    "bytes": 7844,
    "mode": 420,
    "sha256": "870a42c210c76f267ecc9e97170b651ac9481349eed893ca5b44bc6622e84421",
    "git_blob": "a4a91aa5a8ff02ca1bb756c5a72a84c334c3fe24"
  },
  "src/linux_ktime_delta_v1.hepta": {
    "bytes": 5776,
    "mode": 420,
    "sha256": "0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e",
    "git_blob": "768d887f966b3dae1214a7a60f8858dee6251fa5"
  },
  "src/linux_ktime_units_v1.hepta": {
    "bytes": 5278,
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d",
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd"
  },
  "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "mode": 420,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "mode": 420,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d"
  },
  "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt": {
    "bytes": 12525,
    "mode": 420,
    "sha256": "ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8",
    "git_blob": "2ad646632fb785ad0b105103596a2380d41f731d"
  },
  "tests/linux_ktime_delta_v1_cases.py": {
    "bytes": 4413,
    "mode": 420,
    "sha256": "4393f3a311ad8636ec5ac26721eae6d424a59f20cad3569182d942c795387e68",
    "git_blob": "4c7289de026ebef8925742426fb70cf6985dae50"
  },
  "tests/linux_ktime_delta_v1_interpreter.py": {
    "bytes": 12586,
    "mode": 420,
    "sha256": "f4054514b03f75e3c4f22bf7fe4af408c497e71b3ab7456c469520efa9a46b70",
    "git_blob": "188b17d901bb1f500d3da285d8ce9e8b28b9d9c4"
  },
  "tests/linux_ktime_delta_v1_reference.py": {
    "bytes": 2471,
    "mode": 420,
    "sha256": "625bf0567ac65fc93a25070fda19bc772a9693e519561c185ce547381d399327",
    "git_blob": "4f64f17e8735e67b4b186a68d943412add5742f7"
  },
  "tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst": {
    "bytes": 321,
    "mode": 420,
    "sha256": "80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10",
    "git_blob": "ed109a964c778914d0b1641d201f65cb6e94ea8c"
  },
  "tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  "tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  "tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  "tests/linux_reference/ktime_delta_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "mode": 420,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381"
  },
  "tests/linux_reference/ktime_delta_locked/include/linux/types.h": {
    "bytes": 7039,
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  "tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  "tests/linux_reference/ktime_delta_locked/include/vdso/time64.h": {
    "bytes": 426,
    "mode": 420,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"
  },
  "tests/test_author_linux_ktime_delta_v1.py": {
    "bytes": 11257,
    "mode": 420,
    "sha256": "946cf67e9e75be732dd5445007dc66a74569f58e64d28ac591252f820514dea7",
    "git_blob": "83e5ce5724208c5133cf64613c26c3668d8ec421"
  },
  "tests/test_linux_ktime_delta_v1_models.py": {
    "bytes": 13936,
    "mode": 420,
    "sha256": "79bd23bef1f07b5435524c4ffb76a802ee4019de70f3225fc70b08b36a37f1ae",
    "git_blob": "81bc3b183beb4f9415204b99de3c12d4aabde9a6"
  },
  "tools/author_linux_ktime_delta_v1.py": {
    "bytes": 21993,
    "mode": 420,
    "sha256": "bf6fe9c7bf76ad218166429bbb2e3915eea8c4640c644b4d1e3bfc743ac8fd61",
    "git_blob": "bb1bdf010bfb6262e264d1151ebc51114c3262a7"
  },
  "compatibility/native-linux-clocksource-delta-v1-abi.json": {
    "bytes": 1958,
    "mode": 420,
    "sha256": "84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1",
    "git_blob": "b5236dfdd598d39976c6779da83df2c9500edcc8"
  },
  "compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json": {
    "bytes": 5296,
    "mode": 420,
    "sha256": "9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33",
    "git_blob": "c9601754106462255eb62f87aa3526e45b4e1ca5"
  },
  "docs/native-linux-clocksource-delta-v1.md": {
    "bytes": 2644,
    "mode": 420,
    "sha256": "9b08bfa83aa6d833e689dfdd78541902d5d76051cbfdfbf09018e4b21bda1fdf",
    "git_blob": "e7299be4a364b72cb98db32b6665d7a237ee6732"
  },
  "src/linux_clocksource_delta_v1.hepta": {
    "bytes": 546,
    "mode": 420,
    "sha256": "7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f",
    "git_blob": "8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7"
  },
  "tests/linux_clocksource_delta_v1_cases.py": {
    "bytes": 1864,
    "mode": 420,
    "sha256": "32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74",
    "git_blob": "2cbe7b5c86b66044911662cb73d16446f5126470"
  },
  "tests/linux_clocksource_delta_v1_reference.py": {
    "bytes": 1122,
    "mode": 420,
    "sha256": "eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b",
    "git_blob": "d20a66b077da20b0ca88f1848b89494cf1679cb1"
  },
  "tests/linux_clocksource_delta_v1_text.py": {
    "bytes": 10576,
    "mode": 420,
    "sha256": "f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e",
    "git_blob": "898281b8e0fa1b658c305a270a4d57895ebd4b12"
  },
  "tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h": {
    "bytes": 1579,
    "mode": 420,
    "sha256": "191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83",
    "git_blob": "6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba"
  },
  "tests/test_linux_clocksource_delta_v1.py": {
    "bytes": 14819,
    "mode": 420,
    "sha256": "da53dc5f953b7675456ceed495362dd7184ee49007aff0b98b1e10152ebcbbe8",
    "git_blob": "6366bc3b5b280bf5e2ceecf72bb97b033250a7ca"
  },
  "tools/author_linux_clocksource_delta_v1.py": {
    "bytes": 14136,
    "mode": 420,
    "sha256": "570ac1de2b491bd34b5c244a935237ad1eb1a095f2b0dbf889e7d2e823cb478e",
    "git_blob": "17eb8b57517789bab0993a4ead7550fa499fde48"
  },
  "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json": {
    "bytes": 2973,
    "mode": 420,
    "sha256": "bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150",
    "git_blob": "bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500"
  },
  "compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json": {
    "bytes": 5298,
    "mode": 420,
    "sha256": "343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c",
    "git_blob": "9de6dd9520106f10184076fedc438be8d8f197f5"
  },
  "docs/native-linux-clocksource-cyc2ns-v1.md": {
    "bytes": 7006,
    "mode": 420,
    "sha256": "2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7",
    "git_blob": "553bdbd844eff25d49d9981e1c745eb745a3ea1e"
  },
  "src/linux_clocksource_cyc2ns_v1.hepta": {
    "bytes": 3211,
    "mode": 420,
    "sha256": "9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6",
    "git_blob": "e750186f18bfbd4c9b5db7e8a6991291c17f4e3e"
  },
  "tests/linux_clocksource_cyc2ns_v1_cases.py": {
    "bytes": 2777,
    "mode": 420,
    "sha256": "91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9",
    "git_blob": "ac782f53bba52ea87aa9e17e00136189eead2cd7"
  },
  "tests/linux_clocksource_cyc2ns_v1_reference.py": {
    "bytes": 1494,
    "mode": 420,
    "sha256": "c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531",
    "git_blob": "2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3"
  },
  "tests/linux_clocksource_cyc2ns_v1_text.py": {
    "bytes": 13476,
    "mode": 420,
    "sha256": "11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3",
    "git_blob": "eb5c47d4fda3972517bf62c676fcf30f2bc0f705"
  },
  "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h": {
    "bytes": 11900,
    "mode": 420,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97",
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56"
  },
  "tests/test_linux_clocksource_cyc2ns_v1.py": {
    "bytes": 27543,
    "mode": 420,
    "sha256": "5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021",
    "git_blob": "1a2b99a94760fa942e415792258f988a723835a7"
  },
  "tools/author_linux_clocksource_cyc2ns_v1.py": {
    "bytes": 19766,
    "mode": 420,
    "sha256": "d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4",
    "git_blob": "b97fa4f9c8b64f8576873ed9db19149e17f481ba"
  },
  "compatibility/native-linux-clock-mult-shift-v1-abi.json": {
    "bytes": 3735,
    "git_blob": "d3f13e96524fe2085a94da579207de3e276de3c8",
    "mode": 420,
    "sha256": "6d9e86d5796ae04de47c6066a452d861921fe0c6a375cefbdc4e006fccf3375f"
  },
  "compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json": {
    "bytes": 7240,
    "git_blob": "8611377037a057108caf29df0a557b143463c379",
    "mode": 420,
    "sha256": "6440e87bd41007ebe63a8ff5ca97aa5af724d7899a36fb4931932be3ef25006e"
  },
  "docs/native-linux-clock-mult-shift-v1.md": {
    "bytes": 6741,
    "git_blob": "ebc3abdf5e9d68554b1bd1a3b788cabf9b7dd148",
    "mode": 420,
    "sha256": "ff52d0ee8c5a67f4459de0793fc000bb12a25b2f542a44122919cb56fa56fcb6"
  },
  "src/linux_clock_mult_shift_v1.hepta": {
    "bytes": 7477,
    "git_blob": "7e7b7566ef3f00537c5babc121589009bb2ca459",
    "mode": 420,
    "sha256": "89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8"
  },
  "tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt": {
    "bytes": 5278,
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d"
  },
  "tests/linux_clock_mult_shift_v1_cases.py": {
    "bytes": 1878,
    "git_blob": "f07e587a52ca8e573c9b0bb79b4b18833ef5aee2",
    "mode": 420,
    "sha256": "7ce0b434f180da6f319f88517af09f472d1873e4609d9706a1a6bf36b0f68d24"
  },
  "tests/linux_clock_mult_shift_v1_reference.py": {
    "bytes": 1554,
    "git_blob": "8a07c814c2b8bc602c8b06dece66e48fa24ee806",
    "mode": 420,
    "sha256": "f5e2388c0ae41db17e69033e6fd705c6f490f634b34cf43fa0d537a03a18329a"
  },
  "tests/linux_clock_mult_shift_v1_text.py": {
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "mode": 420,
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b"
  },
  "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h": {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  "tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c": {
    "bytes": 44001,
    "git_blob": "58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5",
    "mode": 420,
    "sha256": "b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217"
  },
  "tests/test_author_linux_clock_mult_shift_v1.py": {
    "bytes": 9858,
    "git_blob": "4e8b15359ccbb4643f4d8f7e6c069ad8b1765841",
    "mode": 420,
    "sha256": "6e322e371fabf3d1b185b01ce050be042e65f413459854cd5b6c34cf0729acbf"
  },
  "tests/test_linux_clock_mult_shift_v1.py": {
    "bytes": 21380,
    "git_blob": "41e54537abf33462ce8ab936066d679c7df16274",
    "mode": 420,
    "sha256": "743be169f56b102a966e1af88c5b2729b0d8db406342c597727c3a532128b2df"
  },
  "tools/author_linux_clock_mult_shift_v1.py": {
    "bytes": 30736,
    "git_blob": "03ded138df7b9e9994a3d89b1d5ee49d969ab681",
    "mode": 420,
    "sha256": "0644d06ef2f344a66070607b7efd8392db83a1806c9baad0ae73aae8cacc534f"
  },
  "compatibility/native-linux-clocksource-limits-v1-abi.json": {
    "bytes": 3702,
    "git_blob": "8277cfcfef4b4a3c829904240ae68ad3cf244580",
    "mode": 420,
    "sha256": "b283d517c5f1b64b8e4faa897d50cb66b9e9a0c36f20dd5e73bfcfcd0be1646f"
  },
  "compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json": {
    "bytes": 9995,
    "git_blob": "716e8fb2cfdd1dbbb079a09f97e78566234c1338",
    "mode": 420,
    "sha256": "0e638f0ec7e2e908aefb39253941c6892da3a11b20ebce9e05f76278194e3b1c"
  },
  "docs/native-linux-clocksource-limits-v1-draft.md": {
    "bytes": 2405,
    "git_blob": "821840fc7d312284715f7a2a837af2601375172b",
    "mode": 420,
    "sha256": "61dd1b69719c54b2a9d247c48ad46ac79b2510b2347468a1f1b024d0e6fcc342"
  },
  "docs/native-linux-clocksource-limits-v1-review.md": {
    "bytes": 2570,
    "git_blob": "77673c7e85403f0f0c59b128f117944675739b95",
    "mode": 420,
    "sha256": "f572deeb05fddc5d5a7094d1fa61332e9e018a3f3c0856d8e6d72629486ce588"
  },
  "docs/native-linux-clocksource-limits-v1.md": {
    "bytes": 7265,
    "git_blob": "1775db00a6cbb93fab2cba3ed141600716cf3e87",
    "mode": 420,
    "sha256": "6611c64096bea863e6a40c2ef7d01e1fd31850e37d30e7038eaea123930653fe"
  },
  "src/linux_clocksource_limits_v1.hepta": {
    "bytes": 9449,
    "git_blob": "ae58e8cb1be90044fba17f7ab44b910e8e2701b5",
    "mode": 420,
    "sha256": "bf02be46a6e217cbae3748d4bbd839aa98e6e7d8c927ac071e17bbc3fb9a4a0f"
  },
  "tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt": {
    "bytes": 14196,
    "git_blob": "4a94dd7054a2fb6e7af21501eb31a174ff84ea8b",
    "mode": 420,
    "sha256": "2011ef026a5ae4f11319a4fc49f8ca6c7cad1e7f974a97a31a5e06bc4b55e701"
  },
  "tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt": {
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "mode": 420,
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b"
  },
  "tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt": {
    "bytes": 5278,
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d"
  },
  "tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt": {
    "bytes": 1392,
    "git_blob": "3453b68afa0652f046293a9aeb1115b0c2e00984",
    "mode": 420,
    "sha256": "a719ec9f43014b6ed383b9fa946ecb3bf27dc361565966dc44a53281d9dd3c42"
  },
  "tests/linux_clocksource_limits_v1_cases.py": {
    "bytes": 2602,
    "git_blob": "e7ed52db68a0142d25b636f097f249b0cdc46ee8",
    "mode": 420,
    "sha256": "565b1bc42228526fba7995a5cd6fb0f53b92ac453759fc4bb428b63a9082d448"
  },
  "tests/linux_clocksource_limits_v1_reference.py": {
    "bytes": 1457,
    "git_blob": "bfabfdb9ba3060fb8710adf17125cb7ff2f07adb",
    "mode": 420,
    "sha256": "e5d8cfa4699f5dc315aac5d9523c5ba8030056441eef145171d9f754db371b9e"
  },
  "tests/linux_clocksource_limits_v1_text.py": {
    "bytes": 18178,
    "git_blob": "9d828bd016cec2769b639bcc35c44853a702015f",
    "mode": 420,
    "sha256": "773d5b5da352eb9b2f4babfdb58d69937e97d686fd739694a2b395d84fd24519"
  },
  "tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h": {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  "tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h": {
    "bytes": 11900,
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97"
  },
  "tests/linux_reference/clocksource_limits_locked/include/linux/types.h": {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  "tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c": {
    "bytes": 44001,
    "git_blob": "58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5",
    "mode": 420,
    "sha256": "b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217"
  },
  "tests/test_author_linux_clocksource_limits_v1.py": {
    "bytes": 11853,
    "git_blob": "db6f6e21f9e3cd0a4bb038f0c46aef02e6164636",
    "mode": 420,
    "sha256": "e9e5d8e951d23d2ee77edc06da4cb1c279a079e757fa7f5cd22349e3237ff4a4"
  },
  "tests/test_linux_clocksource_limits_v1.py": {
    "bytes": 27823,
    "git_blob": "99a5b86d72662efad47cf5ce5a1962cf1a503549",
    "mode": 420,
    "sha256": "6b0eae8cb44d0f18d8983876443189dcbe5567978220c36233f7049202ac0405"
  },
  "tools/author_linux_clocksource_limits_v1.py": {
    "bytes": 45109,
    "git_blob": "83408a1828d1fa39d19d5a8d2ee31a4655bac09f",
    "mode": 420,
    "sha256": "b4f62994e3cf67d12c308e676e6f6abcb0d6e83928a743cb0b62db6f0d7e3a35"
  },
  "compatibility/native-linux-clockevent-delta2ns-v1-abi.json": {
    "bytes": 4074,
    "git_blob": "a3c01cde4d6de3da2b1a5e4f15e5c0fabbd0194b",
    "mode": 420,
    "sha256": "c1cbbc88a1cb873c13afb4c5ff30ed994201491d10821830a033cbd9c224e77c"
  },
  "compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json": {
    "bytes": 7347,
    "git_blob": "aa50740eb7bd3bb43a7a22be0969d2c9b01b1aef",
    "mode": 420,
    "sha256": "abb9b2838cafc30bb4b29300a95e9e79db0c24ee24395a928b49f17082754712"
  },
  "src/linux_clockevent_delta2ns_v1.hepta": {
    "bytes": 10812,
    "git_blob": "06684abcdbb3ef63b0735bd1695d6684c3b01f22",
    "mode": 420,
    "sha256": "ed0866420f25837074a266632ca1f62e283fd00374cebdab5fb5de510afaa56a"
  },
  "tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt": {
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "mode": 420,
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b"
  },
  "tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt": {
    "bytes": 1304,
    "git_blob": "acb9b11f9d07454be793e2fa438356afc9939f14",
    "mode": 420,
    "sha256": "0cb1775494b93712e08e9a999fe9b60e68656fe8b340a991ee4d3916a110c59d"
  },
  "tests/linux_clockevent_delta2ns_v1_cases.py": {
    "bytes": 3137,
    "git_blob": "67d3d51ee5e54bf96b8bb1f59125afd1f0d24a20",
    "mode": 420,
    "sha256": "68a3802482ff8be301cd7a8d502d7885b3b64676de98884dd5f2e97156ea7de1"
  },
  "tests/linux_clockevent_delta2ns_v1_reference.py": {
    "bytes": 1235,
    "git_blob": "c314eac154549043ee99ef0d2e8fd12d8a5a1a58",
    "mode": 420,
    "sha256": "ae41d8a7b0dd37f5dd3e38a100b0abe601a9e3c4cceefc6bc4a9bc66560f26f2"
  },
  "tests/linux_clockevent_delta2ns_v1_text.py": {
    "bytes": 18103,
    "git_blob": "559c4bb60878e55dd732a9ba01b40d36cddffb41",
    "mode": 420,
    "sha256": "ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9"
  },
  "tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h": {
    "bytes": 7833,
    "git_blob": "6adb72761246d544e73126d3ec4d86fa8650330d",
    "mode": 420,
    "sha256": "8416526efa072787513d039d7d5a2cdd234ccdf9c1b6924609c84318a0c569e5"
  },
  "tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c": {
    "bytes": 21367,
    "git_blob": "62ad7c000386ec0137fe7457714c938904d6f0d3",
    "mode": 420,
    "sha256": "a765e910ff8e0d3d1978b4393d58ad455982dda03b3b8a367d160c065647ece4"
  },
  "tests/test_linux_clockevent_delta2ns_v1.py": {
    "bytes": 34032,
    "git_blob": "a8d60c6b3912562c12f8ae8c177e730d3ab36e75",
    "mode": 420,
    "sha256": "f7a649a31c5eddd3b89240dfdbca555d3ba6696b8d5224b0ee60dc748c8ba1e2"
  },
  "tools/author_linux_clockevent_delta2ns_v1.py": {
    "bytes": 28128,
    "git_blob": "8b2dd77addb6d3212714aeb517d48d0d0a113a92",
    "mode": 420,
    "sha256": "938cf0863a2c94db2529c33ae44bc087ba739d937885284b4ca133068ff9e295"
  },
  "compatibility/native-linux-nsecs-to-jiffies-hz-v1-abi.json": {
    "bytes": 3638,
    "git_blob": "97445ffa0cc19974438b6713795dd7f70a1c2c69",
    "mode": 420,
    "sha256": "3d9948daca12cb9c3c195c4394b61f6702dde62a70c56168d40238945e9b9af3"
  },
  "compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json": {
    "bytes": 9710,
    "git_blob": "caed389a0199ecbda105e87eaab948774ef7e1cb",
    "mode": 420,
    "sha256": "66621829e254f14bdefc910c324dafda2f013e59590e0dfb5ffb08f3777d6bb7"
  },
  "src/linux_nsecs_to_jiffies_hz_v1.hepta": {
    "bytes": 7695,
    "git_blob": "175bb2f1694e7dce36b582fe8af4c7af4624592a",
    "mode": 420,
    "sha256": "1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/clockevent_text.parent.py.txt": {
    "bytes": 18103,
    "git_blob": "559c4bb60878e55dd732a9ba01b40d36cddffb41",
    "mode": 420,
    "sha256": "ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/linux_clock_mult_shift_v1.hepta.txt": {
    "bytes": 7477,
    "git_blob": "7e7b7566ef3f00537c5babc121589009bb2ca459",
    "mode": 420,
    "sha256": "89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/literal_goldens.py.txt": {
    "bytes": 1822,
    "git_blob": "97af500858a0c904d1e729e6c60d93856db091a9",
    "mode": 420,
    "sha256": "79574c0f5bf5512cfdaec958a06955c3de32ed9b1e390305d28e8a9809939be5"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_cases.py": {
    "bytes": 2726,
    "git_blob": "3af1902f145df4965b485aea0be20788a74552a9",
    "mode": 420,
    "sha256": "832fb5e8c72376f7d111d4accf62d4b0c290b831be080f4e5abdf3d04bd88d6e"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_reference.py": {
    "bytes": 1264,
    "git_blob": "33565b29c73b0db09eeacf4c52de13472feea0a7",
    "mode": 420,
    "sha256": "f8bec8f8307e4b493b72d0d8e075677aee1f5097c3199e24286d2b8df57a7b32"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_text.py": {
    "bytes": 18136,
    "git_blob": "feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88",
    "mode": 420,
    "sha256": "b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a"
  },
  "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h": {
    "bytes": 21834,
    "git_blob": "bbd57061802cd090ee65a1458cda4dbf82058c90",
    "mode": 420,
    "sha256": "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h": {
    "bytes": 6091,
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h": {
    "bytes": 11555,
    "git_blob": "99189410d4bb73dd8ecaf63f998b87ca47d31506",
    "mode": 420,
    "sha256": "818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h": {
    "bytes": 1325,
    "git_blob": "22ae212f8b28fe0323d3e5b707c09d516a282b83",
    "mode": 420,
    "sha256": "3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75"
  },
  "tests/linux_reference/time64_locked/kernel/time/time.c": {
    "bytes": 27895,
    "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
    "mode": 420,
    "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e"
  },
  "tests/test_linux_nsecs_to_jiffies_hz_v1.py": {
    "bytes": 34734,
    "git_blob": "455de34980244921a3e68ebef08b9636b158da6d",
    "mode": 420,
    "sha256": "efc8f110fa4ab31742afaf65a180b5f91df874cd769e452773cc8e6debdc2e99"
  },
  "tools/author_linux_nsecs_to_jiffies_hz_v1.py": {
    "bytes": 31155,
    "git_blob": "4a570dacffd7133d79088c67d86a95c8f508c3fd",
    "mode": 420,
    "sha256": "d85e591f204c911b71854785d104dc695b482f70930997b4aa05fab9e12fcfc4"
  },
  "compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json": {
    "bytes": 4077,
    "git_blob": "186000037ffb02002e8f5a81894c2e327ef0f88a",
    "mode": 420,
    "sha256": "a0b9ddc4b61623343317638812e4b56f29ef0c40a604af8bab27823fb79db0ff"
  },
  "compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json": {
    "bytes": 10596,
    "git_blob": "2487e0061669826d62dd63ae741a8ca20f99b7b4",
    "mode": 420,
    "sha256": "3313adf3369f85e2dfb287b52a2d7df0cd42b6b1537edd7b32da5010fa7f1459"
  },
  "src/linux_jiffies64_to_units_hz_v1.hepta": {
    "bytes": 9166,
    "git_blob": "f73cfcbde3d14885e8ec8d5a36ad3c832fa143b2",
    "mode": 420,
    "sha256": "0c6a7711c2dd2b81660ed6f32a13356cf10a8a5da3c371cd0d8e8a7922ef20d3"
  },
  "tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1.hepta.txt": {
    "bytes": 7695,
    "git_blob": "175bb2f1694e7dce36b582fe8af4c7af4624592a",
    "mode": 420,
    "sha256": "1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b"
  },
  "tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1_text.py.txt": {
    "bytes": 18136,
    "git_blob": "feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88",
    "mode": 420,
    "sha256": "b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a"
  },
  "tests/fixtures/linux_jiffies64_to_units_hz_v1/literal_goldens.py.txt": {
    "bytes": 2814,
    "git_blob": "c800f209829e9c1f1ae20ead4058c63adba9de27",
    "mode": 420,
    "sha256": "6a70b73ab6cc5b8ba63f25d79d0e1d3c716a0691958483265ae8102cefc4bd1c"
  },
  "tests/linux_jiffies64_to_units_hz_v1_cases.py": {
    "bytes": 3454,
    "git_blob": "a1b7c34055baf3e6be00cd46a717cb78d6757913",
    "mode": 420,
    "sha256": "8b9a35986d1227cf82fea22ffee1b3d57adc767f28ecac1a29e73ff32b21c248"
  },
  "tests/linux_jiffies64_to_units_hz_v1_reference.py": {
    "bytes": 2111,
    "git_blob": "0270c3a66e604611a83182090260608697c0c9aa",
    "mode": 420,
    "sha256": "fcd474f70022a0d85d2e2a969befdbd80437421ca9b83b025cb6f690536eba23"
  },
  "tests/linux_jiffies64_to_units_hz_v1_text.py": {
    "bytes": 19398,
    "git_blob": "942f37cf93f4536049bc220722d349343e1b5dab",
    "mode": 420,
    "sha256": "a9e23bb40c1171190f95536588ef59eb7fc7edfc7c352eb10c701be848a2b8b7"
  },
  "tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc": {
    "bytes": 3093,
    "git_blob": "7ed0e0fb583137f7137f803e4003ccd5a00ec73c",
    "mode": 420,
    "sha256": "f27a270da894e3019711dda7e44730537db01e94f4838ad56a5cfe6a9ea88000"
  },
  "tests/test_linux_jiffies64_to_units_hz_v1.py": {
    "bytes": 60903,
    "git_blob": "9302fa148179229537ba6c44badb743a786ca51b",
    "mode": 420,
    "sha256": "5ab2ab2ab686a76c4a86587921cb8768508d85fdf5f3738214571c60bb5ae112"
  },
  "tools/author_linux_jiffies64_to_units_hz_v1.py": {
    "bytes": 40875,
    "git_blob": "8b8b9f33fb626296f88fbaddf0aad99fb1c5eba2",
    "mode": 420,
    "sha256": "9ea7080c931b44b7f17504e1f1ed599daf74dcc2313ac4583ce988c5afdcefae"
  },
  "compatibility/native-linux-jiffies-to-units-hz-v1-abi.json": {
    "bytes": 5255,
    "git_blob": "f81b5d8973548aebb86a0beadf11d073d1d8c522",
    "mode": 420,
    "sha256": "aa7ca7c419a2f3e425029731caadd4e778081a0bf89ca61af1641d3842801f23"
  },
  "compatibility/native-linux-jiffies-to-units-hz-v1-linux-source-lock.json": {
    "bytes": 13473,
    "git_blob": "3ad41174c72dbb93807916e1090c07c7c69b0146",
    "mode": 420,
    "sha256": "045f91813e7cfd79c3db435a747f97bc8ee60b9d81e59791f1423b0b69e6af99"
  },
  "src/linux_jiffies_to_units_hz_v1.hepta": {
    "bytes": 10402,
    "git_blob": "f4efae3b07cc88e3da5ebdb258ff045b7439ff76",
    "mode": 420,
    "sha256": "2b066b616d7e3278516222f9c04cbd0067d4f0d97d6d94aa53fefee80db5e60b"
  },
  "tests/fixtures/linux_jiffies_to_units_hz_v1/linux_jiffies64_to_units_hz_v1_text.py.txt": {
    "bytes": 19108,
    "git_blob": "42a0088ad9f8fa7f2ed2edf20b4c9f1c606bce7a",
    "mode": 420,
    "sha256": "b3b94e736e161eda8f8675cc1fe7d6bea6525988fd44a4279e2ae2fe72c9e73f"
  },
  "tests/fixtures/linux_jiffies_to_units_hz_v1/linux_jiffies64_to_units_hz_v1.hepta.txt": {
    "bytes": 9160,
    "git_blob": "1de5eafa37dec2cf0e469acf5f3150604cfda6a1",
    "mode": 420,
    "sha256": "4e0571b7efb44eb63faad5714f4bac1d2152df4ea6d75ae08b69127dd6915a85"
  },
  "tests/fixtures/linux_jiffies_to_units_hz_v1/literal_goldens.py.txt": {
    "bytes": 5646,
    "git_blob": "45d70d1ad4fdbe4d3c904d6ce62af2a6a2aceb47",
    "mode": 420,
    "sha256": "022d17d318405e108c36023a64b1f65c8792e69582feb9776b2cbd2fa847e5c5"
  },
  "tests/linux_jiffies_to_units_hz_v1_cases.py": {
    "bytes": 3372,
    "git_blob": "86a08d63960f688c515b624fe2e3882989ebf7e5",
    "mode": 420,
    "sha256": "48df6f273f6e927ead50c218c8558b5a5e513c0af13836af9a95216972b927ba"
  },
  "tests/linux_jiffies_to_units_hz_v1_reference.py": {
    "bytes": 1982,
    "git_blob": "d16e8cea9355136aabf33a099fc04dab24478830",
    "mode": 420,
    "sha256": "fd6bbd805cb35bc5c6257d27b1a356b44c9acafca34a934f9a91c38d4d056ecb"
  },
  "tests/linux_jiffies_to_units_hz_v1_text.py": {
    "bytes": 19574,
    "git_blob": "c7fe379b5740e10ecf93faa7eef0ca395cb99ef0",
    "mode": 420,
    "sha256": "d5fa523fe3740d0456f92b79111125dc0533dd0a2c1de4e591ea650d1b7d261b"
  },
  "tests/linux_reference/jiffies_word_units_locked/include/linux/const.h": {
    "bytes": 100,
    "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
    "mode": 420,
    "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
  },
  "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/const.h": {
    "bytes": 2185,
    "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
    "mode": 420,
    "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
  },
  "tests/linux_reference/jiffies_word_units_locked/include/uapi/linux/kernel.h": {
    "bytes": 209,
    "git_blob": "fadf2db71fe8a4d2056fc90365b86d1a82f76ce1",
    "mode": 420,
    "sha256": "a569645840e482111fdfb6830bbb8336934bad5c1a7d939c17898d97e108a02f"
  },
  "tests/linux_reference/jiffies_word_units_locked/include/vdso/const.h": {
    "bytes": 196,
    "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
    "mode": 420,
    "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
  },
  "tests/test_linux_jiffies_to_units_hz_v1.py": {
    "bytes": 72706,
    "git_blob": "9f85d29bbd5264d4358056f42145c4783cd157ba",
    "mode": 420,
    "sha256": "0e5823cb30fecedfcbcc276fff4685396005d66e262800d11a492f135e6d06db"
  },
  "tools/author_linux_jiffies_to_units_hz_v1.py": {
    "bytes": 50420,
    "git_blob": "f41d6ddde7369dd347fd502dad1eb00d998cc66b",
    "mode": 420,
    "sha256": "259107c93484f41e9ee02ee6f2cf44775f1aea1739645db171e5bd07d1950dc6"
  },
  "compatibility/native-linux-units-to-jiffies-hz-v1-abi.json": {
    "bytes": 9524,
    "git_blob": "c4458b6fb96da71c9582e5a1b307caf6e741ba89",
    "mode": 420,
    "sha256": "a0901ebe922ffb1a17eb3a36599ffbf2891211a7baba9add91ca669f67e8d747"
  },
  "compatibility/native-linux-units-to-jiffies-hz-v1-linux-source-lock.json": {
    "bytes": 17451,
    "git_blob": "578dd182bf27d74fd5dec8f8ce13d228d7229f7a",
    "mode": 420,
    "sha256": "6294ad14e09cf57f26c4ebaa042140681949b551d7c884fead90e9055facc339"
  },
  "src/linux_units_to_jiffies_hz_v1.hepta": {
    "bytes": 16218,
    "git_blob": "ed65cf7942ee945ac3c5e43ce2b0372134ee0bca",
    "mode": 420,
    "sha256": "8cba9ca9b3d07e354fa00a9ec0ba3c408236fbeb0677654d33ca56fe1bf22064"
  },
  "tests/fixtures/linux_units_to_jiffies_hz_v1/author_linux_jiffies_to_units_hz_v1.py.txt": {
    "bytes": 48059,
    "git_blob": "16f8f4081c922cb89eeef0cef589d1c2e28c4298",
    "mode": 420,
    "sha256": "2cfeaa9e4af54748a9d0a0cef533a9b82fd3da78b93794da17f1bf030838bf83"
  },
  "tests/fixtures/linux_units_to_jiffies_hz_v1/fixed_point_constants.py.txt": {
    "bytes": 1571,
    "git_blob": "cee3a29508699feb93bbd73a5bb4e051a5597977",
    "mode": 420,
    "sha256": "225b3ceea2f810e343c0212792cc44aca53d2892aa2e0696448c6b569f513ad1"
  },
  "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1.hepta.txt": {
    "bytes": 10396,
    "git_blob": "66c33fef78d1fc1949d931f386ec3ebab6e45eb2",
    "mode": 420,
    "sha256": "c6362adbc9cb1a561d852b7a4a553fd9bf3133415fe00a13db7ba291daf16010"
  },
  "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1_text.py.txt": {
    "bytes": 19284,
    "git_blob": "e7c0030b1d7ea41e99f450ff192151956df927ff",
    "mode": 420,
    "sha256": "65756ca656f261fb3b647604268c97e10dcdd9171a3d77d1d2ffa4ce5a3c1e23"
  },
  "tests/fixtures/linux_units_to_jiffies_hz_v1/literal_goldens.py.txt": {
    "bytes": 8895,
    "git_blob": "3b92734ed4098a1e9d91960f0a159d8fc0e33dbe",
    "mode": 420,
    "sha256": "1e484b93dc05264cb5b67ee8d30df21475a3228a5cf1dd8a629000e92598da34"
  },
  "tests/linux_reference/units_jiffies_locked/include/linux/limits.h": {
    "bytes": 809,
    "git_blob": "38eb7f6f7e880125ca0afb02f71d4d440b87e8a9",
    "mode": 420,
    "sha256": "0ed7dfdba324e0ce1fc732cd580338a2535727cc6a2103af9fbe027601092e33"
  },
  "tests/linux_reference/units_jiffies_locked/include/vdso/limits.h": {
    "bytes": 564,
    "git_blob": "0197888ad0e00b2f853d3f25ffa764f61cca7385",
    "mode": 420,
    "sha256": "653708a73389bd7a9ef4dd85acf45f19227ac60f2dc133d6285af29cff774544"
  },
  "tests/linux_units_to_jiffies_hz_v1_cases.py": {
    "bytes": 4563,
    "git_blob": "4bacb25e2ed0675195137f0993cd4fbf5f634845",
    "mode": 420,
    "sha256": "95fa70ad2f4b57418d5850b57973b4ece8bcb37b12740eaed7eba734a2a59a72"
  },
  "tests/linux_units_to_jiffies_hz_v1_reference.py": {
    "bytes": 4662,
    "git_blob": "3e42e5a89bcfa891adb67fc2b07c82fd996b6768",
    "mode": 420,
    "sha256": "81169fc88206627f9f13093cb8e1aa9077e2b53213db4cea5221632b9a6c18ac"
  },
  "tests/linux_units_to_jiffies_hz_v1_text.py": {
    "bytes": 19930,
    "git_blob": "cd1a11680249b0469e706fd7640e12716939ff6b",
    "mode": 420,
    "sha256": "04bbfa3d498138931ffbfec42f17b52c42dc58ff0bac8d59e44dd16c538541bd"
  },
  "tests/test_linux_units_to_jiffies_hz_v1.py": {
    "bytes": 72789,
    "git_blob": "fdacc9d744db3ef745b52f00d9fc59f5c9d9b127",
    "mode": 420,
    "sha256": "aaafc1a2622a952bda66539bafc8b85adc6685862084e6dacb96aabbca00c0b9"
  },
  "tools/author_linux_units_to_jiffies_hz_v1.py": {
    "bytes": 71655,
    "git_blob": "9efd8f0b5c9b5d5f818cac32d9f5484368b5ac8e",
    "mode": 420,
    "sha256": "cba7767fde742cf8736a8d5b13f7eabc3398f25c32316e9cf2c9c22e8b78d796"
  },
  "tests/compiler_reference/gcc_14_2_locked/gcc/doc/implement-c.texi": {
    "bytes": 25299,
    "sha256": "9f874ba692c35ab5ce874d9165dfa63ae486ad0473d8581f2174344d9af0ffa4",
    "git_blob": "c73cf878b9db350d46aa2ba79339c6c8e05df26c",
    "mode": 420
  },
  "tests/fixtures/linux_jiffies_clock_hz_v1/author_linux_units_to_jiffies_hz_v1.py.txt": {
    "bytes": 71655,
    "sha256": "cba7767fde742cf8736a8d5b13f7eabc3398f25c32316e9cf2c9c22e8b78d796",
    "git_blob": "9efd8f0b5c9b5d5f818cac32d9f5484368b5ac8e",
    "mode": 420
  },
  "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1.hepta.txt": {
    "bytes": 16218,
    "sha256": "8cba9ca9b3d07e354fa00a9ec0ba3c408236fbeb0677654d33ca56fe1bf22064",
    "git_blob": "ed65cf7942ee945ac3c5e43ce2b0372134ee0bca",
    "mode": 420
  },
  "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1_text.py.txt": {
    "bytes": 19930,
    "sha256": "04bbfa3d498138931ffbfec42f17b52c42dc58ff0bac8d59e44dd16c538541bd",
    "git_blob": "cd1a11680249b0469e706fd7640e12716939ff6b",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/Kbuild": {
    "bytes": 438,
    "sha256": "1fa7e22b68e0a60137c3cd81c1df16df9cc21020a65d6a751a0bbcebb3653b1f",
    "git_blob": "47ef8cb482e3bfd7e38af1236d8db2d8dace030d",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/arch/x86/include/asm/posix_types.h": {
    "bytes": 144,
    "sha256": "164faac20bfb4165f3c2267c199b75ad78a39f249597e2db015e9a564d7609a1",
    "git_blob": "374336e217ff7b1467aef8db843f0c68d5668504",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/Kbuild": {
    "bytes": 117,
    "sha256": "0d4c0278e93a0b2ce1efbc2d3872fbca69282af3041c1a4985a34c8dac1c4b13",
    "git_blob": "39606a856d3bc24b1328b56b42df888094b138c7",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types.h": {
    "bytes": 250,
    "sha256": "c7273fd75b14e5e029619af15bf176f5c676bf3ac0cf71ec7de9e1b3586acd19",
    "git_blob": "c661e95f0134dbedab539462c1d620e2071a8e5b",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/arch/x86/include/uapi/asm/posix_types_64.h": {
    "bytes": 609,
    "sha256": "5cdabc01dac0a3e9731ac16353210a615ca44e85b6ec9eafd2e79206e0b26c76",
    "git_blob": "515afb8059ce359f9deef21dba95003fc11e2781",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/include/asm-generic/param.h": {
    "bytes": 372,
    "sha256": "35763c3ded5ab8966539b4f3096a41de2c7b7d374d9e26ad99cf32426e6ffbc5",
    "git_blob": "8348c116aa3b8d94ceb15eb007be657853f275f5",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/include/linux/time64.h": {
    "bytes": 4793,
    "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
    "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/Kbuild": {
    "bytes": 928,
    "sha256": "7f798a9dee418ae8169e28cfcfd4646cfdbf265e74907ce99191c1029a5cc1c0",
    "git_blob": "ebb180aac74e310c6b03b3eb0acfee3e8ffa45c8",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/param.h": {
    "bytes": 422,
    "sha256": "aebe74d8dfe3078a039a3a5faad35d9840c67e6472239e78bd8340bb6deaebfe",
    "git_blob": "3ed505dfea13054e8abcd14ceed3e42e1fd44237",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/include/uapi/asm-generic/posix_types.h": {
    "bytes": 2446,
    "sha256": "7f53b56be32916547aca34f8cede9eb1018adea3d223b9f01ba30b1ff0e7ef3a",
    "git_blob": "0a90ad92dbf3a29df42901afeb643feeddbe87ae",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/include/uapi/linux/posix_types.h": {
    "bytes": 1098,
    "sha256": "bc68636a383418f235d3457e4b21cf27cefc7c7f3edea4c1f6706f1018db196f",
    "git_blob": "9a7a740b35a2c97b178228c291edbe04af84a2a6",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/include/vdso/jiffies.h": {
    "bytes": 278,
    "sha256": "8ddcec4187616b2a4855e4219b454ee0890a4eeb52bad4f51d8384d76a84a3c3",
    "git_blob": "8ca04a141412ecd5df4d0dfa58152bf9580f310f",
    "mode": 420
  },
  "tests/linux_reference/jiffies_clock_locked/scripts/Makefile.asm-headers": {
    "bytes": 3511,
    "sha256": "d7e2ce8e68e062d87191b6470e8e6249db7bbc83b023959c17beae436ee25598",
    "git_blob": "f1c3d287c14b04f1a718fd2f675c13e3788f92a6",
    "mode": 420
  },
  "src/linux_jiffies_clock_hz_v1.hepta": {
    "bytes": 19651,
    "sha256": "f7be9608c30dd8e98764c47b40f02424d59005ffcf0b5fc739bd898e433886bd",
    "git_blob": "b6f2cb722ae43451b29f73c9b4bd9fd2fecebeef",
    "mode": 420
  },
  "tools/author_linux_jiffies_clock_hz_v1.py": {
    "bytes": 77345,
    "sha256": "741139a76684d3afbc12a760f8e0c93d6495b6a65ef4b1df2eff0a21b8d88cc5",
    "git_blob": "5349bf06c305745dbcdb13db04a340007ae9c7cf",
    "mode": 420
  },
  "compatibility/native-linux-jiffies-clock-hz-v1-abi.json": {
    "bytes": 4947,
    "sha256": "9dabf6fe6d267b00e37c3c2fe353ed7dc309726aefc681a3ca8bf54e9301d678",
    "git_blob": "c23576186d244f0e086aa3dcc79b30740203277c",
    "mode": 420
  },
  "compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json": {
    "bytes": 18958,
    "sha256": "3b1f1e17ac4c71638e51a7caf037481d9ac4a7c349167a54c679a2f50fe38110",
    "git_blob": "58e1e717301cf3fefc0771e589f6a103ff9c7bc9",
    "mode": 420
  },
  "tests/linux_jiffies_clock_hz_v1_reference.py": {
    "bytes": 3318,
    "sha256": "cc32b3107e031688af3a629d01383625669d1f7353ed7d8cf313e6edd1a3de54",
    "git_blob": "a74f7809dc308604bc567a77df870e22e8b338d4",
    "mode": 420
  },
  "tests/linux_jiffies_clock_hz_v1_cases.py": {
    "bytes": 3457,
    "sha256": "436034565d1d95955cc5e210a8a68f83feaa56b099cea9ffd150f63e564e5357",
    "git_blob": "5191c41cbeeaac23aeb15769dfb7ade844decbc2",
    "mode": 420
  },
  "tests/linux_jiffies_clock_hz_v1_text.py": {
    "bytes": 18785,
    "sha256": "469503984eb657466e20474b44cd4ddd390302cf62e3ad872fb6f3d6c75c0ca5",
    "git_blob": "30b51f2344a8b4601c23b31e61ad65331d4f50d6",
    "mode": 420
  },
  "tests/test_linux_jiffies_clock_hz_v1.py": {
    "bytes": 51541,
    "sha256": "74f0a1b5ce844fb679cd9af68fea3592bbe93c596e14bcdc4d6c136b71e6bdcb",
    "git_blob": "eda1c078991de625da6c63e9b67da0cbed9feba7",
    "mode": 420
  },
  "tests/fixtures/linux_jiffies_clock_hz_v1/literal_goldens.py.txt": {
    "bytes": 8823,
    "sha256": "024b0bfe2b180250327f6dc9dd90b6e4544e43e3220a3a940c9ff53c3cc3f9a1",
    "git_blob": "ebc2df5628b152ec77f27af210902c26071b873d",
    "mode": 420
  },
  "tests/fixtures/linux_jiffies_clock_hz_v1/profile_goldens.py.txt": {
    "bytes": 1217,
    "sha256": "0d35047859f25c11c98141d5aa92a1cf15b26edb13a27d22589722eec6267c05",
    "git_blob": "22f2c40488c83e0c1f4340b67df0e51b03c2bbd6",
    "mode": 420
  },
  "tests/fixtures/linux_jiffies_clock_hz_v1/whole-parent-inverse.json": {
    "bytes": 202229,
    "sha256": "7001461f6d7093827ce784a644d4736eddc7a58dafc363338d4f6d3830e30379",
    "git_blob": "6dd6290dc31007d06b2f7471d6c54ed803225a68",
    "mode": 420
  }
}


def under(path, directory):
    return path == directory or directory in path.parents


def identity(path):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise ValueError("regular single-path input required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode):
        raise ValueError("file changed while reading: " + str(path))
    return {"path": str(path), "bytes": len(raw), "mode": stat.S_IMODE(after.st_mode),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def emit_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return identity(path)


def require_root_output(root, output):
    if not root.is_absolute() or root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("absolute canonical checkout root required")
    if not output.is_absolute() or output.resolve(strict=False) != output:
        raise ValueError("absolute canonical output required")
    if output.exists() or output.is_symlink() or under(output, root) or under(root, output):
        raise ValueError("fresh output outside and disjoint from checkout required")
    return root, output


def read_inputs(root, pins):
    if not pins:
        raise ValueError("explicit nonempty component input inventory required")
    identities, buffers = {}, {}
    for name, pin in sorted(pins.items()):
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("relative input name required")
        path = root / relative
        if path.resolve(strict=True) != path:
            raise ValueError("input path alias: " + name)
        row = identity(path)
        if {key: row[key] for key in IDENTITY_FIELDS} != pin:
            raise ValueError("published input identity differs: " + name)
        raw = path.read_bytes()
        if len(raw) != row["bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise ValueError("source changed before staging: " + name)
        identities[name], buffers[name] = row, raw
    return identities, buffers


def inventory(stage, pins):
    found = set()
    for path in stage.rglob("*"):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode) or path.is_symlink():
            raise ValueError("stage must contain only directories and regular files")
        found.add(path.relative_to(stage).as_posix())
    if found != set(pins):
        raise ValueError("stage inventory differs from exact component files")
    return found


def copy_stage(original, stage, before, buffers, pins):
    stage.mkdir(mode=0o700)
    for name, raw in sorted(buffers.items()):
        destination = stage / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as stream:
            stream.write(raw)
        destination.chmod(before[name]["mode"])
        if destination.read_bytes() != raw or (original / name).read_bytes() != raw:
            raise ValueError("source/stage full bytes differ: " + name)
        if stat.S_IMODE(destination.stat().st_mode) != before[name]["mode"]:
            raise ValueError("stage mode differs: " + name)
    inventory(stage, pins)
    staged, _ = read_inputs(stage, pins)
    return staged


def exact_tests(source, class_name, expected_count):
    tree = ast.parse(source)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)
               and node.name == class_name]
    if len(classes) != 1:
        raise ValueError("original test class missing")
    names = [node.name for node in classes[0].body if isinstance(node, ast.FunctionDef)
             and node.name.startswith("test_")]
    if len(names) != len(set(names)) or len(names) != expected_count:
        raise ValueError("exact original complete test methods required")
    return tuple(sorted(names))


def mult_shift_evidence(namespaces, config, text_module):
    """Collect all original observation lists without replaying any operation."""
    model = namespaces.get(config["tests"][-1][0], {})
    author = namespaces.get(config["tests"][0][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "source_refusals": author.get("SOURCE_REFUSALS", []),
        "scope": "Original mult_shift source/model observations; no replay or new oracle",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def limits_evidence(namespaces, config, text_module):
    """Collect the complete original lists without replaying HIA or the oracle."""
    model = namespaces.get(config["tests"][-1][0], {})
    author = namespaces.get(config["tests"][0][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "wrong_models": model.get("MODEL_WITNESSES", []),
        "source_refusals": author.get("SOURCE_REFUSALS", []),
        "scope": "Original limits source/model observations; no replay or new oracle",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def clockevent_evidence(namespaces, config, text_module):
    """Collect original clockevent lists; do not replay the model or interpreter."""
    model = namespaces.get(config["tests"][-1][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "scope": "Original clockevent source/model observations; no replay or new oracle",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def nsecs_jiffies_evidence(namespaces, config, text_module):
    """Retain original source observations without rerunning a model or HIA."""
    model = namespaces.get(config["tests"][-1][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "scope": "Original supplied-HZ source/model observations; no replay or new oracle",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def jiffies64_units_evidence(namespaces, config, text_module):
    """Retain all seven original lists and raw counters; do not replay a model."""
    model = namespaces.get(config["tests"][-1][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "gcd": model.get("GCD_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "scope": "Original supplied-HZ jiffies64 source/model observations; no replay or new oracle",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def jiffies_word_units_evidence(namespaces, config, text_module):
    """Retain all seven original lists and raw counters; do not replay a model."""
    model = namespaces.get(config["tests"][-1][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "gcd": model.get("GCD_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "scope": "Original supplied-HZ LP64 jiffies source/model observations; no replay or new oracle",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def units_jiffies_evidence(namespaces, config, text_module):
    """Retain all eight original lists and raw counters; do not replay a model."""
    model = namespaces.get(config["tests"][-1][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "coefficients": model.get("COEFFICIENT_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "gcd": model.get("GCD_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "scope": "Original supplied-HZ LP64 units-to-jiffies source/model observations; no replay or new oracle",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def jiffies_clock_evidence(namespaces, config, text_module):
    """Preserve all eight original lists and exact counters without replay."""
    model = namespaces.get(config["tests"][-1][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "profiles": model.get("PROFILE_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "divider": model.get("DIVIDER_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "source_refusals": model.get("SOURCE_REFUSALS", []),
        "scope": "Original supplied-HZ jiffies/timespec64/clock_t source observations; no model replay",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def initialize_kstrtoull_namespace(namespace, config, stage, work):
    """Initialize the frozen original source suite without calling its main."""
    test_path = "tests/test_linux_kstrtoull_v1.py"
    assert config["tests"] == [[test_path, "Controls", 14]]
    assert config["text_module"] == "linux_kstrtoull_v1_text"
    assert Path(namespace["__file__"]).resolve() == stage / test_path
    # runpy returns a copied namespace; the original functions retain their
    # defining globals. Update both explicitly, preserving every original list.
    scope = namespace["main"].__globals__
    assert scope["ROOT"] == stage
    assert namespace["record_case"].__globals__ is scope
    assert namespace["require_case"].__globals__ is scope
    methods = [value for name, value in vars(namespace["Controls"]).items()
               if name.startswith("test_")]
    assert len(methods) == 14 and all(method.__globals__ is scope for method in methods)
    assert all(scope[name] is None for name in ("author", "ref", "cases", "vm", "SOURCE", "PROGRAM"))
    original_lists = ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS",
                      "MUTANT_OBSERVATIONS", "PARSER_OBSERVATIONS")
    assert all(namespace[name] is scope[name] and type(scope[name]) is list
               for name in original_lists)
    module_specs = (("author", "author_linux_kstrtoull_v1", "tools/author_linux_kstrtoull_v1.py"),
                    ("ref", "linux_kstrtoull_v1_reference", "tests/linux_kstrtoull_v1_reference.py"),
                    ("cases", "linux_kstrtoull_v1_cases", "tests/linux_kstrtoull_v1_cases.py"),
                    ("vm", "linux_kstrtoull_v1_text", "tests/linux_kstrtoull_v1_text.py"))
    identities = {}
    test_identity = identity(stage / test_path)
    assert {key: test_identity[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[test_path]
    identities[test_path] = test_identity
    scope["OUTPUT"] = work
    for role, module_name, relative in module_specs:
        module = importlib.import_module(module_name)
        assert Path(module.__file__).resolve() == stage / relative
        row = identity(stage / relative)
        assert {key: row[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[relative]
        identities[relative] = row
        scope[role] = module
    assert scope["author"].SOURCE == "src/linux_kstrtoull_v1.hepta"
    source_path = stage / scope["author"].SOURCE
    source_identity = identity(source_path)
    assert {key: source_identity[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[scope["author"].SOURCE]
    scope["SOURCE"] = source_path.read_text(encoding="ascii")
    scope["PROGRAM"] = scope["vm"].parse(scope["SOURCE"])
    for key in ("OUTPUT", "author", "ref", "cases", "vm", "SOURCE", "PROGRAM"):
        namespace[key] = scope[key]
    evidence = {"modules": identities, "actual_hia": source_identity,
                "original_methods": 14, "called_original_main": False,
                "author_write_invoked": False, "original_lists_retained": list(original_lists)}
    namespace["_KSTRTOULL_INITIALIZATION"] = evidence
    return evidence


def kstrtoull_evidence(namespaces, config, text_module):
    """Retain the five original lists and exact VM counters without replay."""
    model = namespaces.get(config["tests"][-1][0], {})
    vectors = model.get("CORPUS_OBSERVATIONS", [])
    evidence = {
        "goldens": model.get("GOLDEN_OBSERVATIONS", []),
        "properties": model.get("PROPERTY_OBSERVATIONS", []),
        "mutants": model.get("MUTANT_OBSERVATIONS", []),
        "parser": model.get("PARSER_OBSERVATIONS", []),
        "initialization": model.get("_KSTRTOULL_INITIALIZATION", {}),
        "scope": "Original bounded kstrtoull source observations and counters; no model replay",
    }
    counters = {} if text_module is None else dict(text_module.COUNTERS)
    return vectors, evidence, counters


def initialize_kstr_conversions_namespace(namespace, config, stage, work, component):
    """Initialize one exact signed64 or two-export32 suite without its main."""
    specifications = {"kstrtoll": ("linux_kstrtoll_v1", 19),
                      "kstrto32": ("linux_kstrto32_v1", 22)}
    assert component in specifications
    prefix, count = specifications[component]
    test_path = "tests/test_" + prefix + ".py"
    assert config["tests"] == [[test_path, "Controls", count]]
    assert config["text_module"] == prefix + "_text"
    assert Path(namespace["__file__"]).resolve() == stage / test_path
    scope = namespace["main"].__globals__
    assert scope["ROOT"] == stage
    assert namespace["record_case"].__globals__ is scope
    assert namespace["require_case"].__globals__ is scope
    methods = [value for name, value in vars(namespace["Controls"]).items()
               if name.startswith("test_")]
    assert len(methods) == count and all(method.__globals__ is scope for method in methods)
    assert all(scope[name] is None for name in ("author", "ref", "cases", "vm", "SOURCE", "PROGRAM"))
    original_lists = ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS",
                      "MUTANT_OBSERVATIONS", "PARSER_OBSERVATIONS")
    assert all(namespace[name] is scope[name] and type(scope[name]) is list
               for name in original_lists)
    module_specs = (("author", "author_" + prefix, "tools/author_" + prefix + ".py"),
                    ("ref", prefix + "_reference", "tests/" + prefix + "_reference.py"),
                    ("cases", prefix + "_cases", "tests/" + prefix + "_cases.py"),
                    ("vm", prefix + "_text", "tests/" + prefix + "_text.py"))
    identities = {}
    test_identity = identity(stage / test_path)
    assert {key: test_identity[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[test_path]
    identities[test_path] = test_identity
    scope["OUTPUT"] = work
    for role, module_name, relative in module_specs:
        module = importlib.import_module(module_name)
        assert Path(module.__file__).resolve() == stage / relative
        row = identity(stage / relative)
        assert {key: row[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[relative]
        identities[relative] = row
        scope[role] = module
    assert scope["author"].SOURCE == "src/" + prefix + ".hepta"
    source_path = stage / scope["author"].SOURCE
    source_identity = identity(source_path)
    assert {key: source_identity[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[scope["author"].SOURCE]
    scope["SOURCE"] = source_path.read_text(encoding="ascii")
    scope["PROGRAM"] = scope["vm"].parse(scope["SOURCE"])
    for key in ("OUTPUT", "author", "ref", "cases", "vm", "SOURCE", "PROGRAM"):
        namespace[key] = scope[key]
    evidence = {"component": component, "modules": identities, "actual_hia": source_identity,
                "original_methods": count, "called_original_main": False,
                "author_write_invoked": False, "original_lists_retained": list(original_lists)}
    namespace["_KSTR_CONVERSIONS_INITIALIZATION"] = evidence
    return evidence


def kstr_conversions_evidence(namespaces, config, text_module):
    """Read the same original lists and counters, including refused VM calls."""
    model = namespaces[config["tests"][-1][0]]
    scope = model["main"].__globals__
    assert text_module is scope["vm"] and model["vm"] is text_module
    list_names = ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS",
                  "MUTANT_OBSERVATIONS", "PARSER_OBSERVATIONS")
    assert all(model[name] is scope[name] and type(scope[name]) is list for name in list_names)
    initialization = model["_KSTR_CONVERSIONS_INITIALIZATION"]
    assert initialization["original_methods"] == config["expected_tests"]
    evidence = {
        "goldens": model["GOLDEN_OBSERVATIONS"],
        "properties": model["PROPERTY_OBSERVATIONS"],
        "mutants": model["MUTANT_OBSERVATIONS"],
        "parser": model["PARSER_OBSERVATIONS"],
        "initialization": initialization,
        "scope": "Original bounded signed64/two-export32 source observations; no model replay",
    }
    return model["CORPUS_OBSERVATIONS"], evidence, dict(text_module.COUNTERS)


def initialize_hweight_bool_namespace(namespace, config, stage, work, component):
    """Bind the original source suite globals without executing its main."""
    specifications = {"hweight": ("linux_hweight_v1", 79700),
                      "kstrtobool": ("linux_kstrtobool_v1", 66052)}
    assert component in specifications
    prefix, vectors = specifications[component]
    test_path = "tests/test_" + prefix + ".py"
    assert config["tests"] == [[test_path, "Controls", 16]]
    assert config["expected_tests"] == 16 and config["expected_vectors"] == vectors
    assert config["text_module"] == prefix + "_text"
    assert config["evidence_env"] is None and config["evidence_kind"] == "hweight_bool_globals"
    assert Path(namespace["__file__"]).resolve() == stage / test_path
    scope = namespace["main"].__globals__
    assert scope["ROOT"] == stage and scope["OUTPUT"] is None
    methods = [value for name, value in vars(namespace["Controls"]).items()
               if name.startswith("test_")]
    assert len(methods) == 16 and all(method.__globals__ is scope for method in methods)
    list_names = ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS",
                  "MUTANT_OBSERVATIONS", "PARSER_OBSERVATIONS")
    if component == "kstrtobool":
        list_names += ("REFUSAL_OBSERVATIONS",)
        assert namespace["record_case"].__globals__ is scope
        assert namespace["require_case"].__globals__ is scope
        assert all(scope[name] is None for name in ("author", "ref", "cases", "vm", "SOURCE", "PROGRAM"))
    else:
        assert namespace["observe"].__globals__ is scope
        assert namespace["Controls"].setUpClass.__func__.__globals__ is scope
        assert all(scope[name] is None for name in ("RAW", "PROGRAM", "ROWS", "FACTS"))
    assert all(namespace[name] is scope[name] and type(scope[name]) is list for name in list_names)
    module_specs = (("author", "author_" + prefix, "tools/author_" + prefix + ".py"),
                    ("ref", prefix + "_reference", "tests/" + prefix + "_reference.py"),
                    ("cases", prefix + "_cases", "tests/" + prefix + "_cases.py"),
                    ("vm", prefix + "_text", "tests/" + prefix + "_text.py"))
    identities = {}
    test_identity = identity(stage / test_path)
    assert {key: test_identity[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[test_path]
    identities[test_path] = test_identity
    for role, module_name, relative in module_specs:
        module = importlib.import_module(module_name) if component == "kstrtobool" else scope[role]
        assert module.__name__ == module_name and Path(module.__file__).resolve() == stage / relative
        row = identity(stage / relative)
        assert {key: row[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[relative]
        identities[relative] = row
        if component == "hweight":
            assert namespace[role] is module
        scope[role] = module
    source_relative = scope["author"].SOURCE if component == "kstrtobool" else scope["author"].SOURCE_REL
    assert source_relative == "src/" + prefix + ".hepta"
    source_path = stage / source_relative
    source_identity = identity(source_path)
    assert {key: source_identity[key] for key in IDENTITY_FIELDS} == SOURCE_PIN_TABLE[source_relative]
    scope["OUTPUT"] = work
    if component == "kstrtobool":
        scope["SOURCE"] = source_path.read_text(encoding="ascii")
        scope["PROGRAM"] = scope["vm"].parse(scope["SOURCE"])
        namespace["SOURCE"], namespace["PROGRAM"] = scope["SOURCE"], scope["PROGRAM"]
    # Hweight's unchanged setUpClass performs its original parse/corpus/literal
    # initialization when unittest runs it. No suite or setup is called here.
    for key in ("OUTPUT", "author", "ref", "cases", "vm"):
        namespace[key] = scope[key]
    evidence = {"component": component, "modules": identities, "actual_hia": source_identity,
                "original_methods": 16, "called_original_main": False,
                "called_hweight_setup": False, "author_write_invoked": False,
                "original_lists_retained": list(list_names)}
    namespace["_HWEIGHT_BOOL_INITIALIZATION"] = evidence
    return evidence


def hweight_bool_evidence(namespaces, config, text_module):
    """Retain every original list and the unmodified interpreter counters."""
    model = namespaces[config["tests"][-1][0]]
    scope = model["main"].__globals__
    assert model["vm"] is text_module and scope["vm"] is text_module
    initialization = model["_HWEIGHT_BOOL_INITIALIZATION"]
    assert initialization["original_methods"] == config["expected_tests"] == 16
    list_names = initialization["original_lists_retained"]
    assert all(model[name] is scope[name] and type(scope[name]) is list for name in list_names)
    assert list_names == ["CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS",
                          "MUTANT_OBSERVATIONS", "PARSER_OBSERVATIONS"] + (
                              ["REFUSAL_OBSERVATIONS"] if initialization["component"] == "kstrtobool" else [])
    evidence = {"goldens": model["GOLDEN_OBSERVATIONS"],
                "properties": model["PROPERTY_OBSERVATIONS"],
                "mutants": model["MUTANT_OBSERVATIONS"],
                "parser": model["PARSER_OBSERVATIONS"],
                "initialization": initialization,
                "scope": "Original Hweight/Boolean source observations; no model replay or counter normalization"}
    if initialization["component"] == "kstrtobool":
        evidence["observer_pin_refusals"] = model["REFUSAL_OBSERVATIONS"]
    return model["CORPUS_OBSERVATIONS"], evidence, dict(text_module.COUNTERS)


def run_controls(root, output, driver_before, component):
    config = COMPONENTS[component]
    pins = {name: SOURCE_PIN_TABLE[name] for name in config["input_paths"]}
    expected_tests = config["expected_tests"]
    expected_vectors = config["expected_vectors"]
    stage, work = output / "HeptaKernel", output / "controls"
    work.mkdir(mode=0o700)
    (output / "temporary").mkdir(mode=0o700)
    before, buffers = read_inputs(root, pins)
    staged_before = copy_stage(root, stage, before, buffers, pins)
    names = {path: exact_tests(buffers[path], class_name, count)
             for path, class_name, count in config["tests"]}
    emit_json(output / "inputs-before.json", before)
    emit_json(output / "stage-before.json", staged_before)
    if config["evidence_env"]:
        os.environ[config["evidence_env"]] = str(work)
    os.environ["TMPDIR"] = str(output / "temporary")
    # Search only the bounded stage for project modules. The pinned original
    # test methods, authors, HIA text and independent integer models are unchanged.
    sys.path[:0] = [str(stage / "tests"), str(stage / "tools")]
    declared = set(pins)
    phase = "setup"
    events, refused, forbidden, project_reads = [], [], [], set()
    stdlib_roots = tuple(sorted({Path(sysconfig.get_path(key)).resolve()
                                for key in ("stdlib", "platstdlib")}))
    write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    active = True

    def refuse(event, arguments, reason):
        refused.append({"event": event, "phase": phase, "arguments": repr(arguments), "reason": reason})
        raise RuntimeError("source-entry refusal: " + reason)

    def classify(raw):
        if not isinstance(raw, (str, bytes, os.PathLike)):
            raise RuntimeError("unobserved file descriptor is not an admitted path")
        absolute = Path(os.path.abspath(os.fsdecode(raw)))
        resolved = absolute.resolve(strict=False)
        if absolute != resolved:
            raise RuntimeError("symlink/path alias refused")
        return resolved

    def audit(event, arguments):
        if not active:
            return
        denied = (event in FORBIDDEN or event.startswith("socket.")
                  or event.startswith("ctypes.") or event.startswith("os.exec")
                  or event.startswith("os.spawn")
                  or (event == "import" and arguments
                      and str(arguments[0]).split(".")[0] in {"ctypes", "subprocess", "socket"}))
        if denied:
            forbidden.append({"event": event, "phase": phase, "arguments": repr(arguments)})
            raise RuntimeError("source-only entry forbids " + event)
        if event == "open":
            raw, mode, flags = arguments
            try:
                path = classify(raw)
            except BaseException as error:
                refuse(event, arguments, str(error))
            writing = ((isinstance(mode, str) and any(character in mode for character in "wax+"))
                       or (isinstance(flags, int) and bool(flags & write_flags)))
            if writing:
                if not under(path, output) or under(path, stage):
                    refuse(event, arguments, "write outside evidence or into immutable stage")
            elif under(path, stage):
                name = path.relative_to(stage).as_posix()
                if name not in declared:
                    refuse(event, arguments, "undeclared staged project read")
                if phase == "tests":
                    project_reads.add(name)
            elif under(path, root):
                name = path.relative_to(root).as_posix()
                if name not in declared and path != Path(__file__).resolve():
                    refuse(event, arguments, "undeclared original checkout read")
            elif not (under(path, output) or any(under(path, base) for base in stdlib_roots)):
                refuse(event, arguments, "read outside exact source, evidence and standard library")
            events.append({"event": event, "phase": phase, "path": str(path),
                           "mode": mode, "flags": flags, "write": bool(writing)})
        elif event in ("os.mkdir", "os.remove", "os.rmdir", "os.chmod", "os.utime",
                       "os.rename", "os.replace", "os.link", "os.symlink"):
            if event in ("os.link", "os.symlink"):
                refuse(event, arguments, "links are forbidden")
            raw_paths = arguments[:2] if event in ("os.rename", "os.replace") else arguments[:1]
            for raw in raw_paths:
                try:
                    path = classify(raw)
                except BaseException as error:
                    refuse(event, arguments, str(error))
                if not under(path, output) or under(path, stage):
                    refuse(event, arguments, "mutation outside evidence or into immutable stage")
            events.append({"event": event, "phase": phase, "arguments": repr(arguments)})

    sys.addaudithook(audit)
    report = {
        "schema": SCHEMA, "status": "FAIL", "root": str(root), "stage": str(stage),
        "output": str(output), "published_commit": config.get("source_commit", SOURCE_COMMIT), "component": component,
        "original_inputs": before, "stage_inputs_before": staged_before,
        "source_input_count": len(pins), "driver_before": driver_before,
        "test_names": names, "expected_tests": expected_tests,
        "scope": "Exact pinned component files staged before imports; original source/model suites only",
    }
    result, namespaces, error = None, {}, None
    try:
        phase = "tests"
        with (work / "tests.stdout").open("w") as stdout, (work / "tests.stderr").open("w") as stderr:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                suite = unittest.TestSuite()
                for path, class_name, count in config["tests"]:
                    namespace = runpy.run_path(str(stage / path),
                                               run_name=component + "_" + class_name + "_source_entry")
                    if component == "kstrtoull":
                        initialize_kstrtoull_namespace(namespace, config, stage, work)
                    elif component in ("kstrtoll", "kstrto32"):
                        initialize_kstr_conversions_namespace(namespace, config, stage, work, component)
                    elif component in ("hweight", "kstrtobool"):
                        initialize_hweight_bool_namespace(namespace, config, stage, work, component)
                    namespaces[path] = namespace
                    cases = unittest.defaultTestLoader.loadTestsFromTestCase(namespace[class_name])
                    if cases.countTestCases() != count:
                        raise RuntimeError("original component class test count changed")
                    suite.addTests(cases)
                if suite.countTestCases() != expected_tests:
                    raise RuntimeError("original component suite test count changed")
                result = unittest.TextTestRunner(stream=stderr, verbosity=2).run(suite)
        if result.testsRun != expected_tests or not result.wasSuccessful() or result.skipped:
            raise RuntimeError("original source/model suite failed or skipped")
    except BaseException:
        error = traceback.format_exc()

    try:
        phase = "readback"
        report.update(tests_run=0 if result is None else result.testsRun,
                      failures=[] if result is None else [{"test": str(test), "trace": detail}
                                                        for test, detail in result.failures],
                      errors=[] if result is None else [{"test": str(test), "trace": detail}
                                                      for test, detail in result.errors],
                      skipped=[] if result is None else [{"test": str(test), "reason": reason}
                                                       for test, reason in result.skipped])
        if error is not None:
            report["exception"] = error
        evidence_namespace = namespaces.get(config["tests"][-1][0], {})
        if config["evidence_kind"] == "delta_globals":
            vectors = evidence_namespace.get("CORPUS_OBSERVATIONS", [])
            evidence = {"mutants": evidence_namespace.get("MUTANT_OBSERVATIONS", []),
                        "interpreter_stats": evidence_namespace.get("INTERPRETER_STATS", {}),
                        "scope": "Original delta suite corpus observations; no replay or new oracle"}
            interpreter_counters = dict(evidence["interpreter_stats"])
        elif config["evidence_kind"] == "clockevent_globals":
            vectors, evidence, interpreter_counters = clockevent_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "nsecs_jiffies_globals":
            vectors, evidence, interpreter_counters = nsecs_jiffies_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "jiffies64_units_globals":
            vectors, evidence, interpreter_counters = jiffies64_units_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "jiffies_word_units_globals":
            vectors, evidence, interpreter_counters = jiffies_word_units_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "units_jiffies_globals":
            vectors, evidence, interpreter_counters = units_jiffies_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "kstrtoull_globals":
            vectors, evidence, interpreter_counters = kstrtoull_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "kstr_conversions_globals":
            vectors, evidence, interpreter_counters = kstr_conversions_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "hweight_bool_globals":
            vectors, evidence, interpreter_counters = hweight_bool_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "jiffies_clock_globals":
            vectors, evidence, interpreter_counters = jiffies_clock_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "limits_globals":
            vectors, evidence, interpreter_counters = limits_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        elif config["evidence_kind"] == "mult_shift_globals":
            vectors, evidence, interpreter_counters = mult_shift_evidence(
                namespaces, config, sys.modules.get(config["text_module"]))
        else:
            evidence = evidence_namespace.get("EVIDENCE", {})
            vectors = evidence.get("vectors", [])
            text_module = sys.modules.get(config["text_module"])
            interpreter_counters = {} if text_module is None else dict(text_module.COUNTERS)
        vector_path = work / "oracle-vectors.jsonl"
        with vector_path.open("xb") as stream:
            for vector in vectors:
                stream.write((json.dumps(vector, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
        report["vectors"] = {"actual_rows": len(vectors), **identity(vector_path)}
        report["model_evidence"] = emit_json(work / "model-evidence.json",
                                           {key: value for key, value in evidence.items() if key != "vectors"})
        report["text_interpreter_actual"] = interpreter_counters
        after, _ = read_inputs(root, pins)
        staged_after, _ = read_inputs(stage, pins)
        inventory(stage, pins)
        report["original_inputs_after"], report["stage_inputs_after"] = after, staged_after
        report["all_original_bytes_modes_unchanged"] = before == after
        report["all_staged_bytes_modes_unchanged"] = staged_before == staged_after
        report["driver_after"] = identity(Path(__file__).resolve())
        report["driver_unchanged"] = report["driver_after"] == driver_before
        modules = {}
        for name, module in sorted(tuple(sys.modules.items())):
            raw_path = getattr(module, "__file__", None)
            if raw_path:
                path = Path(raw_path)
                if path.is_file() and not path.is_symlink():
                    path = path.resolve(strict=True)
                    if under(path, stage) or any(under(path, base) for base in stdlib_roots):
                        modules[name] = identity(path)
        report["loaded_modules"] = modules
        report["loaded_project_modules"] = {name: row for name, row in modules.items()
                                            if under(Path(row["path"]), stage)}
        report["actual_project_reads"] = sorted(project_reads)
        report["actual_project_read_count"] = len(project_reads)
        report["project_read_set_equal"] = project_reads == declared
        report["inner_streams"] = {name: identity(work / name)
                                   for name in ("tests.stdout", "tests.stderr")}
        report["forbidden_events"], report["refused_paths"] = list(forbidden), list(refused)
        report["path_events"] = list(events)
        report["new_hia_compilers"] = report["new_decoders"] = report["new_gates"] = 0
        report["subject_loads"] = report["native_calls"] = report["guest_executions"] = 0
        report["status"] = "PASS" if (
            error is None and result is not None and result.wasSuccessful()
            and not result.skipped and result.testsRun == expected_tests
            and len(vectors) == expected_vectors and project_reads == declared
            and before == after and staged_before == staged_after and report["driver_unchanged"]
            and not forbidden and not refused
        ) else "FAIL"
    except BaseException:
        report["readback_exception"] = traceback.format_exc()
        report["status"] = "FAIL"
    finally:
        active = False
    emit_json(output / "report.json", report)
    for name, target in (("tests.stdout", sys.stdout), ("tests.stderr", sys.stderr)):
        path = work / name
        if path.is_file():
            target.write(path.read_text())
            target.flush()
    print(json.dumps({"status": report["status"], "tests_run": report.get("tests_run", 0),
                      "component": component, "source_inputs": len(pins),
                      "vectors": report.get("vectors", {}).get("actual_rows", 0),
                      "actual_project_reads": report.get("actual_project_read_count", 0)}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise SystemExit("Use a fresh python -I -S -B process")
    if sys.flags.optimize or not __debug__:
        raise SystemExit("Assertions are required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", required=True, choices=tuple(COMPONENTS))
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, output = require_root_output(args.root, args.output)
    os.umask(0o077)
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    # -B forbids bytecode writes but still permits importlib cache probes.
    # Redirect those probes into this fresh private output before project imports;
    # staged undeclared reads retain their original unconditional refusal.
    previous_pycache_prefix = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    driver_before = identity(Path(__file__).resolve())
    emit_json(output / "invocation.json", {
        "executable": sys.executable, "argv": sys.argv, "cwd": str(Path.cwd()),
        "root": str(root), "output": str(output), "driver": driver_before,
        "component": args.component, "source_snapshot": COMPONENTS[args.component].get("source_commit", SOURCE_COMMIT),
        "bytecode_cache": {"previous_prefix": previous_pycache_prefix,
                           "active_prefix": sys.pycache_prefix,
                           "dont_write_bytecode": sys.dont_write_bytecode,
                           "stage_undeclared_reads_still_refused": True},
        "isolation": {"isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
                      "dont_write_bytecode": sys.flags.dont_write_bytecode, "optimize": sys.flags.optimize},
    })
    try:
        return run_controls(root, output, driver_before, args.component)
    except BaseException:
        emit_json(output / "entry-failure.json", {"status": "FAIL", "exception": traceback.format_exc()})
        raise


if __name__ == "__main__":
    raise SystemExit(main())
