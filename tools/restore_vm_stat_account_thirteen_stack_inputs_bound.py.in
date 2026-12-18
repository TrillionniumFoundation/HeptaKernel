#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE ONLY: restore the172 actual new99 stack inputs before one Analyzer.

All actual graph, inspection, source-review and catalog bindings remain None.
No bytes are read from project inputs and no output is created until a separate
literal catalog binding is independently reviewed. The original token-isolated
ZIP downloader, complete CRC/USTAR checks and fixed Python3.13.5 rules remain.
Three complete original graph transports restore159 graph files; five original
support inputs and eight new99 inspection files complete the172-row input set.
Two original compiler snapshots keep their mode0500 and are never executed.

The retained original Inspector ZIP contains its complete56-member archive.
Its exact regular ZIP inventory, any outside setup copies, and every identity
come from actual custody; no old58 or65 count is projected onto a future ZIP.
No Inspector, objdump, Analyzer, compiler, linker, HIA model or subject runs here.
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
import ssl
import stat
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/restore_vm_stat_account_thirteen_stack_inputs.py"
COLLECTOR_PATH = "tools/check_disk_init_vm_stat_account_thirteen_stack_ci.py"
WORKFLOW = ".github/workflows/disk-init-vm-stat-account-thirteen-stack.yml"
CATALOG = "compatibility/vm-stat-account-thirteen-stack-restoration-inputs.json"
CATALOG_ID = {"bytes":44260,"sha256":"cfa8f7bdedea61847890a2f200b969b63b944c17341e500542acfd3bb7beec83","git_blob":"a0992acda4a14332878f1a086e106cd73620d727"}
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
MAX_ZIP_ENTRIES = 4096
MAX_ZIP_DECLARED_BYTES = 2 * 1024 * 1024 * 1024
MAX_API_BYTES = 1024 * 1024
NETWORK_SECONDS = 60
PROCESS_SECONDS = 600
MEMORY_BYTES = 512 * 1024 * 1024
ORIGINAL_DIRECTORY = "heptakernel-vm-account-new99-inspector"
ORIGINAL_SETUP_DIRECTORY = "heptakernel-vm-account-new99-inspector-environment"
ORIGINAL_ARCHIVE_SCHEMA = "heptakernel.vm-stat-account-new99-inspector-ci-archive.v1"
ORIGINAL_PARENT_SCHEMA = "heptakernel.vm-stat-account-new99-inspector-ci.v1"
ORIGINAL_INSPECTOR_SCHEMA = "heptakernel.vm-stat-account-objdump-observation.v1"
ORIGINAL_ENVIRONMENT_SCHEMA = "heptakernel.vm-stat-account-new99-inspector-environment-observation.v1"
TOOL_PATH = "/usr/bin/x86_64-linux-gnu-objdump"
TOOL_ID = {"bytes": 396336, "sha256": "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f",
           "git_blob": "adf9d6cfa9d6d590a505ed5f842327a0b0a90209"}
SETUP_NAMES = ("update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt",
               "install.stdout", "install.stderr", "step.exit")
PACKAGE_VERSIONS = json.loads(r'''{
  "binutils": "2.44-3",
  "binutils-common": "2.44-3",
  "binutils-x86-64-linux-gnu": "2.44-3",
  "ca-certificates": "20250419+deb13u1",
  "git": "1:2.47.3-0+deb13u1",
  "libbinutils": "2.44-3",
  "libc6": "2.41-12+deb13u6",
  "libctf-nobfd0": "2.44-3",
  "libctf0": "2.44-3",
  "libjansson4": "2.14-2+b3",
  "libsframe1": "2.44-3",
  "python3": "3.13.5-1"
}''')
ORIGINAL_EXPORT_NAMES = ("evidence.tar.gz", "archive-manifest.json", "run/report.json",
                         "run/inspection/report.json", "run/environment/observation.json")
RESTORATION_SCHEMA = "heptakernel.vm-stat-account-thirteen-stack-original-input-restoration.v1"
RESTORATION_STATUS = "COMPLETE_ORIGINAL172_INPUT_RESTORATION_NO_ANALYZER"


BASE_STACK = "tools/check_disk_init_vm_stat_account_thirteen_component_stack.py.in"
HELPER_PATH = "tools/check_disk_init_views_component_stack.py"
ANALYZER_PATH = "tools/check_disk_init_boot_stack.py"
POLICY_PATH = "compatibility/disk-init-boot-stack-abi.json"
ACCEPTANCE_PLAN = "validation/vm-stat-account-thirteen-root-source-8180/acceptance-plan.json"
BASE_STACK_PEER = "validation/vm-stat-account-thirteen-root-source-8180/independent-source-review.json"
INSPECTOR_TEMPLATE = "tools/inspect_disk_init_vm_stat_account_text.py.in"
INSPECTOR_COLLECTOR_TEMPLATE = "tools/check_disk_init_vm_stat_account_inspector_ci.py.in"
INSPECTOR_WORKFLOW_TEMPLATE = ".github/workflows/disk-init-vm-stat-account-inspector.yml.in"
INSPECTOR_PEER = "validation/vm-stat-account-new99-inspector-ci-source-8180/independent-source-review.json"
HISTORICAL_ENVIRONMENT = "validation/combined-outline-original98-link-ci-50078267297/original-environment-observation.json"
INPUT_DIRECTORY_NAME = "heptakernel-vm-account-thirteen-stack-inputs"
OUTPUT_DIRECTORY_NAME = "heptakernel-vm-account-thirteen-stack"
RESTORATION_DIRECTORY_NAME = "heptakernel-vm-account-thirteen-stack-restoration"
SETUP_DIRECTORY_NAME = "heptakernel-vm-account-thirteen-stack-environment"
PREPARATION_SCHEMA = "heptakernel.vm-stat-account-thirteen-stack-restoration-inputs.v1"
RECIPE_SCHEMA = "heptakernel.vm-stat-account-thirteen-stack-bound-input-recipe.v1"
BOUND_DOCSTRING = '"""Analyze thirteen component stack roots in the qualified new99 image.\n\nOnly fifteen identity/schema assignments and this docstring differ from the\nreviewed fce72 template. The original Analyzer, policy, full twelve functions,\ninstruction decoder and analysis algorithm remain unchanged. Each requested\nroot must satisfy 3 * incoming + 4096 <= 65536. External caller, IRQ, fault,\nlive MM and runtime authority remain unqualified. No original tool is rerun.\n"""'
FIXED_INPUTS = json.loads(r'''{
  "tools/check_disk_init_vm_stat_account_thirteen_component_stack.py.in": {
    "bytes": 71759,
    "sha256": "ea60fb8cd03368763d434ae1be145488432a7efed98a199b9efe3479831d6b30",
    "git_blob": "fce72e76fc68e31a61a9217339d3bd02cd4cd9d5"
  },
  "tools/check_disk_init_views_component_stack.py": {
    "bytes": 43635,
    "sha256": "f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07",
    "git_blob": "6e9e75f1a4e3293e481e36c28636c350fd8a39bc"
  },
  "tools/check_disk_init_boot_stack.py": {
    "bytes": 32251,
    "sha256": "bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37",
    "git_blob": "21dc285a6edaff200e0207a59ad6c95a097646c6"
  },
  "compatibility/disk-init-boot-stack-abi.json": {
    "bytes": 2251,
    "sha256": "a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972",
    "git_blob": "69d99ca24efd3b8eae23675a713657bfe5342869"
  },
  "validation/vm-stat-account-thirteen-root-source-8180/independent-source-review.json": {
    "bytes": 12322,
    "sha256": "69336c109f8522d655183e35f410554c5a7852d82259204194516cc5dbe63740",
    "git_blob": "4d00ad71e0549320c3fc121509b1934f86121d04"
  },
  "validation/vm-stat-account-thirteen-root-source-8180/acceptance-plan.json": {
    "bytes": 63351,
    "sha256": "70f5be7320ff0c1ade2b711143dd93b1b927dc1acf79e4684206acfbbf3135d9",
    "git_blob": "2d6409fcf85dce98f9a7c4a228cbc13ee4717f44"
  },
  "tools/inspect_disk_init_vm_stat_account_text.py.in": {
    "bytes": 10293,
    "sha256": "e7abb987833dd2060b58f187dea535895becee41d867d1f745c760b7f7e5df97",
    "git_blob": "c27f10b68af7be06a289e373d2fc58a4c00becf6"
  },
  "tools/check_disk_init_vm_stat_account_inspector_ci.py.in": {
    "bytes": 77249,
    "sha256": "28ced3c6ba7d0479bd61472757cd4ebc723632045d7c0528af6a218c8942a4f1",
    "git_blob": "59ac4a9ed7d39c2d4c25a57718211bca5b1786b6"
  },
  ".github/workflows/disk-init-vm-stat-account-inspector.yml.in": {
    "bytes": 7982,
    "sha256": "a9295be504d4154c9381d392b4e5b30563a34a7df5ca1b5e8cebaaa295650104",
    "git_blob": "d226e54e5b3b9d7babd0ade0c1cb320fa19a9b7e"
  },
  "validation/vm-stat-account-new99-inspector-ci-source-8180/independent-source-review.json": {
    "bytes": 10065,
    "sha256": "ed20a6da9b48b901db3214782c65d479cc472b814e880425850441a46aee1fa3",
    "git_blob": "5a4950db7371031f635e1ca590ff9887ba02ceae"
  },
  "validation/combined-outline-original98-link-ci-50078267297/original-environment-observation.json": {
    "bytes": 51078,
    "sha256": "265d69df2e2a4540c7c9764b0d2dda1685db27a2aabdd0a3ecb9b2342f502336",
    "git_blob": "b2f1999e38824d253559531bed14812f898afc27"
  }
}''')
FUTURE_INPUT_PATHS = json.loads(r'''{
  "recipe": "validation/vm-stat-account-thirteen-stack-bound-8180/input-recipe.json",
  "bound-stack-source": "tools/check_disk_init_vm_stat_account_thirteen_component_stack_bound.py.in",
  "bound-stack-peer": "validation/vm-stat-account-thirteen-stack-bound-8180/independent-source-review.json",
  "bound-stack-root": "validation/vm-stat-account-thirteen-stack-bound-8180/root-source-review.json",
  "original-inspection-custody": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/inspector-root-custody.json",
  "graph-independent-review": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-independent-review.json",
  "graph-root-review": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-root-review.json",
  "graph-objects-a": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-objects-a.tar.gz.b64",
  "graph-objects-b": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-objects-b.tar.gz.b64",
  "graph-other": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-other.tar.gz.b64",
  "api-run": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/inspector-api-run.json",
  "api-jobs": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/inspector-api-jobs.json",
  "api-artifacts": "validation/vm-stat-account-thirteen-stack-bound-8180/inputs/inspector-api-artifacts.json"
}''')
ROOTS = json.loads(r'''[
  "native_disk_init_brk_mlock_admission",
  "native_disk_init_brk_mlock_syscall",
  "native_linux_may_expand_vm",
  "native_linux_vm_stat_account_shadow_disabled",
  "native_linux_vm_stat_account_shadow_enabled",
  "native_disk_init_shared_anon_init",
  "native_disk_init_shared_anon_syscall",
  "native_disk_init_brk_syscall",
  "native_disk_init_vm_frame",
  "native_disk_init_anon_init",
  "native_disk_init_brk_data_syscall",
  "native_disk_init_vm_account_stage",
  "native_disk_init_vm_account_commit"
]''')
PENDING_ASSIGNMENTS = json.loads(r'''{
  "LINK_REPORT_SHA": "LINK_REPORT_SHA = None",
  "LINK_REVIEW_SHA": "LINK_REVIEW_SHA = None",
  "LINK_REVIEW_SCHEMA": "LINK_REVIEW_SCHEMA = None",
  "LINK_DRIVER_BLOB": "LINK_DRIVER_BLOB = None",
  "IMAGE_SHA": "IMAGE_SHA = None",
  "INSPECTION_REPORT_SHA": "INSPECTION_REPORT_SHA = None",
  "INSPECTION_SCHEMA": "INSPECTION_SCHEMA = None",
  "INSPECTION_OBJECTS_FIELD": "INSPECTION_OBJECTS_FIELD = None",
  "INSPECTOR_BLOB": "INSPECTOR_BLOB = None",
  "NEW_COMPILER_REPORT_IDS": "NEW_COMPILER_REPORT_IDS = {'vm': None, 'account_transaction': None}",
  "NEW_OBJECT_REVIEW_IDS": "NEW_OBJECT_REVIEW_IDS = {'vm': None, 'account_transaction': None}",
  "NEW_CONFIG_IDS": "NEW_CONFIG_IDS = {'vm': None, 'account_transaction': None}",
  "NEW_WORKFLOW_IDS": "NEW_WORKFLOW_IDS = {'vm': None, 'account_transaction': None}",
  "NEW_CI_RUNS": "NEW_CI_RUNS = {'vm': None, 'account_transaction': None}",
  "NEW_OBJECT_IDS": "NEW_OBJECT_IDS = {'vm': None, 'account_transaction': None}"
}''')
GRAPH_INPUT_PATHS = json.loads(r'''[
  "objects/original-00.o",
  "objects/original-01.o",
  "objects/original-02.o",
  "objects/original-03.o",
  "objects/original-04.o",
  "objects/original-05.o",
  "objects/original-06.o",
  "objects/original-07.o",
  "objects/original-08.o",
  "objects/original-09.o",
  "objects/original-10.o",
  "objects/original-11.o",
  "objects/original-12.o",
  "objects/original-13.o",
  "objects/original-14.o",
  "objects/original-15.o",
  "objects/original-16.o",
  "objects/original-17.o",
  "objects/original-18.o",
  "objects/original-19.o",
  "objects/original-20.o",
  "objects/original-21.o",
  "objects/original-22.o",
  "objects/original-23.o",
  "objects/original-24.o",
  "objects/original-25.o",
  "objects/original-26.o",
  "objects/original-27.o",
  "objects/original-28.o",
  "objects/original-29.o",
  "objects/original-30.o",
  "objects/original-31.o",
  "objects/original-32.o",
  "objects/original-33.o",
  "objects/original-34.o",
  "objects/original-35.o",
  "objects/original-36.o",
  "objects/original-37.o",
  "objects/original-38.o",
  "objects/original-39.o",
  "objects/original-40.o",
  "objects/original-41.o",
  "objects/original-42.o",
  "objects/original-43.o",
  "objects/original-44.o",
  "objects/original-45.o",
  "objects/original-46.o",
  "objects/original-47.o",
  "objects/original-48.o",
  "objects/original-49.o",
  "objects/original-50.o",
  "objects/original-51.o",
  "objects/original-52.o",
  "objects/original-53.o",
  "objects/original-54.o",
  "objects/original-55.o",
  "objects/original-56.o",
  "objects/original-57.o",
  "objects/anon-map-outlined.o",
  "objects/original-59.o",
  "objects/original-62.o",
  "objects/original-64.o",
  "objects/original-65.o",
  "objects/original-66.o",
  "objects/original-67.o",
  "objects/original-68.o",
  "objects/original-70.o",
  "objects/original-71.o",
  "objects/original-72.o",
  "objects/original-73.o",
  "objects/original-74.o",
  "objects/original-77.o",
  "objects/original-78.o",
  "objects/original-79.o",
  "objects/original-80.o",
  "objects/original-81.o",
  "objects/original-82.o",
  "objects/original-83.o",
  "objects/original-84.o",
  "objects/original-85.o",
  "objects/original-86.o",
  "objects/original-87.o",
  "objects/original-88.o",
  "objects/original-89.o",
  "objects/shared-user-frame.o",
  "objects/shared-provider-86.o",
  "objects/shared-provider-87.o",
  "objects/shared-provider-88.o",
  "objects/shared-provider-89.o",
  "objects/shared-heap.o",
  "objects/shared-plan.o",
  "objects/shared-transfer.o",
  "objects/brk-data-admission.o",
  "objects/brk-mlock-account-vm-frame.o",
  "objects/brk-mlock-admission.o",
  "objects/linux-may-expand-vm.o",
  "objects/linux-vm-stat-account-shadow-disabled.o",
  "objects/linux-vm-stat-account-shadow-enabled.o",
  "objects/vm-account-transaction.o",
  "inputs/vm-compile-report.json",
  "inputs/vm-compile-independent-review.json",
  "compile-evidence/vm/inputs/configuration.json",
  "compile-evidence/vm/inputs/tools/compile_vm_account_original.py",
  "compile-evidence/vm/inputs/.github/workflows/vm-account-original-compile.yml",
  "compile-evidence/vm/inputs/repository/validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler",
  "compile-evidence/vm/inputs/repository/tools/check_disk_init_shared_frame_objects.py",
  "compile-evidence/vm/inputs/repository/tools/vm_views_contract.py",
  "compile-evidence/vm/inputs/repository/tests/hia_link_scalar_support.py",
  "compile-evidence/vm/inputs/repository/src/disk_init_brk_mlock_account_vm_frame.hepta.in",
  "compile-evidence/vm/compiler",
  "compile-evidence/vm/observer/inputs/tests/hia_link_scalar_support.py",
  "compile-evidence/vm/observer/inputs/tools/vm_views_contract.py",
  "compile-evidence/vm/compile-1.stdout",
  "compile-evidence/vm/compile-1.stderr",
  "compile-evidence/vm/compile-2.stdout",
  "compile-evidence/vm/compile-2.stderr",
  "compile-evidence/vm/candidate.o",
  "compile-evidence/vm/object-observation.json",
  "inputs/account-transaction-compile-report.json",
  "inputs/account-transaction-compile-independent-review.json",
  "compile-evidence/account_transaction/inputs/configuration.json",
  "compile-evidence/account_transaction/inputs/tools/compile_vm_account_original.py",
  "compile-evidence/account_transaction/inputs/.github/workflows/vm-account-original-compile.yml",
  "compile-evidence/account_transaction/inputs/repository/validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler",
  "compile-evidence/account_transaction/inputs/repository/tools/check_disk_init_shared_frame_objects.py",
  "compile-evidence/account_transaction/inputs/repository/tools/vm_views_contract.py",
  "compile-evidence/account_transaction/inputs/repository/tests/hia_link_scalar_support.py",
  "compile-evidence/account_transaction/inputs/repository/src/disk_init_vm_account_transaction.hepta.in",
  "compile-evidence/account_transaction/compiler",
  "compile-evidence/account_transaction/observer/inputs/tests/hia_link_scalar_support.py",
  "compile-evidence/account_transaction/observer/inputs/tools/vm_views_contract.py",
  "compile-evidence/account_transaction/compile-1.stdout",
  "compile-evidence/account_transaction/compile-1.stderr",
  "compile-evidence/account_transaction/compile-2.stdout",
  "compile-evidence/account_transaction/compile-2.stderr",
  "compile-evidence/account_transaction/candidate.o",
  "compile-evidence/account_transaction/object-observation.json",
  "inputs/parent-98-report.json",
  "inputs/parent-98-independent-review.json",
  "inputs/retired/brk-mlock-stack-vm-frame.o",
  "inputs/adapter.py",
  "inputs/linker",
  "inputs/frozen/tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in",
  "inputs/frozen/tools/check_disk_init_shared_frame_graph.py",
  "inputs/frozen/tests/hia_link_scalar_support.py",
  "inputs/frozen/tools/compile_vm_account_original.py",
  "inputs/frozen/tools/check_disk_init_shared_frame_objects.py",
  "inputs/frozen/tools/vm_views_contract.py",
  "inputs/frozen/src/disk_init_brk_mlock_account_vm_frame.hepta.in",
  "inputs/frozen/src/disk_init_vm_account_transaction.hepta.in",
  "inputs/frozen/compatibility/disk-init-vm-stat-account-linked-abi.json",
  "inputs/frozen/compatibility/disk-init-vm-stat-account-transaction-contract.json",
  "inputs/frozen/validation/disk-init-vm-stat-account-source-8180/expected-vm-metadata.hex",
  "inputs/frozen/validation/disk-init-vm-stat-account-source-8180/expected-adapter-metadata.hex",
  "inputs/frozen/validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler",
  "analysis.elf",
  "link.stdout",
  "link.stderr",
  "report.json"
]''')

RECIPE = FUTURE_INPUT_PATHS["recipe"]
READONLY_COMPILER_PATHS = {
    "compile-evidence/vm/compiler", "compile-evidence/account_transaction/compiler"}
SUPPORT_PATHS = {
    "driver.py": FUTURE_INPUT_PATHS["bound-stack-source"],
    "views-helper.py": HELPER_PATH, "analyzer.py": ANALYZER_PATH,
    "policy.json": POLICY_PATH,
    "graph-independent-review.json": FUTURE_INPUT_PATHS["graph-independent-review"]}
SUPPORT_ROLES = {
    "driver.py": "bound-stack-driver", "views-helper.py": "helper",
    "analyzer.py": "analyzer", "policy.json": "policy",
    "graph-independent-review.json": "graph-independent-review"}
INSPECTION_ROLES = {
    "report.json": "inspection:report.json", "objdump.stdout": "inspection:objdump.stdout",
    "objdump.stderr": "inspection:objdump.stderr",
    "inputs/analysis.elf": "inspection:image", "inputs/objdump": "inspection:tool",
    "inputs/observer.py": "inspection:observer", "inputs/graph-report.json": "inspection:graph",
    "inputs/graph-independent-review.json": "inspection:graph_review"}

ORIGINAL_FIXED_SOURCES = json.loads(r'''{
  "tools/inspect_disk_init_vm_stat_account_text.py.in": {
    "bytes": 10293,
    "sha256": "e7abb987833dd2060b58f187dea535895becee41d867d1f745c760b7f7e5df97",
    "git_blob": "c27f10b68af7be06a289e373d2fc58a4c00becf6"
  },
  "validation/combined-outline-original98-inspector-bound-8180/original-tool/objdump": {
    "bytes": 396336,
    "sha256": "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f",
    "git_blob": "adf9d6cfa9d6d590a505ed5f842327a0b0a90209"
  },
  "validation/combined-outline-original98-inspector-bound-8180/original-tool/complete-data-custody.json": {
    "bytes": 108216,
    "sha256": "cf2ddc2a2db4d6ae68d9c5a69aaf36aceb0536f9764172b813a7020c3c184307",
    "git_blob": "bc0c93924d03643718577b95ffc0e802a733f3f8"
  },
  "validation/combined-outline-original98-inspector-bound-8180/original-tool/root-direct-binary-readback.json": {
    "bytes": 782,
    "sha256": "d63c6fa30265979ece231ecb41508020ae6d67b6568b303a2e35ee95dceecd05",
    "git_blob": "99443dc05f3bdbfeda4c26bb9c5b69568e8c7952"
  },
  "validation/combined-outline-original98-link-ci-50078267297/original-environment-observation.json": {
    "bytes": 51078,
    "sha256": "265d69df2e2a4540c7c9764b0d2dda1685db27a2aabdd0a3ecb9b2342f502336",
    "git_blob": "b2f1999e38824d253559531bed14812f898afc27"
  },
  "tools/check_disk_init_combined_outline_graph_ci.py": {
    "bytes": 90644,
    "sha256": "70d1cc4c38ed44fcb45c602ea041dd36be43eac988a5aac529d0df1e58c4db89",
    "git_blob": "3a7ff26d0922c9305966561cb792a0278405a1af"
  },
  ".github/workflows/disk-init-combined-outline-graph.yml": {
    "bytes": 8952,
    "sha256": "eb00eed5549c301314ee44838438a862c66a082d660cc6a5cbb326b8585c26da",
    "git_blob": "ad28d64baf01d67f09eb65a2c295b12270f891fa"
  },
  "tools/check_exact_original_linker_dependencies.py": {
    "bytes": 25187,
    "sha256": "bdb855a4add115afbb3689df43693f1bf960b9d3339b3cf37493ca890cdd3d7c",
    "git_blob": "a4947a4f494be4dd1e1bc6f24f833217a4cbade5"
  }
}''')
ORIGINAL_PENDING_SOURCE_PATHS = json.loads(r'''[
  "tools/inspect_disk_init_vm_stat_account_text_bound.py.in",
  "validation/vm-stat-account-new99-inspector-bound-8180/actual-binding.json",
  "validation/vm-stat-account-new99-inspector-bound-8180/source-relation.json",
  "validation/vm-stat-account-new99-inspector-bound-8180/root-source-review.json",
  "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-report.json",
  "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-independent-review.json",
  "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-root-review.json",
  "validation/vm-stat-account-new99-inspector-bound-8180/inputs/analysis.elf",
  "tools/check_disk_init_vm_stat_account_inspector_ci.py",
  ".github/workflows/disk-init-vm-stat-account-inspector.yml"
]''')
ORIGINAL_SOURCE_PATHS = {
    "observer": "tools/inspect_disk_init_vm_stat_account_text_bound.py.in",
    "graph": "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-report.json",
    "graph_review": "validation/vm-stat-account-new99-inspector-bound-8180/inputs/graph-independent-review.json",
    "image": "validation/vm-stat-account-new99-inspector-bound-8180/inputs/analysis.elf",
    "tool": "validation/combined-outline-original98-inspector-bound-8180/original-tool/objdump"}
ORIGINAL_COLLECTOR_PATH = "tools/check_disk_init_vm_stat_account_inspector_ci.py"
ORIGINAL_WORKFLOW_PATH = ".github/workflows/disk-init-vm-stat-account-inspector.yml"
ORIGINAL_BINDING_PATH = "validation/vm-stat-account-new99-inspector-bound-8180/actual-binding.json"

VM_ACCOUNT_OBJECT_IDS = json.loads(r'''{
  "vm": {
    "bytes": 205896,
    "sha256": "07b797385ebf012b21af3bfb247e96d2f3bd98b930b6f1651ffe6648be209c29",
    "git_blob": "211b0850ea552cc978fabf3ab05f35843bbd2c43"
  },
  "account_transaction": {
    "bytes": 24776,
    "sha256": "e3b752b21fc5d4b82c8ea3d373ecef7c8128df517bda87985b283d4667136d59",
    "git_blob": "2a3d565173de591a93e8810b51d200b9df6bf6c1"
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

def exact_id(value):
    need(isinstance(value, dict), "identity object")
    result = {k: value[k] for k in ("bytes", "sha256", "git_blob")}
    need(type(result["bytes"]) is int and 0 <= result["bytes"] <= MAX_MEMBER_BYTES,
         "bounded identity length")
    need(re.fullmatch(r"[0-9a-f]{64}", result["sha256"]) is not None and
         re.fullmatch(r"[0-9a-f]{40}", result["git_blob"]) is not None, "full hash identities")
    return result

def safe_name(name, directory=False):
    need(isinstance(name, str) and bool(name) and "\x00" not in name and "\\" not in name and ":" not in name,
         "safe archive name")
    value = name[:-1] if directory and name.endswith("/") else name
    parts = value.split("/")
    need(all(part not in ("", ".", "..") for part in parts) and
         not any(ord(char) < 32 for char in value), "canonical relative archive name")
    return value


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



def verify_artifact_api(case, artifact):
    need(artifact["id"] == case["artifact_id"] and artifact["name"] == case["artifact_name"] and
         artifact["size_in_bytes"] == case["zip_bytes"] and
         artifact["digest"] == "sha256:" + case["zip_sha256"] and artifact["expired"] is False,
         "exact original artifact metadata")
    workflow_run = artifact["workflow_run"]
    need(workflow_run["id"] == case["run_id"] and workflow_run["head_sha"] == case["source_head"] and
         workflow_run["head_branch"] == BRANCH and workflow_run["repository_id"] == 1459035565 and
         workflow_run["head_repository_id"] == 1459035565, "artifact belongs to original successful run")
    expected = "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/" + str(case["artifact_id"])
    need(artifact["url"] == expected and artifact["archive_download_url"] == expected + "/zip",
         "official fixed API artifact endpoints")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None

def timeout_signal(signum, frame):
    raise TimeoutError("fixed data recovery deadline")

def set_network_deadline(deadline):
    remaining = deadline - time.monotonic()
    need(remaining > 0, "overall data recovery deadline")
    signal.setitimer(signal.ITIMER_REAL, min(NETWORK_SECONDS, remaining))

def restore_process_deadline(deadline):
    signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))

def official_request(opener, api_url, token, deadline):
    need(api_url.startswith("https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/") and
         urllib.parse.urlsplit(api_url).netloc == "api.github.com", "token only sent to official fixed API")
    request = urllib.request.Request(api_url, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "HeptaKernel-saved-artifact-byte-recovery",
        "Accept-Encoding": "identity"})
    set_network_deadline(deadline)
    try:
        return opener.open(request, timeout=NETWORK_SECONDS)
    except urllib.error.HTTPError as response:
        return response
    except BaseException:
        restore_process_deadline(deadline)
        raise

def download_original_zip(case, token, output, run, deadline):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    api = "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/" + str(case["artifact_id"])
    response = official_request(opener, api, token, deadline)
    try:
        need(response.code == 200, "official metadata HTTP status")
        live_raw = response.read(MAX_API_BYTES + 1)
        need(len(live_raw) <= MAX_API_BYTES, "bounded complete metadata response")
        need(response.read(1) == b"", "metadata EOF")
        live = json.loads(live_raw)
        verify_artifact_api(case, live)
    finally:
        response.close()
        restore_process_deadline(deadline)
    save(run / "live-artifact-api.json", live_raw)
    response = official_request(opener, api + "/zip", token, deadline)
    try:
        need(response.code == 302, "official archive API must return exactly one redirect")
        locations = response.headers.get_all("Location") or []
        need(len(locations) == 1, "one official archive Location")
        signed_url = locations[0]
        parsed = urllib.parse.urlsplit(signed_url)
        need(parsed.scheme == "https" and parsed.username is None and parsed.password is None and
             parsed.port in (None, 443) and parsed.hostname is not None and not parsed.fragment,
             "official archive redirect is HTTPS without userinfo or fragment")
        host = parsed.hostname.lower()
        need(host.endswith(".blob.core.windows.net") or host.endswith(".actions.githubusercontent.com") or
             host.endswith(".githubusercontent.com") or host.endswith(".s3.amazonaws.com") or
             (".s3." in host and host.endswith(".amazonaws.com")), "official archive storage host")
    finally:
        response.close()
        restore_process_deadline(deadline)
    # This second Request has no token, cookies, proxy, redirect following, or API headers.
    request = urllib.request.Request(signed_url, headers={
        "User-Agent": "HeptaKernel-saved-artifact-byte-recovery", "Accept-Encoding": "identity"})
    descriptor = {
        "schema": "heptakernel.fixed-existing-artifact-download.v1",
        "run_id": case["run_id"], "job_id": case["job_id"], "artifact_id": case["artifact_id"],
        "artifact_name": case["artifact_name"], "expected_zip_bytes": case["zip_bytes"],
        "expected_zip_sha256": case["zip_sha256"], "official_API_status": 302,
        "redirect_hostname": host, "redirect_requests_allowed": 0,
        "Authorization_sent_only_to_api_github_com": True,
        "signed_URL_or_token_recorded": False, "network_timeout_seconds": NETWORK_SECONDS
    }
    save(run / "download-descriptor.json", serialized(descriptor))
    partial = output / "original.zip.partial"
    total, sha = 0, hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(case["zip_bytes"]).encode("ascii") + b"\0")
    set_network_deadline(deadline)
    try:
        with opener.open(request, timeout=NETWORK_SECONDS) as stream:
            need(stream.code == 200 and stream.headers.get("Content-Encoding", "identity") == "identity",
                 "one unredirected archive body response")
            declared = stream.headers.get("Content-Length")
            need(declared is not None and declared.isdecimal() and int(declared) == case["zip_bytes"],
                 "exact original ZIP response length")
            with partial.open("xb") as target:
                partial.chmod(0o600)
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    need(total <= case["zip_bytes"] <= MAX_MEMBER_BYTES, "exact bounded original ZIP body")
                    need(target.write(chunk) == len(chunk), "complete original ZIP write")
                    sha.update(chunk)
                    git.update(chunk)
                target.flush()
                os.fsync(target.fileno())
    finally:
        restore_process_deadline(deadline)
        signed_url = None
        token = None
    need(total == case["zip_bytes"] and sha.hexdigest() == case["zip_sha256"], "whole original ZIP API identity")
    observed = {"bytes": total, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()}
    need(identity(read(partial)) == observed, "complete independently reread original ZIP")
    final = output / "original.zip"
    os.link(partial, final, follow_symlinks=False)
    partial.unlink()
    need(identity(read(final)) == observed, "complete final original ZIP readback")
    return final, observed, identity(live_raw)


def verify_saved_api(case, evidence, config):
    run = exact_json(evidence["api-run"])
    jobs = exact_json(evidence["api-jobs"])
    artifacts = exact_json(evidence["api-artifacts"])
    need(run["id"] == case["run_id"] and run["head_sha"] == case["source_head"]
         and run["head_branch"] == BRANCH and run["status"] == "completed"
         and run["conclusion"] == "success" and run["repository"]["full_name"] == REPOSITORY
         and run["run_attempt"] == case["run_attempt"],
         "original official successful new99 Inspector run and exact source/attempt")
    need(jobs["total_count"] == len(jobs["jobs"]) == 1, "complete original one-job response")
    job = jobs["jobs"][0]
    steps = job["steps"]
    need(job["id"] == case["job_id"] and job["run_id"] == case["run_id"]
         and job["head_sha"] == case["source_head"] and job["status"] == "completed"
         and job["conclusion"] == "success" and len(steps) == case["completed_step_count"] > 0
         and len({row["number"] for row in steps}) == len(steps)
         and all(row["status"] == "completed" and row["conclusion"] == "success" for row in steps),
         "all actual original steps, without borrowing an older job's step count")
    need(artifacts["total_count"] == len(artifacts["artifacts"]) == 1,
         "one complete original artifact response")
    verify_artifact_api(case, artifacts["artifacts"][0])
    expected = config["original_source_inputs"]
    need(type(expected) is dict and len(expected) == 18
         and set(expected) == set(ORIGINAL_FIXED_SOURCES) | set(ORIGINAL_PENDING_SOURCE_PATHS),
         "exact original new99 eighteen-source interface")
    for name, row in expected.items():
        safe_name(name)
        need(set(row) == {"bytes", "sha256", "git_blob"}, "whole original source identity")
        exact_id(row)
        if name in ORIGINAL_FIXED_SOURCES:
            need(row == ORIGINAL_FIXED_SOURCES[name], "unchanged frozen original Inspector input")
    need(expected[ORIGINAL_WORKFLOW_PATH] == FIXED_INPUTS[INSPECTOR_WORKFLOW_TEMPLATE],
         "unchanged original Inspector workflow; future changes require new source review")
    return expected


def zip_index_and_original_pair(path, spec):
    entries, metadata, canonical_names, declared = {}, [], set(), 0
    with zipfile.ZipFile(path, "r") as source:
        infos = source.infolist()
        need(len(infos) <= MAX_ZIP_ENTRIES, "bounded original ZIP directory")
        for info in infos:
            name = safe_name(info.filename, info.is_dir())
            need(name not in canonical_names, "no duplicate ZIP names or directory/file aliases")
            canonical_names.add(name)
            mode = (info.external_attr >> 16) & 0xffff
            need(not info.flag_bits & 1, "encrypted ZIP refused")
            if info.is_dir():
                need(stat.S_IFMT(mode) in (0, stat.S_IFDIR) and info.file_size == 0,
                     "ordinary empty ZIP directory")
            else:
                need(stat.S_IFMT(mode) in (0, stat.S_IFREG) and
                     0 <= info.file_size <= MAX_MEMBER_BYTES and
                     0 <= info.compress_size <= MAX_MEMBER_BYTES, "bounded regular original ZIP entry")
                declared += info.file_size
                need(declared <= MAX_ZIP_DECLARED_BYTES, "unchanged original ZIP declared-payload cap")
                entries[name] = info
            metadata.append({"path": info.filename, "directory": info.is_dir(),
                             "bytes": info.file_size, "compressed_bytes": info.compress_size,
                             "original_external_mode": mode, "zip_crc32": format(info.CRC, "08x"),
                             "compression": info.compress_type})
        selected = [name for name in entries if name == "evidence.tar.gz" or name.endswith("/evidence.tar.gz")]
        need(len(selected) == 1, "one complete original top-level evidence gzip")
        gzip_name = selected[0]
        prefix = gzip_name[:-len("evidence.tar.gz")]
        need(prefix == spec["ZIP_prefix"] and
             (prefix == "" or (prefix.endswith("/") and safe_name(prefix[:-1]) == prefix[:-1])),
             "exact measured original ZIP prefix, never inferred from an older upload")
        manifest_name = prefix + "archive-manifest.json"
        need(manifest_name in entries, "same-prefix original archive manifest")
        packed = read_zip_payload(source, entries[gzip_name])
        manifest_raw = read_zip_payload(source, entries[manifest_name])
        need(stat.S_IMODE((entries[gzip_name].external_attr >> 16) & 0xffff) ==
             stat.S_IMODE((entries[manifest_name].external_attr >> 16) & 0xffff) == 0o600,
             "original inert gzip/manifest modes")
    manifest = exact_json(manifest_raw)
    need(manifest["schema"] == ORIGINAL_ARCHIVE_SCHEMA and
         manifest["all_regular_members_whole_byte_readback"] is True and
         exact_id(manifest["archive"]) == identity(packed) and
         isinstance(manifest["members"], dict) and len(manifest["members"]) == 56,
         "whole original gzip and exact original manifest")
    for name, row in manifest["members"].items():
        safe_name(name)
        exact_id(row)
        need(type(row["mode"]) is int and row["mode"] == 0o600, "original inert member mode")
    need(sum(row["bytes"] for row in manifest["members"].values()) <= MAX_ARCHIVE_BYTES,
         "unchanged original full-archive payload bound")
    return packed, manifest_raw, manifest, entries, {
        "directory_metadata": metadata, "directory_entry_count": len(metadata),
        "declared_regular_bytes": declared, "actual_original_prefix": prefix,
        "selected_original_gzip": {"path": gzip_name, **identity(packed)},
        "selected_original_manifest": {"path": manifest_name, **identity(manifest_raw)},
        "all_regular_ZIP_CRCs_checked": False, "selected_pair_complete_CRC_EOF": True}


def read_zip_payload(source, info):
    with source.open(info, "r") as stream:
        raw = stream.read(MAX_MEMBER_BYTES + 1)
        need(len(raw) <= MAX_MEMBER_BYTES and stream.read(1) == b"", "whole bounded ZIP payload EOF")
    need(len(raw) == info.file_size and (zlib.crc32(raw) & 0xffffffff) == info.CRC,
         "complete original ZIP payload CRC and length")
    return raw


def read_original_members(path, packed, manifest, entries, zip_checks, spec):
    expected = manifest["members"]
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as source:
        plain = source.read(MAX_ARCHIVE_BYTES + 1)
        need(len(plain) <= MAX_ARCHIVE_BYTES and source.read(1) == b"",
             "complete bounded original gzip CRC and ISIZE")
    raw_members, actual, last_end = {}, {}, 0
    prefix = zip_checks["actual_original_prefix"]
    checked_zip = {zip_checks["selected_original_gzip"]["path"]: identity(packed),
                   zip_checks["selected_original_manifest"]["path"]: exact_id(zip_checks["selected_original_manifest"])}
    with zipfile.ZipFile(path, "r") as original_zip:
        checked_zip[prefix + "archive-manifest.json"] = identity(
            read_zip_payload(original_zip, entries[prefix + "archive-manifest.json"]))
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
            for member in source:
                name = safe_name(member.name)
                need(member.isreg() and not member.issym() and not member.islnk() and
                     not member.pax_headers and name in expected and name not in actual and
                     len(actual) < MAX_ARCHIVE_FILES, "exact original regular USTAR member")
                need(member.size == expected[name]["bytes"] <= MAX_MEMBER_BYTES and
                     member.mode == expected[name]["mode"] == 0o600, "original member length and mode")
                stream = source.extractfile(member)
                need(stream is not None, "original tar payload")
                with stream:
                    raw = stream.read(MAX_MEMBER_BYTES + 1)
                    need(len(raw) == member.size and stream.read(1) == b"", "whole original tar member EOF")
                need(identity(raw) == exact_id(expected[name]), "whole original tar member identity")
                zip_name = prefix + "run/" + name
                need(zip_name in entries and
                     stat.S_IMODE((entries[zip_name].external_attr >> 16) & 0xffff) == member.mode,
                     "complete original raw ZIP copy path and mode")
                zip_raw = read_zip_payload(original_zip, entries[zip_name])
                need(zip_raw == raw, "original raw ZIP copy equals every byte of the original tar member")
                checked_zip[zip_name] = identity(zip_raw)
                raw_members[name] = raw
                actual[name] = {**identity(raw), "mode": member.mode}
                last_end = max(last_end, member.offset_data + ((member.size + 511) // 512) * 512)
        need(actual == expected and len(actual) == 56 and len(plain) % 512 == 0 and
             len(plain) - last_end >= 1024 and not any(plain[last_end:]),
             "all56 original members and complete zero TAR trailer")
        for name in SETUP_NAMES:
            need("environment/setup/" + name in raw_members,
                 "all seven original setup files remain inside the complete56-member archive")
        outside = spec["ZIP_setup_copies"]
        need(type(outside) is dict and len(outside) <= len(SETUP_NAMES)
             and len(set(outside.values())) == len(outside)
             and set(outside.values()) <= set(SETUP_NAMES),
             "only explicitly measured original outside setup copies")
        for zip_name, name in outside.items():
            safe_name(zip_name)
            need(zip_name in entries and zip_name not in checked_zip
                 and stat.S_IMODE((entries[zip_name].external_attr >> 16) & 0xffff) == 0o600,
                 "exact measured outside setup copy path/mode")
            raw = read_zip_payload(original_zip, entries[zip_name])
            need(raw == raw_members["environment/setup/" + name],
                 "whole original outside setup copy equals its archived original")
            checked_zip[zip_name] = identity(raw)
        need(set(checked_zip) == set(entries)
             and len(entries) == 58 + len(outside),
             "all original56 raw copies, original pair and measured setup copies, no omission")
        observed = {name: {**row, "mode": stat.S_IMODE((entries[name].external_attr >> 16) & 0xffff)}
                    for name, row in checked_zip.items()}
        need(observed == spec["ZIP_inventory"],
             "whole measured original ZIP inventory, complete hashes and all modes")
    zip_checks.update(all_regular_ZIP_CRCs_checked=True,
                      complete_original_regular_ZIP_member_count=len(entries),
                      complete_regular_ZIP_identities=checked_zip,
                      all56_original_raw_copies_equal_tar_bytes=True,
                      all_seven_archived_setup_files_have_complete_raw_ZIP_copies=True,
                      original_outside_setup_ZIP_copy_count=len(spec["ZIP_setup_copies"]),
                      upload_layout_reason_inferred=False)
    return raw_members, {"archive": identity(packed), "expanded_tar": identity(plain),
                         "members": actual, "regular_members": 56,
                         "regular_member_bytes": sum(row["bytes"] for row in actual.values()),
                         "complete_gzip_CRC_ISIZE": True, "all_original_modes": 0o600,
                         "complete_USTAR_trailer_checked": True}

def verify_original_inspection(case, evidence, expected_sources, members, manifest, packed, manifest_raw, config, sources):
    parent_raw = members["report.json"]
    child_raw = members["inspection/report.json"]
    environment_raw = members["environment/observation.json"]
    parent, child, environment = map(exact_json, (parent_raw, child_raw, environment_raw))
    need(parent["schema"] == ORIGINAL_PARENT_SCHEMA and parent["status"] == "PASS" and
         parent["repository"] == REPOSITORY and parent["source_commit"] == case["source_head"] and
         parent["source_ref"] == "refs/heads/" + BRANCH and
         parent["transport_mode"] == "whole-original-archive-log-and-artifact-v1" and
         parent["python_version"].startswith("3.13.5 "), "exact original successful inspector parent")
    need(parent["source_input_count"] == 18 and parent["inputs"] == expected_sources and
         parent["actual_original_inspector_children"] == 1 and
         parent["actual_readonly_objdump_process_starts"] == 1 and
         parent["raw_original_inspection_verified"] is True and
         parent["original_inspector_regular_files"] == 8 and
         parent["raw_pre_parent_regular_files"] == 55 and
         parent["all_original_input_and_output_bytes_reread"] is True and
         parent["all_original_modes_preserved_in_inert_copies"] is True and
         parent["complete_unmodified_original_objdump_stdout_preserved"] is True,
         "one actual original inspector and all complete raw outputs")
    for name in ("compiler_invocations", "linker_invocations", "HIA_model_invocations",
                 "Analyzer_invocations", "subject_entries", "provider_entries",
                 "native_prelink_entries", "guest_entries"):
        need(type(parent[name]) is int and parent[name] == 0, "original parent zero scope: " + name)
    for name in ("target_image_or_object_executed", "runtime_activation",
                 "source_graph_inspector_or_tool_modified", "actual_dynamic_loader_resolution_observed",
                 "native_symbol_bindings_observed", "preflight_loads_or_executes_examined_dependencies",
                 "source_or_original_report_bytes_reserialized"):
        need(parent[name] is False, "original parent bounded observation: " + name)
    need(parent["future_component_stack_result"] is None and parent["full_linux_acceptance"] == "HOLD",
         "original parent did not claim Analyzer or full Linux acceptance")
    rows = manifest["members"]
    before_parent = {name: row for name, row in rows.items() if name != "report.json"}
    need(len(before_parent) == 55 and parent["artifacts_excluding_ci_report"] == before_parent,
         "complete original parent baseline equals all55 original raw members")
    source_raw = {}
    for name, ident in expected_sources.items():
        raw = members["inputs/" + name]
        need(identity(raw) == ident and rows["inputs/" + name]["mode"] == 0o600,
             "whole original eighteen-source copy")
        source_raw[name] = raw
    expected_environment = {name[len("environment/"):]: row for name, row in rows.items()
                            if name.startswith("environment/")}
    expected_inspection = {name[len("inspection/"):]: row for name, row in rows.items()
                           if name.startswith("inspection/")}
    expected_invocations = {name[len("invocations/"):]: row for name, row in rows.items()
                            if name.startswith("invocations/")}
    need(len(expected_environment) == 25 and parent["environment_artifacts"] == expected_environment and
         len(expected_inspection) == 8 and parent["original_inspection_files"] == expected_inspection and
         set(expected_invocations) == {"inspect.start.json", "inspect.result.json", "inspect.stdout", "inspect.stderr"},
         "exact25 environment,8 inspector,4 invocation member groups")
    need(set(rows) == {"inputs/" + name for name in expected_sources} |
         {"environment/" + name for name in expected_environment} |
         {"inspection/" + name for name in expected_inspection} |
         {"invocations/" + name for name in expected_invocations} | {"report.json"},
         "complete original56 member partition")
    need(parent["original_inspection_report"] == identity(child_raw) and
         parent["original_environment_observation"] == identity(environment_raw),
         "original whole raw receipt lineage")

    need(child["schema"] == ORIGINAL_INSPECTOR_SCHEMA and child["status"] == "PASS" and
         child["readonly_objdump_process_starts"] == 1 and child["complete_observation_readback"] is True,
         "one original read-only objdump observation")
    for name in ("compiler_invocations", "linker_invocations", "subject_entries",
                 "native_libraries_loaded", "source_interpreter_entries", "provider_entries",
                 "prelink_entries", "guest_executions"):
        need(type(child[name]) is int and child[name] == 0, "original child zero scope: " + name)
    original_paths = ORIGINAL_SOURCE_PATHS
    inspector_binding = exact_json(source_raw[ORIGINAL_BINDING_PATH])
    original_binding = inspector_binding["binding"]
    child_text = sources[INSPECTOR_TEMPLATE].decode("utf-8")
    need(inspector_binding["schema"] == "heptakernel.vm-stat-account-inspector-actual-binding.v1"
         and inspector_binding["status"] == "SOURCE_ONLY_ACTUAL_NEW99_IMAGE_BOUND"
         and exact_id(inspector_binding["baseline"]) == FIXED_INPUTS[INSPECTOR_TEMPLATE]
         and exact_id(inspector_binding["candidate"]) == identity(source_raw[original_paths["observer"]])
         and original_binding["VM_ACCOUNT_OBJECT_IDS"] == VM_ACCOUNT_OBJECT_IDS,
         "actual separately reviewed four-literal new99 Inspector")
    for name in ("IMAGE_SHA", "LINK_REPORT_SHA", "LINK_REVIEW_SHA", "LINK_REVIEW_SCHEMA"):
        old = name + " = None\n"
        need(child_text.count(old) == 1 and type(original_binding[name]) is str,
             "one original Inspector identity/schema assignment")
        child_text = child_text.replace(old, name + " = " + repr(original_binding[name]) + "\n", 1)
    need(child_text.encode("utf-8") == source_raw[original_paths["observer"]],
         "whole original child matches the unchanged four-literal template")
    literal = config["original_collector_literal_text"]
    need(type(literal) is str,
         "complete original measured source-binding JSON literal")
    actual_literal = exact_json(literal.encode("utf-8"))
    need(set(actual_literal) == {"files", "independent_graph_review_schema", "root_graph_review_schema"}
         and set(actual_literal["files"]) ==
             set(ORIGINAL_PENDING_SOURCE_PATHS) - {ORIGINAL_COLLECTOR_PATH, ORIGINAL_WORKFLOW_PATH}
         and all(actual_literal["files"][name] == expected_sources[name] for name in actual_literal["files"]),
         "exact eight actual original Inspector data/source identities")
    collector = sources[INSPECTOR_COLLECTOR_TEMPLATE]
    old = b"ACTUAL_BINDING = None\n"
    need(collector.count(old) == 1
         and collector.replace(old, ("ACTUAL_BINDING = " + literal + "\n").encode("utf-8"), 1)
             == source_raw[ORIGINAL_COLLECTOR_PATH]
         and source_raw[ORIGINAL_WORKFLOW_PATH] == sources[INSPECTOR_WORKFLOW_TEMPLATE],
         "unchanged corrected original collector functions and original workflow")
    targets = {"observer": "observer.py", "graph": "graph-report.json",
               "graph_review": "graph-independent-review.json", "image": "analysis.elf", "tool": "objdump"}
    expected_snapshots = {}
    for role, path in original_paths.items():
        value = source_raw[path]
        need(members["inspection/inputs/" + targets[role]] == value,
             "each complete original inspector snapshot equals its frozen source bytes")
        expected_snapshots[role] = identity(value)
    need(child["snapshots"] == expected_snapshots and sum(row["bytes"] for row in expected_snapshots.values()) == inspector_binding["five_fixed_input_payload_bytes"],
         "all five exact original inspector snapshots")
    need(child["image"] == expected_snapshots["image"] and child["objdump"] == TOOL_ID ==
         expected_snapshots["tool"] and child["observer"] == expected_snapshots["observer"] ==
         identity(source_raw[original_paths["observer"]]) and child["graph"] == expected_snapshots["graph"] and
         child["independent_graph_review"] == expected_snapshots["graph_review"] and
         child["vm_account_objects"] == original_binding["VM_ACCOUNT_OBJECT_IDS"],
         "qualified actual image, tool, observer, graph and outline objects")

    need(set(parent["phases"]) == {"inspect"}, "one historical parent phase")
    phase = parent["phases"]["inspect"]
    start_raw, result_raw = members["invocations/inspect.start.json"], members["invocations/inspect.result.json"]
    start, result = exact_json(start_raw), exact_json(result_raw)
    need(start["schema"] == "heptakernel.vm-stat-account-new99-inspector-invocation-start.v1" and
         result["schema"] == "heptakernel.vm-stat-account-new99-inspector-invocation-result.v1" and
         start["phase"] == result["phase"] == phase["phase"] == "inspect" and
         start["source"] == phase["source"] == expected_snapshots["observer"] and
         start["process_start_not_yet_observed"] is True and
         result["spawn_attempts"] == result["process_starts"] ==
         phase["spawn_attempts"] == phase["process_starts"] == 1 and
         result["exit_code"] == 0 and result["cleanup_errors"] == [] and "error" not in result,
         "original once-only parent start/result chain")
    command = start["command"]
    argv = command["argv"]
    need(len(argv) == 13 and argv[1:4] == ["-I", "-S", "-B"] and
         isinstance(argv[0], str) and argv[0].startswith("/") and
         argv[5::2] == ["--image", "--link-report", "--link-review", "--output"] and
         isinstance(command["cwd"], str) and command["cwd"].startswith("/") and
         command["environment"] == {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"} and
         command["timeout_seconds"] == 600 and command["start_new_session"] is True,
         "original isolated Python inspector command and unchanged600-second limit")
    suffix = "/inputs/" + original_paths["observer"]
    need(argv[4].endswith(suffix), "original observer source path")
    original_run = argv[4][:-len(suffix)]
    need(original_run.startswith("/") and original_run.endswith("/" + ORIGINAL_DIRECTORY + "/run"),
         "historical absolute original inspection task root")
    need(argv[6] == original_run + "/inputs/" + original_paths["image"] and
         argv[8] == original_run + "/inputs/" + original_paths["graph"] and
         argv[10] == original_run + "/inputs/" + original_paths["graph_review"] and
         argv[12] == original_run + "/inspection", "all original command input/output paths")
    need(result["command"] == command and
         phase["command"] == {**command, "exit_code": 0, "elapsed_seconds": result["elapsed_seconds"]} and
         phase["invocation_start"] == identity(start_raw) and
         phase["invocation_result"] == identity(result_raw), "complete original invocation identities")
    for stream in ("stdout", "stderr"):
        value = members["invocations/inspect." + stream]
        need(result[stream] == phase[stream] == identity(value), "whole original Python child stream")
    need(members["invocations/inspect.stderr"] == b"" and
         exact_json(members["invocations/inspect.stdout"]) ==
         {"status": "PASS", "report": identity(child_raw), "readonly_objdump_process_starts": 1, "subject_entries": 0},
         "unchanged original Python child summary and empty stderr")
    need(child["command"] == {
        "argv": [TOOL_PATH, "-d", "-z", "-w", "-M", "intel", "--insn-width=16", "--section=.text",
                 original_run + "/inspection/inputs/analysis.elf"],
        "environment": {"PATH": "", "LC_ALL": "C"}, "timeout_seconds": 60, "exit_code": 0},
        "unchanged actual original objdump command and strict absolute historical image path")
    stdout, stderr = members["inspection/objdump.stdout"], members["inspection/objdump.stderr"]
    need(len(stdout) > 0 and stderr == b"" and
         identity(stdout) == child["stdout"] == parent["original_objdump_stdout"] and
         identity(stderr) == child["stderr"] == parent["original_objdump_stderr"] and
         parent["all_eight_original_inspection_files_complete"] is True and
         parent["original_stdout_truncated_or_omitted"] is False and
         parent["original_inspector_or_tool_source_modified"] is False and
         parent["actual_Analyzer_result"] is None and parent["actual_component_stack_bounds"] is None,
         "complete original unmodified disassembly and absent Analyzer result")

    old_environment = exact_json(evidence["historical-environment"])
    need(environment["schema"] == ORIGINAL_ENVIRONMENT_SCHEMA and
         environment["status"] == "EXACT_TOOL_AND_DEPENDENCY_BYTES_OBSERVED_INSPECTOR_NOT_RUN" and
         environment["fixed_package_versions"] == PACKAGE_VERSIONS and
         environment["container"] == "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0" and
         environment["historical_environment_report"] == identity(evidence["historical-environment"]) and
         environment["actual_original_tool"] == TOOL_ID and environment["actual_system_tool_path"] == TOOL_PATH,
         "original measured environment receipt")
    for name in ("system_tool_replaced_or_copied_by_collector", "actual_dynamic_loader_resolution_observed",
                 "native_symbol_bindings_observed", "library_load_or_dependency_execution_in_preflight"):
        need(environment[name] is False, "historical byte observation not loader execution")
    need(environment["objdump_processes_in_preflight"] == environment["source_or_tool_execution_in_preflight"] == 0 and
         environment["system_preload_absent"] is True, "byte-only historical preflight")
    canonical = environment["canonical_files"]
    old_paths = {name: row for name, row in old_environment["canonical_files"].items()
                 if name != "/usr/bin/x86_64-linux-gnu-ld.bfd"}
    opcodes = "/usr/lib/x86_64-linux-gnu/libopcodes-2.44-system.so"
    need(len(old_paths) == 15 and set(canonical) == set(old_paths) | {TOOL_PATH, opcodes} and
         len(canonical) == 17, "complete original seventeen canonical environment files")
    saved_names = set()
    for path, row in canonical.items():
        name = safe_name(row["saved_relative_path"])
        raw = members["environment/" + name]
        need(identity(raw) == exact_id(row["identity"]) and rows["environment/" + name]["mode"] == 0o600,
             "whole original inert environment file")
        saved_names.add(name)
        if path in old_paths:
            need(row["original_mode"] == old_paths[path]["mode"], "original common environment mode")
            if path != "/var/lib/dpkg/status":
                need(identity(raw) == old_paths[path]["identity"], "exact historical common dependency/config bytes")
        elif path == TOOL_PATH:
            need(identity(raw) == TOOL_ID and row["original_mode"] == 0o755,
                 "actual original installed objdump bytes and mode")
        else:
            need(row["original_mode"] == 0o644 and
                 identity(raw) == environment["new_current_libopcodes_identity"], "actual newly observed opcodes bytes")
    need(len(saved_names) == 17 and
         {name for name in expected_environment if name.startswith("raw/")} == saved_names,
         "all seventeen original raw environment files represented")
    requested = environment["inputs"]
    need(isinstance(requested, dict) and bool(requested), "all original requested aliases")
    for path, row in requested.items():
        need(row["requested_path"] == path and row["resolved_path"] in canonical and
             row["identity"] == canonical[row["resolved_path"]]["identity"] and
             row["original_mode"] == canonical[row["resolved_path"]]["original_mode"] and
             row["saved_relative_path"] == canonical[row["resolved_path"]]["saved_relative_path"],
             "each complete original path alias identity/mode")
    dpkg_raw = members["environment/" + canonical["/var/lib/dpkg/status"]["saved_relative_path"]]
    need(package_inventory(dpkg_raw) == environment["installed_packages"] and
         all(environment["installed_packages"][name] == old_environment["installed_packages"][name]
             for name in PACKAGE_VERSIONS) and
         environment["ld_configuration_files"] == old_environment["ld_configuration_files"],
         "actual saved package status and complete original configuration set")
    need(set(environment["all_seven_setup_original_files"]) == set(SETUP_NAMES), "seven original setup records")
    for name in SETUP_NAMES:
        need(identity(members["environment/setup/" + name]) == environment["all_seven_setup_original_files"][name],
             "whole original setup stream")
    install = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(members["environment/setup/update.argv.txt"] == b"apt-get update\n" and
         members["environment/setup/install.argv.txt"] == ("\n".join(install) + "\n").encode("ascii") and
         members["environment/setup/step.exit"] == b"0\n", "original successful package argv/status")
    aliases = sum(row["identity"]["bytes"] for row in requested.values()) - sum(
        row["identity"]["bytes"] for row in canonical.values())
    setup_bytes = sum(len(members["environment/setup/" + name]) for name in SETUP_NAMES)
    need(aliases >= 0, "nonnegative original full alias charge")

    def original_budget(selected):
        payload = sum(row["bytes"] for row in selected.values())
        checkout_bytes = sum(row["bytes"] for row in expected_sources.values())
        charged = payload + aliases + setup_bytes + checkout_bytes
        need(charged <= MAX_ARCHIVE_BYTES, "original unchanged128MiB budget")
        return {"logical_or_physical_file_payload_bytes": payload,
                "additional_complete_old_tar_charge_bytes": 0,
                "additional_environment_alias_charge_bytes": aliases,
                "additional_original_setup_file_charge_bytes": setup_bytes,
                "additional_checkout_original_source_bytes": checkout_bytes,
                "charged_total_bytes": charged, "global_cap_bytes": MAX_ARCHIVE_BYTES,
                "unused_bytes": MAX_ARCHIVE_BYTES - charged}
    before_child = {name: row for name, row in rows.items()
                    if name.startswith("inputs/") or name.startswith("environment/")}
    need(len(before_child) == 43 and parent["before_child_payload_budget"] == original_budget(before_child) and
         parent["pre_receipt_raw_payload_budget"] == original_budget(before_parent),
         "both complete original reported budgets independently recomputed")
    physical = {"run/" + name: row for name, row in rows.items()}
    physical["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
    physical["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
    need(len(physical) == 58, "original58 task files")
    final_budget = original_budget(physical)
    originals = {"evidence.tar.gz": packed, "archive-manifest.json": manifest_raw,
                 "run/report.json": parent_raw, "run/inspection/report.json": child_raw,
                 "run/environment/observation.json": environment_raw}
    need(tuple(originals) == ORIGINAL_EXPORT_NAMES and sum(
        4 * ((len(raw) + 2) // 3) for raw in originals.values()) <= MAX_LOG_BASE64_CHARS,
        "the original five complete exports satisfy their unchanged original24MiB aggregate gate")
    return originals, {
        "original_source_count": 18, "original_environment_count": 25,
        "original_inspection_count": 8, "original_invocation_count": 4,
        "original_archive_member_count": 56, "original_physical_task_count": 58,
        "original_regular_ZIP_payload_count": len(config["original_inspector"]["ZIP_inventory"]),
        "original_parent_report": identity(parent_raw), "original_inspection_report": identity(child_raw),
        "original_environment_report": identity(environment_raw),
        "original_objdump_stdout": identity(stdout), "original_objdump_stderr": identity(stderr),
        "original_inspection_directory": original_run + "/inspection",
        "historical_objdump_argv": child["command"]["argv"],
        "original_final_physical_budget_recomputed": final_budget,
        "original_five_complete_exports": {name: identity(raw) for name, raw in originals.items()},
        "source_reports_and_disassembly_reserialized_or_changed": False,
        "actual_new_Analyzer_result": None, "actual_new_stack_bounds": None,
        "original_job_log_recovered": False}


def exact_required_fields(value, required, label):
    need(type(required) is dict and required, "explicit actual receipt fields")
    for dotted, wanted in required.items():
        need(type(dotted) is str and dotted and all(dotted.split(".")),
             "explicit object field path")
        observed = value
        for key in dotted.split("."):
            need(type(observed) is dict and key in observed,
                 "actual receipt field exists: " + label + ":" + dotted)
            observed = observed[key]
        need(observed == wanted, "exact actual receipt field: " + label + ":" + dotted)


def check_preparation_contract(config):
    need(config["schema"] == PREPARATION_SCHEMA
         and config["status"] == "ACTUAL_ORIGINAL_BYTES_AND_BOUND_SOURCE_READY"
         and config["fixed_source_count"] == len(config["fixed_sources"]) == 24
         and set(config["fixed_sources"]) == set(FIXED_INPUTS) | set(FUTURE_INPUT_PATHS.values()),
         "eleven unchanged sources and thirteen separately bound data/source prerequisites")
    for name, row in config["fixed_sources"].items():
        need(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob"},
             "complete fixed source identity: " + name)
        exact_id(row)
        if name in FIXED_INPUTS:
            need(row == FIXED_INPUTS[name], "unchanged original source identity: " + name)
    need(type(config["fixed_source_bytes"]) is int
         and config["fixed_source_bytes"] == sum(row["bytes"] for row in config["fixed_sources"].values())
         and config["fixed_source_bytes"] <= MAX_ARCHIVE_BYTES,
         "whole fixed checkout bytes; no pending or estimated value")
    need(config["runtime_paths"] == {
        "RUNNER_TEMP": "/__w/_temp", "current_setup_basename": SETUP_DIRECTORY_NAME,
        "restoration_basename": RESTORATION_DIRECTORY_NAME,
        "restored_inputs_basename": INPUT_DIRECTORY_NAME,
        "stack_output_basename": OUTPUT_DIRECTORY_NAME,
        "original_inspection_directory":
            "/__w/_temp/heptakernel-vm-account-new99-inspector/run/inspection"},
        "exact original new99 inspection path and separate fresh workflow roots")
    actual = config["actual_binding"]
    need(type(actual) is dict and set(actual) == {
        "inspection_report", "inspection_stdout", "inspection_stderr",
        "inspection_directory", "bound_stack_source"}, "exact actual binding fields")
    for name in ("inspection_report", "inspection_stdout", "inspection_stderr", "bound_stack_source"):
        need(set(actual[name]) == {"bytes", "sha256", "git_blob"},
             "complete actual identity: " + name)
        exact_id(actual[name])
    need(actual["inspection_report"]["bytes"] > 0 and actual["inspection_stdout"]["bytes"] > 0
         and actual["inspection_stderr"] == identity(b"")
         and actual["bound_stack_source"] == config["fixed_sources"][FUTURE_INPUT_PATHS["bound-stack-source"]]
         and actual["inspection_directory"] == config["runtime_paths"]["original_inspection_directory"],
         "actual complete new99 disassembly and separately reviewed bound driver")
    restoration = config["restoration_binding"]
    need(set(restoration) == {"recipe", "original_inspection_custody", "input_root_basename",
         "original_inspection_directory", "read_only_input_payload"}
         and restoration["recipe"] == config["fixed_sources"][RECIPE]
         and restoration["input_root_basename"] == INPUT_DIRECTORY_NAME
         and restoration["original_inspection_directory"] == actual["inspection_directory"]
         and type(restoration["read_only_input_payload"]) is int
         and 0 < restoration["read_only_input_payload"] <= MAX_ARCHIVE_BYTES,
         "whole actual172 input payload bound; no size estimate")
    reviews = config["source_review_binding"]
    need(set(reviews) == {"bound_stack_peer", "bound_stack_root"},
         "independent source and root reviews of this exact bound driver")
    descriptors = {**reviews, "original_inspection_custody": restoration["original_inspection_custody"]}
    role_names = {"bound_stack_peer": "bound-stack-peer", "bound_stack_root": "bound-stack-root",
                  "original_inspection_custody": "original-inspection-custody"}
    for name, descriptor in descriptors.items():
        need(type(descriptor) is dict and set(descriptor) == {"path", "identity", "required_fields"}
             and descriptor["path"] == FUTURE_INPUT_PATHS[role_names[name]]
             and descriptor["identity"] == config["fixed_sources"][descriptor["path"]]
             and type(descriptor["required_fields"]) is dict
             and descriptor["required_fields"].get("blocking_findings") == [],
             "exact separately reviewed positive source/custody prerequisite")
        required = descriptor["required_fields"]
        need(isinstance(required.get("schema"), str) and required["schema"].startswith("heptakernel."),
             "real schema bound from full original review bytes")
        if name in reviews:
            need(required.get("status") == "STATIC_SOURCE_REVIEW_PASS"
                 and exact_id(required["candidate"]) == actual["bound_stack_source"],
                 "static source reviews bind the whole new driver, not an actual stack result")
        else:
            need(required.get("status") == "ORIGINAL_DATA_CUSTODY_PASS"
                 and required.get("original_inspection_report") == actual["inspection_report"]
                 and required.get("original_objdump_stdout") == actual["inspection_stdout"]
                 and required.get("original_objdump_stderr") == actual["inspection_stderr"]
                 and required.get("original_inspection_directory") == actual["inspection_directory"]
                 and required.get("all_original56_members_fully_read_and_verified") is True
                 and required.get("complete_original_ZIP_bytes_verified") is True
                 and required.get("all_original_ZIP_member_CRCs_verified") is True
                 and required.get("complete_gzip_CRC_ISIZE_verified") is True
                 and required.get("complete_USTAR_trailer_verified") is True,
                 "whole actual original new99 inspection custody")
    need(config["review_source_paths"] == SUPPORT_PATHS
         and config["original_input_table_path"] == RECIPE
         and config["bound_stack_source_path"] == FUTURE_INPUT_PATHS["bound-stack-source"],
         "exact five original support inputs and recipe paths")
    need(config["current_package_versions"] == PACKAGE_VERSIONS
         and config["original_setup_names"] == list(SETUP_NAMES)
         and config["original_caps"] == {"member_bytes": MAX_MEMBER_BYTES,
             "archive_bytes": MAX_ARCHIVE_BYTES, "archive_files": MAX_ARCHIVE_FILES,
             "log_base64_chars": MAX_LOG_BASE64_CHARS},
         "all original package and payload limits unchanged")


def check_input_recipe(recipe, config):
    need(recipe["schema"] == RECIPE_SCHEMA
         and recipe["status"] == "ACTUAL_ORIGINAL_INPUT_IDENTITIES_BOUND"
         and recipe["original_stack_source"] == FIXED_INPUTS[BASE_STACK]
         and recipe["acceptance_plan"] == FIXED_INPUTS[ACCEPTANCE_PLAN]
         and recipe["bound_stack_source"] == config["actual_binding"]["bound_stack_source"]
         and recipe["input_role_count"] == len(recipe["required_input_roles"]) == 172
         and recipe["input_payload_bytes"] == config["restoration_binding"]["read_only_input_payload"],
         "actual complete172-role recipe for the unchanged reviewed thirteen-root driver")
    need(set(recipe["thirteen_roots"]) == set(ROOTS)
         and all(type(value) is int and value > 0 for value in recipe["thirteen_roots"].values()),
         "thirteen actual addresses; no old-image or source-estimate substitution")
    need(recipe["unchanged_policy"] == {
        "boot_capacity_bytes": 65536, "syscall_capacity_bytes": 262144,
        "Analyzer_limit": 262144, "minimum_capacity_multiple": 3,
        "additional_reserve_bytes": 4096, "incoming_return_address_bytes": 8},
         "unchanged original acceptance formula and all limits")
    expected = {("LINK_DIRECTORY", name): ("graph:" + name, 0o500 if name in READONLY_COMPILER_PATHS else 0o600)
                for name in GRAPH_INPUT_PATHS}
    expected.update({("REVIEW_INPUT_ROOT", name): (role, 0o600)
                     for name, role in SUPPORT_ROLES.items()})
    expected.update({("EXACT_RECORDED_INSPECTION_DIRECTORY", name): (role, 0o600)
                     for name, role in INSPECTION_ROLES.items()})
    actual, roles, total = {}, set(), 0
    for row in recipe["required_input_roles"]:
        need(set(row) == {"role", "relative_to", "path", "identity", "mode"},
             "exact original input row fields")
        pair = (row["relative_to"], row["path"])
        need(pair in expected and pair not in actual and row["role"] not in roles
             and (row["role"], row["mode"]) == expected[pair],
             "unique complete original path, role and mode")
        need(set(row["identity"]) == {"bytes", "sha256", "git_blob"},
             "complete original input identity")
        exact_id(row["identity"])
        actual[pair] = row["identity"]
        roles.add(row["role"])
        total += row["identity"]["bytes"]
    need(set(actual) == set(expected) and len(actual) == 172
         and total == recipe["input_payload_bytes"] <= MAX_ARCHIVE_BYTES,
         "all172 actual original bytes and modes, without a generated count")
    for name, path in SUPPORT_PATHS.items():
        need(actual[("REVIEW_INPUT_ROOT", name)] == config["fixed_sources"][path],
             "same complete original driver/helper/Analyzer/policy/review source")
    need(set(recipe["literal_values"]) == set(PENDING_ASSIGNMENTS)
         and recipe["original_pending_assignment_lines"] == PENDING_ASSIGNMENTS,
         "all fifteen and only fifteen future literal bindings")
    return actual


def verify_literal_bound_source(baseline, bound, recipe):
    need(identity(baseline) == FIXED_INPUTS[BASE_STACK] == recipe["original_stack_source"],
         "same complete original fce72 source")
    expected = baseline.decode("utf-8")
    values = recipe["literal_values"]
    need(set(values) == set(PENDING_ASSIGNMENTS), "exact fifteen assignment names")
    for name, old in PENDING_ASSIGNMENTS.items():
        value = values[name]
        need(value is not None and expected.count(old + "\n") == 1,
             "one complete pending assignment: " + name)
        if name.startswith("NEW_"):
            need(type(value) is dict and set(value) == {"vm", "account_transaction"}
                 and all(type(item) is dict for item in value.values()),
                 "complete two-role binding: " + name)
            if name == "NEW_CI_RUNS":
                need(all(set(item) == {"source_commit", "run_id", "run_attempt"}
                     and isinstance(item["source_commit"], str)
                     and re.fullmatch(r"[0-9a-f]{40}", item["source_commit"])
                     and all(isinstance(item[k], str) and re.fullmatch(r"[1-9][0-9]*", item[k])
                             for k in ("run_id", "run_attempt")) for item in value.values()),
                     "actual original compiler run identities")
            else:
                for item in value.values():
                    need(set(item) == {"bytes", "sha256", "git_blob"} and item["bytes"] > 0,
                         "whole actual original compiler/object identity")
                    exact_id(item)
            literal = json.dumps(value, sort_keys=True, separators=(",", ":"))
        else:
            need(type(value) is str and bool(value), "nonempty actual hash/schema field")
            literal = repr(value)
        expected = expected.replace(old + "\n", name + " = " + literal + "\n", 1)
    marker = '"""'
    start = expected.index(marker)
    end = expected.index(marker, start + len(marker)) + len(marker)
    expected = expected[:start] + BOUND_DOCSTRING + expected[end:]
    need(bound == expected.encode("utf-8"),
         "complete driver differs only in fifteen literal bindings and one accurate docstring")
    need(bound.split(b"\ndef need(", 1)[1] == baseline.split(b"\ndef need(", 1)[1],
         "all twelve original functions and the complete decoder/analysis tail unchanged")

def source_inputs():
    need(type(CATALOG_ID) is dict and set(CATALOG_ID) == {"bytes", "sha256", "git_blob"},
         "PENDING: actual new99 graph/inspection bytes and separately reviewed preparation contract")
    exact_id(CATALOG_ID)
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__ and sys.version_info[:3] == (3, 13, 5),
         "fixed original Python3.13.5 -I -S -B")
    need(Path(__file__).resolve() == ROOT / OWN_PATH
         and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
         and os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "exact checked-out development-branch source")
    config_raw = read(safe_path(ROOT, CATALOG))
    need(identity(config_raw) == CATALOG_ID, "whole actual preparation contract")
    config = exact_json(config_raw)
    check_preparation_contract(config)
    sources, modes = {}, {}
    for path, expected in config["fixed_sources"].items():
        raw = read(safe_path(ROOT, path))
        need(identity(raw) == expected, "whole exact fixed source: " + path)
        sources[path], modes[path] = raw, stat.S_IMODE(safe_path(ROOT, path).lstat().st_mode)
    need(sum(map(len, sources.values())) == config["fixed_source_bytes"],
         "all fixed source payload bytes")
    sources[CATALOG] = config_raw
    modes[CATALOG] = stat.S_IMODE(safe_path(ROOT, CATALOG).lstat().st_mode)
    for path, key in ((OWN_PATH, "EXPECTED_RESTORER_GIT_BLOB"),
                      (COLLECTOR_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                      (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        raw = read(safe_path(ROOT, path))
        expected = os.environ.get(key, "")
        need(re.fullmatch(r"[0-9a-f]{40}", expected) is not None
             and identity(raw)["git_blob"] == expected, "exact HEAD connected source: " + path)
        need(path not in sources, "unique connected source path")
        sources[path], modes[path] = raw, stat.S_IMODE(safe_path(ROOT, path).lstat().st_mode)
    need(len(sources) == 28 and all(mode & 0o111 == 0 for mode in modes.values()),
         "complete nonexecutable28-file source closure")
    for descriptor in [*config["source_review_binding"].values(),
                       config["restoration_binding"]["original_inspection_custody"]]:
        raw = sources[descriptor["path"]]
        need(identity(raw) == descriptor["identity"], "whole source/custody prerequisite")
        exact_required_fields(exact_json(raw), descriptor["required_fields"], descriptor["path"])
    baseline_peer = exact_json(sources[BASE_STACK_PEER])
    inspector_peer = exact_json(sources[INSPECTOR_PEER])
    need(baseline_peer["schema"] == "heptakernel.vm-stat-account-thirteen-root-independent-source-review.v1"
         and baseline_peer["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and baseline_peer["blocking_findings"] == []
         and exact_id(baseline_peer["source"]) == FIXED_INPUTS[BASE_STACK]
         and exact_id(baseline_peer["acceptance_plan"]) == FIXED_INPUTS[ACCEPTANCE_PLAN],
         "real original thirteen-root source review")
    need(inspector_peer["schema"] == "heptakernel.vm-stat-account-new99-inspector-independent-source-review.v1"
         and inspector_peer["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and inspector_peer["blocking_findings"] == []
         and exact_id(inspector_peer["source"]) == FIXED_INPUTS[INSPECTOR_COLLECTOR_TEMPLATE]
         and exact_id(inspector_peer["child"]) == FIXED_INPUTS[INSPECTOR_TEMPLATE]
         and exact_id(inspector_peer["workflow"]) == FIXED_INPUTS[INSPECTOR_WORKFLOW_TEMPLATE],
         "real corrected Inspector source review, separate from actual data custody")
    evidence = {role: sources[FUTURE_INPUT_PATHS[role]] for role in
                ("api-run", "api-jobs", "api-artifacts")}
    evidence["historical-environment"] = sources[HISTORICAL_ENVIRONMENT]
    expected_original_sources = verify_saved_api(config["original_case"], evidence, config)
    table = exact_json(sources[RECIPE])
    check_input_recipe(table, config)
    verify_literal_bound_source(sources[BASE_STACK], sources[FUTURE_INPUT_PATHS["bound-stack-source"]], table)
    return config, sources, modes, evidence, expected_original_sources, table


def task_tree(root):
    if not root.exists():
        need(not root.is_symlink(), "absent task root is not a symlink")
        return {}
    need(root.is_dir() and not root.is_symlink()
         and root.resolve(strict=True) == root, "canonical task root")
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "only ordinary task files and directories")
        if stat.S_ISDIR(info.st_mode):
            continue
        name = safe_name(path.relative_to(root).as_posix())
        raw = read(path)
        mode = stat.S_IMODE(info.st_mode)
        expected_mode = 0o500 if (root.name == INPUT_DIRECTORY_NAME and
            name in {"link/" + value for value in READONLY_COMPILER_PATHS}) else 0o600
        need(mode == expected_mode, "original snapshot or inert task-data mode")
        result[name] = {**identity(raw), "mode": mode}
    return result


def global_physical_budget(config, sources, modes, roots, reserved_bytes=0):
    checkout = {}
    for name, expected_raw in sources.items():
        path = safe_path(ROOT, name)
        raw = read(path)
        need(raw == expected_raw and stat.S_IMODE(path.lstat().st_mode) == modes[name],
             "complete original checkout bytes/modes remain unchanged")
        checkout[name] = {**identity(raw), "mode": modes[name]}
    groups = {name: task_tree(root) for name, root in roots.items()}
    physical = {str(ROOT / name): row for name, row in checkout.items()}
    for label, rows in groups.items():
        for name, row in rows.items():
            path = str(roots[label] / name)
            need(path not in physical, "every physical task file is charged once")
            physical[path] = row
    total = sum(row["bytes"] for row in physical.values())
    need(type(reserved_bytes) is int and reserved_bytes >= 0
         and total + reserved_bytes <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB includes ZIP, setup, checkout, all restored data and all output copies")
    return {"schema": "heptakernel.vm-stat-account-thirteen-stack-complete-workflow-budget.v1",
            "checkout": checkout, "task_groups": groups,
            "physical_file_count": len(physical), "physical_payload_bytes": total,
            "reserved_additional_bytes": reserved_bytes, "charged_total_bytes": total + reserved_bytes,
            "global_cap_bytes": MAX_ARCHIVE_BYTES, "unused_bytes": MAX_ARCHIVE_BYTES - total - reserved_bytes,
            "system_package_installation_and_Git_internal_storage_are_infrastructure_not_task_payload": True}


def current_setup(config, roots):
    rows = task_tree(roots["setup"])
    need(set(rows) == set(SETUP_NAMES), "exact seven actual current setup files")
    need(read(roots["setup"] / "update.argv.txt") == b"apt-get update\n"
         and read(roots["setup"] / "step.exit") == b"0\n", "actual current setup succeeded")
    expected = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(read(roots["setup"] / "install.argv.txt") == ("\n".join(expected) + "\n").encode("ascii"),
         "same explicit observed package versions and original order")
    status_path = Path("/var/lib/dpkg/status")
    status_raw = read(status_path)
    packages = package_inventory(status_raw)
    need(all(packages[name]["version"] == version
             for name, version in PACKAGE_VERSIONS.items()),
         "current package installation read from the actual whole status file")
    return rows, status_raw, packages


def restore_graph_transport(spec, encoded, expected):
    need(encoded.endswith(b"\n") and not encoded.endswith(b"\n\n"), "one canonical base64 terminal LF")
    packed = base64.b64decode(encoded[:-1], validate=True)
    need(base64.b64encode(packed) + b"\n" == encoded
         and identity(packed) == spec["compressed"], "whole original graph transport")
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as source:
        plain = source.read(MAX_ARCHIVE_BYTES + 1)
        need(len(plain) <= MAX_ARCHIVE_BYTES and source.read(1) == b"", "whole graph gzip CRC/ISIZE")
    need(identity(plain) == spec["decompressed"], "complete original graph TAR bytes")
    members, actual, last_end = {}, {}, 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as source:
        for member in source:
            name = safe_name(member.name)
            need(name.startswith("graph/") and member.isreg() and not member.pax_headers
                 and not member.issym() and not member.islnk(), "ordinary fixed graph USTAR member")
            relative = safe_name(name[len("graph/"):])
            need(relative in expected and relative not in members and len(members) < MAX_ARCHIVE_FILES,
                 "exact unique reviewed original graph member")
            row = expected[relative]
            need(member.size == row["identity"]["bytes"] <= MAX_MEMBER_BYTES
                 and member.mode == row["mode"] ==
                     (0o500 if relative in READONLY_COMPILER_PATHS else 0o600),
                 "original graph size and exact historical mode")
            handle = source.extractfile(member)
            need(handle is not None, "original graph payload")
            with handle:
                raw = handle.read(MAX_MEMBER_BYTES + 1)
                need(len(raw) == member.size and handle.read(1) == b"", "whole original graph payload EOF")
            need(identity(raw) == row["identity"], "whole original graph identity")
            members[relative], actual[relative] = raw, {**identity(raw), "mode": member.mode}
            last_end = max(last_end, member.offset_data + ((member.size + 511) // 512) * 512)
    need(len(members) == spec["regular_member_count"]
         and sum(map(len, members.values())) == spec["regular_member_bytes"]
         and len(plain) % 512 == 0 and len(plain) - last_end >= 1024 and not any(plain[last_end:]),
         "complete original graph group/trailer")
    return members, {"compressed": identity(packed), "expanded": identity(plain),
                     "members": actual, "complete_gzip_CRC_ISIZE": True, "complete_USTAR_trailer": True}


def planned_original_inputs(config, sources, table, original_members):
    groups = {"LINK_DIRECTORY": {}, "REVIEW_INPUT_ROOT": {}, "EXACT_RECORDED_INSPECTION_DIRECTORY": {}}
    expected = {row["path"]: row for row in table["required_input_roles"] if row["relative_to"] == "LINK_DIRECTORY"}
    graph_checks = {}
    need([row["label"] for row in config["graph_transports"]] ==
         ["graph-objects-a", "graph-objects-b", "graph-other"]
         and [row["regular_member_count"] for row in config["graph_transports"]] == [64, 35, 60],
         "three exact original new99 graph groups")
    for spec in config["graph_transports"]:
        need(spec["canonical_base64"]["path"] == FUTURE_INPUT_PATHS[spec["label"]]
             and spec["canonical_base64"]["identity"] ==
                 config["fixed_sources"][FUTURE_INPUT_PATHS[spec["label"]]],
             "whole separately frozen original graph transport")
        encoded = sources[spec["canonical_base64"]["path"]]
        need(identity(encoded) == spec["canonical_base64"]["identity"], "fixed complete graph base64 file")
        members, checked = restore_graph_transport(spec, encoded, expected)
        need(not set(groups["LINK_DIRECTORY"]) & set(members), "disjoint original graph groups")
        groups["LINK_DIRECTORY"].update(members)
        graph_checks[spec["label"]] = checked
    need(set(groups["LINK_DIRECTORY"]) == set(expected) and len(expected) == 159, "all159 original new99 graph files")
    for name, source in config["review_source_paths"].items():
        groups["REVIEW_INPUT_ROOT"][name] = sources[source]
    for name, raw in original_members.items():
        if name.startswith("inspection/"):
            groups["EXACT_RECORDED_INSPECTION_DIRECTORY"][name[len("inspection/"):]] = raw
    rows = {}
    for row in table["required_input_roles"]:
        group, name, role = row["relative_to"], safe_name(row["path"]), row["role"]
        need(role not in rows and group in groups and name in groups[group], "unique complete original input role")
        raw = groups[group][name]
        expected_mode = 0o500 if group == "LINK_DIRECTORY" and name in READONLY_COMPILER_PATHS else 0o600
        need(identity(raw) == row["identity"] and row["mode"] == expected_mode,
             "all172 exact original bytes and modes")
        rows[role] = {**row, "identity": identity(raw)}
    need([len(groups[k]) for k in groups] == [159, 5, 8]
         and len(rows) == 172 and sum(len(raw) for g in groups.values() for raw in g.values()) == table["input_payload_bytes"],
         "all172 original payload files and actual fixed total")
    need(groups["LINK_DIRECTORY"]["analysis.elf"] ==
         groups["EXACT_RECORDED_INSPECTION_DIRECTORY"]["inputs/analysis.elf"],
         "complete original graph image and original observed image agree")
    return groups, rows, graph_checks


def write_and_check_inputs(groups, role_rows, roots):
    targets = {"LINK_DIRECTORY": roots["inputs"] / "link",
               "REVIEW_INPUT_ROOT": roots["inputs"] / "original-inputs",
               "EXACT_RECORDED_INSPECTION_DIRECTORY": roots["inspection_task"] / "run" / "inspection"}
    for group, members in groups.items():
        for name, raw in sorted(members.items()):
            relative = PurePosixPath(safe_name(name))
            path = targets[group].joinpath(*relative.parts)
            save(path, raw)
            if group == "LINK_DIRECTORY" and name in READONLY_COMPILER_PATHS:
                path.chmod(0o500)
                need(read(path) == raw and stat.S_IMODE(path.lstat().st_mode) == 0o500,
                     "original compiler snapshot mode preserved, without executing it")
    result = {}
    for role, row in role_rows.items():
        path = targets[row["relative_to"]] / row["path"]
        raw = read(path)
        need(identity(raw) == row["identity"] and stat.S_IMODE(path.lstat().st_mode) == row["mode"],
             "whole restored original byte/mode readback")
        result[role] = {"role": role, "group": row["relative_to"], "name": row["path"],
                        "path": str(path), **identity(raw), "mode": row["mode"]}
    exact_inputs = {"link/" + name for name in groups["LINK_DIRECTORY"]} | {
        "original-inputs/" + name for name in groups["REVIEW_INPUT_ROOT"]}
    exact_inspection = {"run/inspection/" + name for name in groups["EXACT_RECORDED_INSPECTION_DIRECTORY"]}
    need(set(task_tree(roots["inputs"])) == exact_inputs
         and set(task_tree(roots["inspection_task"])) == exact_inspection,
         "no added or omitted original restored file")
    return result


def main():
    deadline = time.monotonic() + PROCESS_SECONDS
    signal.signal(signal.SIGALRM, timeout_signal)
    signal.signal(signal.SIGTERM, timeout_signal)
    signal.setitimer(signal.ITIMER_REAL, PROCESS_SECONDS)
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (PROCESS_SECONDS, PROCESS_SECONDS))
    output, run, created = None, None, False
    progress = {"stage": "fixed_source_and_actual_custody_gates", "new_project_executions": 0}
    token = None
    try:
        config, sources, modes, evidence, expected_original_sources, table = source_inputs()
        temporary = Path(os.environ["RUNNER_TEMP"])
        need(temporary.as_posix() == config["runtime_paths"]["RUNNER_TEMP"] == "/__w/_temp"
             and temporary.is_dir() and not temporary.is_symlink()
             and temporary.resolve(strict=True) == temporary, "same actual original absolute temporary root")
        paths = config["runtime_paths"]
        roots = {
            "setup": temporary / paths["current_setup_basename"],
            "restoration": temporary / paths["restoration_basename"],
            "inputs": temporary / paths["restored_inputs_basename"],
            "inspection_task": temporary / ORIGINAL_DIRECTORY,
            "stack_output": temporary / paths["stack_output_basename"]}
        need(config["actual_binding"]["inspection_directory"] ==
             str(roots["inspection_task"] / "run/inspection"),
             "unchanged original absolute inspection path")
        for name, root in roots.items():
            need(root.is_absolute() and root.parent == temporary and not root.is_symlink()
                 and not root.is_relative_to(ROOT) and not ROOT.is_relative_to(root),
                 "separate canonical task root: " + name)
            if name != "setup":
                need(not root.exists(), "fresh task root; never overwrite an existing attempt: " + name)
        need(len(set(roots.values())) == len(roots), "all task roots distinct")
        setup_rows, package_raw, packages = current_setup(config, roots)
        output = roots["restoration"]
        output.mkdir(mode=0o700)
        created = True
        run = output / "run"
        run.mkdir(mode=0o700)
        initial = global_physical_budget(
            config, sources, modes, roots,
            config["original_case"]["zip_bytes"] * 2 + config["restoration_binding"]["read_only_input_payload"])
        # The two-ZIP reservation also covers the downloader's transient hardlink aliases.
        save(run / "current-dpkg-status.txt", package_raw)
        need(identity(read(run / "current-dpkg-status.txt")) == identity(package_raw),
             "whole current setup package status retained")
        token = os.environ.pop("GITHUB_TOKEN", "")
        need(type(token) is str and bool(token) and "\n" not in token and "\r" not in token,
             "one actions:read credential held only in memory")
        progress["stage"] = "one_original_artifact_download"
        zip_path, zip_id, api_id = download_original_zip(config["original_case"], token, output, run, deadline)
        token = None
        need(zip_id == config["original_inspector"]["ZIP"], "same complete qualified original ZIP")
        progress["stage"] = "actual_original_ZIP_and56_archive_complete_readback"
        packed, manifest_raw, manifest, entries, zip_checks = zip_index_and_original_pair(zip_path, config["original_inspector"])
        need(identity(packed) == config["original_inspector"]["archive"]
             and identity(manifest_raw) == config["original_inspector"]["manifest"],
             "exact qualified original compressed packet and unchanged original manifest")
        members, archive_checks = read_original_members(zip_path, packed, manifest, entries, zip_checks, config["original_inspector"])
        originals, original_checks = verify_original_inspection(
            config["original_case"], evidence, expected_original_sources,
            members, manifest, packed, manifest_raw, config, sources)
        expected_originals = {
            "run/report.json": config["original_inspector"]["parent"],
            "run/inspection/report.json": config["original_inspector"]["child"],
            "run/environment/observation.json": config["original_inspector"]["environment"]}
        for name, ident in expected_originals.items():
            need(identity(originals[name]) == ident, "whole qualified original report: " + name)
        need(original_checks["original_inspection_directory"] ==
             config["actual_binding"]["inspection_directory"]
             and original_checks["original_objdump_stdout"] ==
                 config["actual_binding"]["inspection_stdout"]
             and original_checks["original_objdump_stderr"] ==
                 config["actual_binding"]["inspection_stderr"],
             "all actual original inspection roles agree with source bindings")
        for name, target in (
                ("run/report.json", "parent-report.json"),
                ("run/inspection/report.json", "inspection-report.json"),
                ("run/environment/observation.json", "environment-observation.json"),
                ("archive-manifest.json", "archive-manifest.json")):
            save(run / "original" / target, originals[name])
        archive_checks.update(original_checks)
        save(run / "original-archive-readback.json", serialized(archive_checks))
        zip_checks["whole_zip"] = zip_id
        zip_checks["whole_ZIP_matches_fixed_API_size_and_SHA256"] = True
        save(run / "original-zip-readback.json", serialized(zip_checks))
        progress["stage"] = "three_original_graph_transports_and172_exact_roles"
        groups, role_rows, graph_checks = planned_original_inputs(config, sources, table, members)
        reserved = global_physical_budget(config, sources, modes, roots, config["restoration_binding"]["read_only_input_payload"])
        save(run / "original-graph-readback.json", serialized(graph_checks))
        roots["inputs"].mkdir(mode=0o700)
        roots["inspection_task"].mkdir(mode=0o700)
        restored = write_and_check_inputs(groups, role_rows, roots)
        restored_raw = serialized({
            "schema": "heptakernel.vm-stat-account-thirteen-stack-restored172-inputs.v1",
            "status": "COMPLETE_ORIGINAL_INPUT_BYTES_AND_MODES_READ_BACK",
            "input_count": 172, "input_payload_bytes": config["restoration_binding"]["read_only_input_payload"], "inputs": restored,
            "original_inspection_directory": config["actual_binding"]["inspection_directory"],
            "old_absolute_path_check_changed": False, "original_Analyzer_calls": 0})
        save(run / "restored-inputs.json", restored_raw)
        # All other audit originals remain in the complete retained ZIP; no second
        # persistent copy of its full gzip or all56 raw member copies is created.
        del groups, role_rows, members, packed, originals
        need(identity(read(zip_path)) == zip_id, "whole original ZIP finally unchanged")
        expected_data_names = {
            "live-artifact-api.json", "download-descriptor.json", "current-dpkg-status.txt",
            "original/parent-report.json", "original/inspection-report.json",
            "original/environment-observation.json", "original/archive-manifest.json",
            "original-archive-readback.json", "original-zip-readback.json",
            "original-graph-readback.json", "restored-inputs.json"}
        need(set(inventory(run)) == expected_data_names, "exact eleven raw/preparation records")
        before = global_physical_budget(config, sources, modes, roots)
        checkout = before["checkout"]
        source_raw = serialized({
            "schema": "heptakernel.vm-stat-account-thirteen-stack-restoration-source-readback.v1",
            "sources": checkout, "complete_source_count": 28,
            "source_commit": os.environ["GITHUB_SHA"], "complete_source_bytes_unchanged": True})
        save(run / "source-readback.json", source_raw)
        expected_data_names.add("source-readback.json")
        need(set(inventory(run)) == expected_data_names, "exact twelve pre-report preparation records")
        before_report = global_physical_budget(config, sources, modes, roots)
        report = {
            "schema": RESTORATION_SCHEMA, "status": RESTORATION_STATUS,
            "repository": REPOSITORY, "source_commit": os.environ["GITHUB_SHA"],
            "source_ref": "refs/heads/" + BRANCH, "python_version": sys.version,
            "restorer_source": identity(sources[OWN_PATH]),
            "collector_source": identity(sources[COLLECTOR_PATH]),
            "workflow_source": identity(sources[WORKFLOW]), "contract": CATALOG_ID,
            "source_count": len(sources), "sources": checkout,
            "original_custody": config["restoration_binding"]["original_inspection_custody"]["identity"],
            "source_reviews": {name: row["identity"] for name, row in config["source_review_binding"].items()},
            "actual_binding": config["actual_binding"],
            "original_ZIP": zip_id, "fresh_original_artifact_API": api_id,
            "original_archive": config["original_inspector"]["archive"],
            "original_manifest": config["original_inspector"]["manifest"],
            "all_actual_regular_ZIP_CRCs_checked": True,
            "all_original56_tar_members_and_modes_checked": True,
            "all_original_ZIP_raw_copies_equal_tar_bytes": True,
            "all_original_report_bytes_preserved": True,
            "original_inspection_report": config["actual_binding"]["inspection_report"],
            "original_objdump_stdout": config["actual_binding"]["inspection_stdout"],
            "original_objdump_stderr": config["actual_binding"]["inspection_stderr"],
            "original_inspection_directory": config["actual_binding"]["inspection_directory"],
            "original_172_file_count": 172, "original_172_payload_bytes": config["restoration_binding"]["read_only_input_payload"],
            "original_172_complete_readback": identity(restored_raw),
            "original_graph_group_count": 3, "original_graph_files": 159,
            "original_review_and_source_files": 5, "original_inspection_files": 8,
            "source_readback": identity(source_raw),
            "current_setup_files": setup_rows, "current_package_status": identity(package_raw),
            "current_installed_packages": packages,
            "original_ZIP_preserves_all56_audit_originals_and_the_original_gzip_and_manifest": True,
            "separate_original_gzip_or_full56_raw_duplicate_tree_written": False,
            "all_original_restored_modes_preserved": True,
            "original_readonly_compiler_snapshot_modes": 0o500,
            "inert_restored_data_modes": 0o600,
            "actual_regular_ZIP_member_count": len(config["original_inspector"]["ZIP_inventory"]),
            "initial_two_ZIP_and_all_input_reservation": initial,
            "before_original172_write_reservation": reserved,
            "complete_workflow_physical_budget_before_report": before_report,
            "artifacts_excluding_report": inventory(run),
            "network": {"metadata_requests": 1, "archive_API_requests": 1,
                        "unauthenticated_body_requests": 1, "automatic_retries": 0,
                        "token_sent_only_to_api_github_com": True,
                        "signed_URL_or_token_persisted": False},
            "new_project_module_imports": 0, "new_Inspector_calls": 0, "new_objdump_calls": 0,
            "new_Analyzer_calls": 0, "new_compiler_calls": 0, "new_linker_calls": 0,
            "new_HIA_model_or_fixture_calls": 0, "new_native_subject_calls": 0,
            "runtime_activation": False, "actual_new_Analyzer_result": None,
            "elapsed_seconds": round(time.monotonic() - (deadline - PROCESS_SECONDS), 6)}
        report_raw = serialized(report)
        need(before_report["charged_total_bytes"] + len(report_raw) <= MAX_ARCHIVE_BYTES,
             "same whole workflow cap including this full report")
        save(run / "report.json", report_raw)
        expected_data_names.add("report.json")
        need(set(inventory(run)) == expected_data_names and len(expected_data_names) == 13
             and set(task_tree(output)) == {"run/" + name for name in expected_data_names} | {"original.zip"},
             "exact fourteen complete restoration task files")
        final_budget = global_physical_budget(config, sources, modes, roots)
        need(read(run / "report.json") == report_raw
             and identity(read(output / "original.zip")) == zip_id
             and read(run / "restored-inputs.json") == restored_raw,
             "whole final restoration original bytes remain unchanged")
        print(json.dumps({"schema": RESTORATION_SCHEMA, "status": RESTORATION_STATUS,
                          "report": identity(report_raw), "original_ZIP": zip_id,
                          "original_input_count": 172, "original_input_bytes": config["restoration_binding"]["read_only_input_payload"],
                          "complete_workflow_budget": final_budget,
                          "new_Analyzer_calls": 0, "new_project_executions": 0},
                         sort_keys=True), flush=True)
        signal.setitimer(signal.ITIMER_REAL, 0)
        return 0
    except BaseException as error:
        signal.setitimer(signal.ITIMER_REAL, 0)
        token = None
        cleanup = None
        if created and run is not None:
            detail = remove_created(run / "report.json", error, "remove unverified new restoration PASS")
            if detail is not None:
                cleanup = {"operation": detail["operation"], "type": detail["type"]}
            failure = {"schema": RESTORATION_SCHEMA, "status": "FAILED", "progress": progress,
                       "error_type": type(error).__name__, "http_status": getattr(error, "code", None),
                       "exception_text_and_traceback_omitted_to_protect_URL_and_token": True,
                       "cleanup_without_exception_text": cleanup,
                       "original_ZIP_or_partial_originals_and_raw_reports_retained": True,
                       "original_reports_not_reserialized": True,
                       "new_Analyzer_calls": 0, "new_project_executions": 0}
            try:
                save(output / "FAILED.json", serialized(failure))
            except BaseException:
                pass
        print(json.dumps({"schema": RESTORATION_SCHEMA, "status": "FAILED",
                          "data_phase": progress["stage"], "error_type": type(error).__name__,
                          "new_project_executions": 0}, sort_keys=True), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
