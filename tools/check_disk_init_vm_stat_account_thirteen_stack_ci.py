#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE ONLY: one original thirteen-root Analyzer after exact new99 restoration.

The actual inspection, bound-driver, source-review and restoration catalog
literals are None. They must be independently bound to complete new99 bytes.
A data-only restorer preserves the full measured Inspector ZIP and172 original
inputs:159 graph files, five original support files and eight fresh inspection
files. This collector starts one unchanged fce72-derived driver under Python
3.13.5 -I -S -B with empty PATH, original21dc Analyzer and600-second supervisor.

Every one of the13 frozen roots must satisfy3*incoming+4096<=65536. The original
262144 Analyzer bound, instruction rules and decoder remain unchanged. No old
five-root result, source frame estimate or old98 disassembly grants acceptance.
Original compiler snapshots keep0500 as data. No compiler, linker, Inspector,
objdump, HIA model, provider or target executes in this new collection stage.

The whole128MiB physical payload includes every172 original file, original ZIP,
all restoration/setup records, all28 checkout sources, every new output/copy and
nested/outer archive. Five groups preserve all original bytes and modes. Full
decoded instructions, report, streams and invocations remain mandatory. The
whole24MiB aggregate log plan precedes every FILE/PART marker. Exceeding a limit
retains complete failure data and never truncates evidence or changes policy.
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
import signal
import stat
import subprocess
import sys
import tarfile
import time

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/check_disk_init_vm_stat_account_thirteen_stack_ci.py"
WORKFLOW = ".github/workflows/disk-init-vm-stat-account-thirteen-stack.yml"
ACTUAL_BINDING = {"inspection_report":{"bytes":3476,"git_blob":"949b9be6611d1dd1e3aa18da959f62d8c4f5ed1b","sha256":"04e340ff12b4d7ddea7612e23036f062fd310ea22491b777bd0c588b57be760f"},"inspection_stdout":{"bytes":34976213,"git_blob":"ce00a0e2d9c06b02ce4f17b5fe9741a4ec887220","sha256":"f049554372886d20f7df91d60bedfe3e2e9bec1ce9adc038eb9bde2216bf7055"},"inspection_stderr":{"bytes":0,"git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"inspection_directory":"/__w/_temp/heptakernel-vm-account-new99-inspector/run/inspection","bound_stack_source":{"bytes":73723,"sha256":"a07467b06b5fe0360d950bc4b77696e3aa45120259fe54e76af70f4da682e7d7","git_blob":"a156c07fe865fea96803ff46f4df52911153115d"}}
RESTORATION_BINDING = {"recipe":{"bytes":72266,"sha256":"089300b1a943212adf40fa8aa0a32a7072573c3da9a99f691dd37b6462856ce6","git_blob":"e37de2c944b2fe0d4caa391c426a232967f65382"},"original_inspection_custody":{"path":"validation/vm-stat-account-thirteen-stack-bound-8180/inputs/inspector-root-custody.json","identity":{"bytes":6685,"sha256":"4b9cfdecdcaec10d8237b7c596bf56c652cbd3c4e0b5070495e348a11e3ee03e","git_blob":"fe680591d99e6031f202ff27b8e51a9ee3c11b04"},"required_fields":{"schema":"heptakernel.vm-stat-account-new99-inspector-root-data-custody.v1","status":"ORIGINAL_DATA_CUSTODY_PASS","blocking_findings":[],"original_inspection_report":{"bytes":3476,"git_blob":"949b9be6611d1dd1e3aa18da959f62d8c4f5ed1b","sha256":"04e340ff12b4d7ddea7612e23036f062fd310ea22491b777bd0c588b57be760f"},"original_objdump_stdout":{"bytes":34976213,"git_blob":"ce00a0e2d9c06b02ce4f17b5fe9741a4ec887220","sha256":"f049554372886d20f7df91d60bedfe3e2e9bec1ce9adc038eb9bde2216bf7055"},"original_objdump_stderr":{"bytes":0,"git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"original_inspection_directory":"/__w/_temp/heptakernel-vm-account-new99-inspector/run/inspection","all_original56_members_fully_read_and_verified":True,"complete_original_ZIP_bytes_verified":True,"all_original_ZIP_member_CRCs_verified":True,"complete_gzip_CRC_ISIZE_verified":True,"complete_USTAR_trailer_verified":True}},"input_root_basename":"heptakernel-vm-account-thirteen-stack-inputs","original_inspection_directory":"/__w/_temp/heptakernel-vm-account-new99-inspector/run/inspection","read_only_input_payload":54099875}
SOURCE_REVIEW_BINDING = {"bound_stack_peer":{"path":"validation/vm-stat-account-thirteen-stack-bound-8180/independent-source-review.json","identity":{"bytes":11441,"sha256":"a8af23c433587ca715b6c162c5515d8a429775342d18c1b313433a58d8a8700e","git_blob":"83b5d86554135d206938a26896dcc125b1505129"},"required_fields":{"schema":"heptakernel.vm-stat-account-thirteen-stack-bound-independent-source-review.v1","status":"STATIC_SOURCE_REVIEW_PASS","blocking_findings":[],"candidate":{"bytes":73723,"sha256":"a07467b06b5fe0360d950bc4b77696e3aa45120259fe54e76af70f4da682e7d7","git_blob":"a156c07fe865fea96803ff46f4df52911153115d"}}},"bound_stack_root":{"path":"validation/vm-stat-account-thirteen-stack-bound-8180/root-source-review.json","identity":{"bytes":4527,"sha256":"9b26820c423cfe4f118a517e994e9405dc9fb58dc798218f8873e0151ce36ff5","git_blob":"c9bb92c4058fe9e7e5ce886b510c3d514d5e1593"},"required_fields":{"schema":"heptakernel.vm-stat-account-thirteen-stack-bound-root-source-review.v1","status":"STATIC_SOURCE_REVIEW_PASS","blocking_findings":[],"candidate":{"bytes":73723,"sha256":"a07467b06b5fe0360d950bc4b77696e3aa45120259fe54e76af70f4da682e7d7","git_blob":"a156c07fe865fea96803ff46f4df52911153115d"}}}}
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
PHASE_TIMEOUT_SECONDS = {"stack": 600}
FILE_MARKER = "HEPTAKERNEL_VM_STAT_ACCOUNT_THIRTEEN_STACK_FILE_V1"
PART_MARKER = "HEPTAKERNEL_VM_STAT_ACCOUNT_THIRTEEN_STACK_PART_V1"
CI_SCHEMA = "heptakernel.vm-stat-account-thirteen-stack-ci.v1"
TRANSPORT_MODE = "whole-original-stack-data-log-and-artifact-v1"
RESTORER = "tools/restore_vm_stat_account_thirteen_stack_inputs.py"
RESTORATION_CATALOG = "compatibility/vm-stat-account-thirteen-stack-restoration-inputs.json"
CATALOG_ID = {"bytes":44260,"sha256":"cfa8f7bdedea61847890a2f200b969b63b944c17341e500542acfd3bb7beec83","git_blob":"a0992acda4a14332878f1a086e106cd73620d727"}
WORKFLOW_EXTRA_CONTEXT = None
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


SETUP_NAMES = ("update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt",
               "install.stdout", "install.stderr", "step.exit")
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
    manifest = {"schema": "heptakernel.vm-stat-account-thirteen-stack-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw



def run_phase(phase, run, saved, report, paths):
    need(phase == "stack", "only the one original thirteen-root stack analysis phase")
    source_name = "bound-stack-driver"
    source_path = paths["bound_source"]
    need(read(source_path) == saved[source_name], "same exact child source bytes immediately before start")
    arguments = ["--link-directory", str(paths["link"]),
                 "--link-review", str(paths["review"]),
                 "--views-helper", str(paths["helper"]),
                 "--analyzer", str(paths["analyzer"]),
                 "--policy", str(paths["policy"]),
                 "--inspection-directory", str(paths["inspection"]),
                 "--output", str(run / "stack")]
    command = [sys.executable, "-I", "-S", "-B", str(source_path), *arguments]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": PHASE_TIMEOUT_SECONDS[phase], "start_new_session": True}
    record = {"phase": phase, "command": dict(declared), "spawn_attempts": 0,
              "process_starts": 0, "source": identity(saved[source_name])}
    report["phases"][phase] = record
    directory = run / "invocations"
    directory.mkdir(exist_ok=True, mode=0o700)
    start_path, finish_path = directory / (phase + ".start.json"), directory / (phase + ".result.json")
    start_raw = serialized({"schema": "heptakernel.vm-stat-account-thirteen-stack-invocation-start.v1",
                            "phase": phase, "command": declared, "source": record["source"],
                            "process_start_not_yet_observed": True})
    save(start_path, start_raw)
    stdout_path, stderr_path = directory / (phase + ".stdout"), directory / (phase + ".stderr")
    process, problem, copied_stdout_bytes = None, None, 0
    started = time.monotonic()

    def forward_progress():
        nonlocal copied_stdout_bytes
        need(not stdout_path.is_symlink(), "phase stdout symlink refused")
        with stdout_path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= MAX_MEMBER_BYTES,
                 "bounded regular phase stdout")
            raw = stream.read(info.st_size)
            need(len(raw) == info.st_size, "complete observed stdout prefix")
        need(len(raw) >= copied_stdout_bytes, "original phase stdout truncated")
        if len(raw) > copied_stdout_bytes:
            sys.stdout.write(raw[copied_stdout_bytes:].decode("ascii"))
            sys.stdout.flush()
            copied_stdout_bytes = len(raw)

    try:
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            record["spawn_attempts"] = 1
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       cwd=ROOT, env=environment, close_fds=True, start_new_session=True)
            record["process_starts"] = 1
            while process.poll() is None:
                remaining = PHASE_TIMEOUT_SECONDS[phase] - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError("fixed " + phase + " phase exceeded its bounded timeout")
                try:
                    process.wait(timeout=min(5, remaining))
                except subprocess.TimeoutExpired:
                    forward_progress()
            forward_progress()
    except BaseException as error:
        problem = error
    finally:
        cleanup_errors = []
        if process is not None:
            try:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait(timeout=10)
            except BaseException as cleanup:
                cleanup_errors.append({"operation": "stop/wait our own isolated phase process group",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
                if problem is None:
                    problem = cleanup
        result = {"schema": "heptakernel.vm-stat-account-thirteen-stack-invocation-result.v1",
                  "phase": phase, "command": declared, "spawn_attempts": record["spawn_attempts"],
                  "process_starts": record["process_starts"],
                  "exit_code": process.returncode if process is not None else None,
                  "elapsed_seconds": round(time.monotonic() - started, 6),
                  "cleanup_errors": cleanup_errors}
        record["command"]["exit_code"] = result["exit_code"]
        record["command"]["elapsed_seconds"] = result["elapsed_seconds"]
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            try:
                if path.exists():
                    result[name] = identity(read(path))
                    record[name] = result[name]
            except BaseException as stream_error:
                result[name + "_read_error"] = {"type": type(stream_error).__name__,
                                               "message": str(stream_error)}
                if problem is None:
                    problem = stream_error
        if problem is not None:
            result["error"] = {"type": type(problem).__name__, "message": str(problem)}
        try:
            result_raw = serialized(result)
            save(finish_path, result_raw)
            record["invocation_start"] = identity(start_raw)
            record["invocation_result"] = identity(result_raw)
        except BaseException as receipt_error:
            if problem is None:
                problem = receipt_error
            else:
                try:
                    problem.add_note("phase result receipt: " + repr(receipt_error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(result["exit_code"] == 0 and record["stderr"]["bytes"] == 0,
         "original fixed phase must complete with exit zero and empty stderr")
    stdout_raw, stderr_raw = read(stdout_path), read(stderr_path)
    need(identity(stdout_raw) == record["stdout"] and identity(stderr_raw) == record["stderr"]
         and read(source_path) == saved[source_name], "phase source and full raw streams remain exact")
    return {phase + ".start.json": start_raw, phase + ".result.json": result_raw,
            phase + ".stdout": stdout_raw, phase + ".stderr": stderr_raw}




def frozen_row(raw, expected, label):
    need(identity(raw) == exact_id(expected), "complete frozen bytes: " + label)
    return raw


def ordinary_tree_names(root):
    need(root.is_dir() and not root.is_symlink(), "ordinary existing data root")
    files, directories = set(), set()
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        need(not path.is_symlink()
             and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "no symlink or special file in the original data tree")
        relative = path.relative_to(root).as_posix()
        checked_name(relative)
        if stat.S_ISDIR(info.st_mode):
            directories.add(relative)
        else:
            files.add(relative)
    required_directories = {parent.as_posix() for name in files
                            for parent in PurePosixPath(name).parents
                            if parent.as_posix() != "."}
    need(directories == required_directories, "no unrecorded or empty input directory")
    return files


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


def source_inputs():
    # All actual execution prerequisites precede project/data byte reads.
    need(type(ACTUAL_BINDING) is dict and type(RESTORATION_BINDING) is dict
         and type(SOURCE_REVIEW_BINDING) is dict and type(CATALOG_ID) is dict
         and set(CATALOG_ID) == {"bytes", "sha256", "git_blob"},
         "PENDING: complete new99 inspection, bound source and exact preparation catalog")
    exact_id(CATALOG_ID)
    config_raw = read(safe_path(ROOT, RESTORATION_CATALOG))
    need(identity(config_raw) == CATALOG_ID, "whole actual preparation contract")
    config = exact_json(config_raw)
    check_preparation_contract(config)
    need(config["actual_binding"] == ACTUAL_BINDING
         and config["restoration_binding"] == RESTORATION_BINDING
         and config["source_review_binding"] == SOURCE_REVIEW_BINDING,
         "all three explicit binding literals agree with the full reviewed catalog")
    saved = {}
    for path, expected in config["fixed_sources"].items():
        saved[path] = frozen_row(read(safe_path(ROOT, path)), expected, path)
    saved[RESTORATION_CATALOG] = config_raw
    for path, key in ((RESTORER, "EXPECTED_RESTORER_GIT_BLOB"),
                      (OWN_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                      (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        need(path not in saved, "unique current HEAD source role")
        raw = read(safe_path(ROOT, path))
        need(identity(raw)["git_blob"] == os.environ.get(key),
             "exact clean HEAD restorer, collector and workflow bytes")
        saved[path] = raw
    need(len(saved) == 28 and len(saved) <= MAX_ARCHIVE_FILES,
         "eleven original sources, thirteen actual data/source roles, catalog and three HEAD files")
    for label, descriptor in [*SOURCE_REVIEW_BINDING.items(),
            ("original_inspection_custody", RESTORATION_BINDING["original_inspection_custody"])]:
        raw = saved[descriptor["path"]]
        need(identity(raw) == descriptor["identity"], "whole actual review/custody: " + label)
        exact_required_fields(exact_json(raw), descriptor["required_fields"], label)
    peer = exact_json(saved[BASE_STACK_PEER])
    need(peer["schema"] == "heptakernel.vm-stat-account-thirteen-root-independent-source-review.v1"
         and peer["status"] == "STATIC_SOURCE_REVIEW_PASS" and peer["blocking_findings"] == []
         and exact_id(peer["source"]) == FIXED_INPUTS[BASE_STACK]
         and exact_id(peer["acceptance_plan"]) == FIXED_INPUTS[ACCEPTANCE_PLAN],
         "original thirteen-root source review, separate from actual binding reviews")
    recipe = exact_json(saved[RECIPE])
    check_input_recipe(recipe, config)
    verify_literal_bound_source(saved[BASE_STACK], saved[FUTURE_INPUT_PATHS["bound-stack-source"]], recipe)
    return saved, recipe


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


def read_original_input_layout(input_root, recipe, saved):
    inspection = Path(ACTUAL_BINDING["inspection_directory"])
    need(inspection.is_absolute() and inspection.as_posix() == ACTUAL_BINDING["inspection_directory"]
         and inspection.resolve(strict=True) == inspection and not inspection.is_symlink(),
         "exact frozen original absolute inspection directory")
    link = input_root / "link"
    review = input_root / "original-inputs"
    roots = {"LINK_DIRECTORY": link, "REVIEW_INPUT_ROOT": review,
             "EXACT_RECORDED_INSPECTION_DIRECTORY": inspection}
    need(all(root.is_dir() and not root.is_symlink()
             and root.resolve(strict=True) == root for root in roots.values()),
         "three canonical existing data roots")
    need(len(set(roots.values())) == 3
         and all(not a.is_relative_to(b) and not b.is_relative_to(a)
                 for index, a in enumerate(roots.values())
                 for b in list(roots.values())[index + 1:]),
         "three disjoint original data trees")
    by_role, by_path, relative_sets, total = {}, {}, {name: set() for name in roots}, 0
    rows = recipe["required_input_roles"]
    need(len(rows) == 172, "complete original role list")
    for row in rows:
        role, group, name = row["role"], row["relative_to"], checked_name(row["path"])
        need(role not in by_role and group in roots, "unique fixed original input role")
        expected = row["identity"]
        need(type(expected) is dict and set(expected) == {"bytes", "sha256", "git_blob"},
             "every actual original input has a complete identity")
        path = safe_path(roots[group], name)
        raw = frozen_row(read(path), expected, role)
        expected_mode = 0o500 if group == "LINK_DIRECTORY" and name in READONLY_COMPILER_PATHS else 0o600
        need(stat.S_IMODE(path.lstat().st_mode) == row["mode"] == expected_mode,
             "original graph compiler snapshot or inert-data mode")
        resolved = str(path.resolve(strict=True))
        need(resolved not in by_path, "all172 original ledger paths are distinct")
        entry = {"role": role, "group": group, "name": name, "path": path,
                 **identity(raw), "mode": row["mode"]}
        by_role[role] = entry
        by_path[resolved] = entry
        relative_sets[group].add(name)
        total += len(raw)
        need(total <= MAX_ARCHIVE_BYTES, "unchanged128MiB original input bound")
    need(len(by_role) == len(by_path) == 172
         and [len(relative_sets[group]) for group in roots] == [159, 5, 8],
         "exact159 graph,5 support and8 new99 inspection files")
    for group, root in roots.items():
        need(ordinary_tree_names(root) == relative_sets[group],
             "complete exact original data tree: " + group)
    need(ordinary_tree_names(input_root) ==
         {"link/" + name for name in relative_sets["LINK_DIRECTORY"]}
         | {"original-inputs/" + name for name in relative_sets["REVIEW_INPUT_ROOT"]},
         "no unaccounted physical restored-input file")
    expected_total = recipe["input_payload_bytes"]
    need(total == expected_total == RESTORATION_BINDING["read_only_input_payload"],
         "complete actual172 byte total; no estimate or omitted physical input")
    paths = {
        "link": link, "review": review / "graph-independent-review.json",
        "helper": review / "views-helper.py",
        "analyzer": review / "analyzer.py",
        "policy": review / "policy.json",
        "bound_source": review / "driver.py",
        "inspection": inspection}
    bound = read(paths["bound_source"])
    verify_literal_bound_source(saved[BASE_STACK], bound, recipe)
    inspection_raw = read(inspection / "report.json")
    result = exact_json(inspection_raw)
    need(result["schema"] == "heptakernel.vm-stat-account-objdump-observation.v1"
         and result["status"] == "PASS" and result["readonly_objdump_process_starts"] == 1
         and result["complete_observation_readback"] is True,
         "one complete original inspector receipt")
    for name in ("compiler_invocations", "linker_invocations", "subject_entries",
                 "native_libraries_loaded", "source_interpreter_entries", "provider_entries",
                 "prelink_entries", "guest_executions"):
        need(type(result[name]) is int and result[name] == 0,
             "original no-entry scope: " + name)
    snapshot_roles = {"image": "inspection:image", "tool": "inspection:tool",
                      "observer": "inspection:observer", "graph": "inspection:graph",
                      "graph_review": "inspection:graph_review"}
    need(set(result["snapshots"]) == set(snapshot_roles), "exact five original snapshots")
    for key, role in snapshot_roles.items():
        need(result["snapshots"][key] == exact_id(by_role[role]),
             "whole original inspector snapshot: " + key)
    for report_key, role in (("image", "inspection:image"), ("objdump", "inspection:tool"),
                             ("observer", "inspection:observer"), ("graph", "inspection:graph"),
                             ("independent_graph_review", "inspection:graph_review")):
        need(result[report_key] == exact_id(by_role[role]),
             "whole unchanged inspector original input: " + report_key)
    need(result["vm_account_objects"] == VM_ACCOUNT_OBJECT_IDS == recipe["literal_values"]["NEW_OBJECT_IDS"],
         "same two actual original-e8f VM and transaction objects")
    values = recipe["literal_values"]
    need(values["LINK_REPORT_SHA"] == by_role["graph:report.json"]["sha256"]
         and values["LINK_REVIEW_SHA"] == by_role["graph-independent-review"]["sha256"]
         and values["IMAGE_SHA"] == by_role["graph:analysis.elf"]["sha256"]
         and values["INSPECTION_REPORT_SHA"] == ACTUAL_BINDING["inspection_report"]["sha256"]
         and values["INSPECTION_SCHEMA"] == result["schema"]
         and values["INSPECTION_OBJECTS_FIELD"] == "vm_account_objects"
         and values["INSPECTOR_BLOB"] == by_role["inspection:observer"]["git_blob"],
         "all new bound report/image/observer literals agree with their complete original bytes")
    graph = exact_json(read(link / "report.json"))
    need(graph["schema"] == "heptakernel.vm-stat-account-linked-analysis-graph.v1"
         and graph["status"] == "PASS" and graph["image"] == exact_id(by_role["graph:analysis.elf"])
         and graph["candidate_object_count"] == 99 and graph["unique_exports"] == 111
         and graph["import_record_count"] == 96 and graph["actual_external_CALL_relocations"] == 136
         and graph["retained_prior_objects"] == 97 and graph["replaced_prior_objects"] == 1
         and graph["appended_objects"] == 1 and graph["retained_accounting_objects"] == 2,
         "same actual new99 graph before one original Analyzer")
    for path in (FUTURE_INPUT_PATHS["graph-independent-review"], FUTURE_INPUT_PATHS["graph-root-review"]):
        review = exact_json(saved[path])
        need(review["status"] == "PASS" and review["blocking_findings"] == []
             and review["original_report"] == exact_id(by_role["graph:report.json"])
             and review["image"] == exact_id(by_role["graph:analysis.elf"])
             and review["whole_text"] == graph["text"]
             and review["whole_metadata"] == graph["bound_metadata_sections"]
             and review["candidate_objects"] == 99 and review["unique_exports"] == 111
             and review["typed_import_records"] == 96 and review["external_CALL_relocations"] == 136
             and review["runtime_activation"] is False and review["full_integrated_stack_proved"] is False,
             "real whole-image original reviews; no stack result inferred")
        if path == FUTURE_INPUT_PATHS["graph-independent-review"]:
            need(review["schema"] == values["LINK_REVIEW_SCHEMA"],
                 "same actual independent graph review schema")
    need(result["stdout"] == ACTUAL_BINDING["inspection_stdout"]
         and result["stderr"] == ACTUAL_BINDING["inspection_stderr"],
         "whole original stdout and stderr identities")
    need(result["command"] == {
        "argv": ["/usr/bin/x86_64-linux-gnu-objdump", "-d", "-z", "-w", "-M", "intel",
                 "--insn-width=16", "--section=.text",
                 str((inspection / "inputs/analysis.elf").resolve(strict=True))],
        "environment": {"PATH": "", "LC_ALL": "C"}, "timeout_seconds": 60, "exit_code": 0},
        "original absolute argv/path/environment and60-second record are unmodified")
    return by_role, by_path, paths, bound


def reread_original_inputs(by_role):
    total, roots, names = 0, {}, {}
    for role, item in by_role.items():
        path = item["path"]
        need(identity(read(path)) == exact_id(item)
             and stat.S_IMODE(path.lstat().st_mode) == item["mode"],
             "whole original input remains unchanged: " + role)
        total += item["bytes"]
        root = path
        for part in PurePosixPath(item["name"]).parts:
            root = root.parent
        group = item["group"]
        need(group not in roots or roots[group] == root, "one exact root for each original group")
        roots[group] = root
        names.setdefault(group, set()).add(item["name"])
    need(len(by_role) == 172 and total <= MAX_ARCHIVE_BYTES
         and set(roots) == {"LINK_DIRECTORY", "REVIEW_INPUT_ROOT", "EXACT_RECORDED_INSPECTION_DIRECTORY"},
         "complete bounded original input reread")
    for group, root in roots.items():
        need(ordinary_tree_names(root) == names[group],
             "no added or omitted original input file after any phase")
    input_root = roots["LINK_DIRECTORY"].parent
    need(roots["LINK_DIRECTORY"].name == "link"
         and roots["REVIEW_INPUT_ROOT"] == input_root / "original-inputs"
         and ordinary_tree_names(input_root) ==
             {"link/" + name for name in names["LINK_DIRECTORY"]}
             | {"original-inputs/" + name for name in names["REVIEW_INPUT_ROOT"]},
         "entire restored input task remains exactly the164 declared files")
    inspection = roots["EXACT_RECORDED_INSPECTION_DIRECTORY"]
    need(inspection.name == "inspection" and inspection.parent.name == "run"
         and ordinary_tree_names(inspection.parent.parent) ==
             {"run/inspection/" + name for name in names["EXACT_RECORDED_INSPECTION_DIRECTORY"]},
         "recorded original task path contains exactly the eight inert restored files")
    return total



def checked_input_group_map(by_role):
    graph = sorted((item for item in by_role.values()
                    if item["group"] == "LINK_DIRECTORY"), key=lambda row: row["name"])
    objects = [item for item in graph if item["name"].startswith("objects/")]
    other = [item for item in graph if not item["name"].startswith("objects/")]
    reviews = sorted((item for item in by_role.values()
                      if item["group"] == "REVIEW_INPUT_ROOT"), key=lambda row: row["name"])
    inspection = sorted((item for item in by_role.values()
                         if item["group"] == "EXACT_RECORDED_INSPECTION_DIRECTORY"),
                        key=lambda row: row["name"])
    need(len(objects) == 99 and len(other) == 60 and len(reviews) == 5 and len(inspection) == 8,
         "exact fixed original graph/review/inspection groups")
    groups = {
        "graph-objects-a": objects[:64], "graph-objects-b": objects[64:],
        "graph-other": other, "original-inputs": reviews, "inspection": inspection}
    roles = [item["role"] for items in groups.values() for item in items]
    need(len(roles) == 172 and set(roles) == set(by_role)
         and len(set(roles)) == 172
         and [len(items) for items in groups.values()] == [64, 35, 60, 5, 8],
         "five disjoint complete original input groups, each below96")
    return groups


def archive_input_group(label, items, run):
    need(1 <= len(items) <= MAX_ARCHIVE_FILES, "unchanged96 member group cap")
    rows = {}
    paths = {}
    for item in items:
        name = checked_name(item["name"])
        need(name not in rows, "unique logical original member name")
        rows[name] = {**exact_id(item), "mode": item["mode"]}
        paths[name] = item["path"]
    need(sum(row["bytes"] for row in rows.values()) <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB group raw bound")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target:
        for name, row in sorted(rows.items()):
            raw = read(paths[name])
            need(identity(raw) == exact_id(row)
                 and stat.S_IMODE(paths[name].lstat().st_mode) == row["mode"],
                 "complete unchanged original input before packing")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), row["mode"], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            target.addfile(info, io.BytesIO(raw))
    packed = gzip.compress(buffer.getvalue(), mtime=0)
    need(len(packed) <= MAX_MEMBER_BYTES, "unchanged64MiB compressed member cap")
    recovered = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as source:
        for member in source.getmembers():
            need(member.isfile() and member.name in rows and member.name not in recovered,
                 "exact complete regular original input members")
            handle = source.extractfile(member)
            need(handle is not None, "original input stream")
            raw = handle.read(MAX_MEMBER_BYTES + 1)
            need(raw == read(paths[member.name]), "whole original grouped raw byte readback")
            recovered[member.name] = {**identity(raw), "mode": member.mode}
    need(recovered == rows, "all grouped original names, bytes and modes")
    directory = run / "groups" / label
    save(directory / "evidence.tar.gz", packed)
    manifest = {
        "schema": "heptakernel.vm-stat-account-thirteen-stack-original-input-group.v1",
        "group": label, "archive": identity(packed), "members": rows,
        "original_input_roles": {item["name"]: item["role"] for item in items},
        "original_absolute_paths": {item["name"]: str(item["path"]) for item in items},
        "all_original_members_whole_byte_readback": True,
        "original_payload_and_modes_unchanged": True,
        "new_transport_is_not_an_original_historical_archive": True}
    manifest_raw = serialized(manifest)
    save(directory / "archive-manifest.json", manifest_raw)
    need(read(directory / "evidence.tar.gz") == packed
         and read(directory / "archive-manifest.json") == manifest_raw,
         "complete new transport readback")
    return {
        "groups/" + label + "/evidence.tar.gz": {**identity(packed), "mode": 0o600},
        "groups/" + label + "/archive-manifest.json": {**identity(manifest_raw), "mode": 0o600}}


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



def load_workflow_extra_context(saved, temporary, input_root, output, by_role, paths):
    config = exact_json(saved[RESTORATION_CATALOG])
    need(config["actual_binding"] == ACTUAL_BINDING
         and config["restoration_binding"] == RESTORATION_BINDING
         and config["source_review_binding"] == SOURCE_REVIEW_BINDING,
         "same preparation contract and all three actual gates")
    need(temporary.as_posix() == config["runtime_paths"]["RUNNER_TEMP"] == "/__w/_temp",
         "same original absolute Linux runner root")
    restoration = temporary / config["runtime_paths"]["restoration_basename"]
    setup = temporary / config["runtime_paths"]["current_setup_basename"]
    need(restoration.is_dir() and setup.is_dir()
         and all(not root.is_symlink() and root.resolve(strict=True) == root for root in (restoration, setup))
         and len({restoration, setup, input_root, output, paths["inspection"].parent.parent}) == 5,
         "five distinct complete workflow data roots")
    data_files, setup_files = inventory(restoration), inventory(setup)
    expected_preparation_names = {
        "run/live-artifact-api.json", "run/download-descriptor.json", "run/current-dpkg-status.txt",
        "run/original/parent-report.json", "run/original/inspection-report.json",
        "run/original/environment-observation.json", "run/original/archive-manifest.json",
        "run/original-archive-readback.json", "run/original-zip-readback.json",
        "run/original-graph-readback.json", "run/restored-inputs.json",
        "run/source-readback.json", "run/report.json", "original.zip"}
    need(set(data_files) == expected_preparation_names and len(data_files) == 14
         and set(setup_files) == set(config["original_setup_names"]) and len(setup_files) == 7
         and all(row["mode"] == 0o600 for row in [*data_files.values(), *setup_files.values()]),
         "complete14 preparation files and seven current setup originals")
    raw = read(restoration / "run/report.json")
    prepared = exact_json(raw)
    need(prepared["schema"] == "heptakernel.vm-stat-account-thirteen-stack-original-input-restoration.v1"
         and prepared["status"] == "COMPLETE_ORIGINAL172_INPUT_RESTORATION_NO_ANALYZER"
         and prepared["source_commit"] == os.environ["GITHUB_SHA"]
         and prepared["source_ref"] == os.environ["GITHUB_REF"]
         and prepared["restorer_source"] == identity(saved[RESTORER])
         and prepared["collector_source"] == identity(saved[OWN_PATH])
         and prepared["workflow_source"] == identity(saved[WORKFLOW])
         and prepared["contract"] == identity(saved[RESTORATION_CATALOG])
         and prepared["actual_binding"] == ACTUAL_BINDING,
         "actual complete preparation from these exact current sources")
    need(prepared["original_custody"] == RESTORATION_BINDING["original_inspection_custody"]["identity"]
         and prepared["source_reviews"] == {name: row["identity"] for name, row in SOURCE_REVIEW_BINDING.items()}
         and prepared["source_count"] == len(saved) == 28,
         "whole source and custody prerequisites")
    source_rows = {name: {**identity(value), "mode": stat.S_IMODE(safe_path(ROOT, name).lstat().st_mode)}
                   for name, value in saved.items()}
    need(prepared["sources"] == source_rows, "whole source bytes and modes equal preparation")
    need(prepared["original_ZIP"] == config["original_inspector"]["ZIP"]
         and exact_id(data_files["original.zip"]) == prepared["original_ZIP"]
         and prepared["original_archive"] == config["original_inspector"]["archive"]
         and prepared["original_manifest"] == config["original_inspector"]["manifest"]
         and prepared["actual_regular_ZIP_member_count"] == len(config["original_inspector"]["ZIP_inventory"]),
         "same complete qualified original ZIP and archive")
    for field in ("all_actual_regular_ZIP_CRCs_checked",
                  "all_original56_tar_members_and_modes_checked",
                  "all_original_ZIP_raw_copies_equal_tar_bytes", "all_original_report_bytes_preserved",
                  "original_ZIP_preserves_all56_audit_originals_and_the_original_gzip_and_manifest"):
        need(prepared[field] is True, "full original archive preparation: " + field)
    need(prepared["separate_original_gzip_or_full56_raw_duplicate_tree_written"] is False,
         "no uncounted full original archive duplicate")
    for field in ("new_project_module_imports", "new_Inspector_calls", "new_objdump_calls",
                  "new_Analyzer_calls", "new_compiler_calls", "new_linker_calls",
                  "new_HIA_model_or_fixture_calls", "new_native_subject_calls"):
        need(type(prepared[field]) is int and prepared[field] == 0, "data-only preparation: " + field)
    need(prepared["runtime_activation"] is False and prepared["actual_new_Analyzer_result"] is None
         and prepared["original_172_file_count"] == 172 and prepared["original_172_payload_bytes"] == RESTORATION_BINDING["read_only_input_payload"]
         and prepared["original_inspection_directory"] == str(paths["inspection"]),
         "data restoration is not an Analyzer result")
    restored_raw = read(restoration / "run/restored-inputs.json")
    restored = exact_json(restored_raw)
    expected_rows = {role: {key: (str(value) if key == "path" else value)
                           for key, value in row.items()} for role, row in by_role.items()}
    need(identity(restored_raw) == prepared["original_172_complete_readback"]
         and restored["schema"] == "heptakernel.vm-stat-account-thirteen-stack-restored172-inputs.v1"
         and restored["status"] == "COMPLETE_ORIGINAL_INPUT_BYTES_AND_MODES_READ_BACK"
         and restored["input_count"] == 172 and restored["input_payload_bytes"] == RESTORATION_BINDING["read_only_input_payload"]
         and restored["inputs"] == expected_rows
         and restored["original_inspection_directory"] == str(paths["inspection"])
         and restored["old_absolute_path_check_changed"] is False
         and restored["original_Analyzer_calls"] == 0,
         "complete172 actual restored byte/mode/path rows")
    need(prepared["artifacts_excluding_report"] ==
         {name[len("run/"):]: row for name, row in data_files.items()
          if name.startswith("run/") and name != "run/report.json"},
         "all twelve pre-report restoration records")
    source_readback_raw = read(restoration / "run/source-readback.json")
    source_readback = exact_json(source_readback_raw)
    need(identity(source_readback_raw) == prepared["source_readback"]
         and source_readback["sources"] == source_rows and source_readback["complete_source_count"] == 28
         and source_readback["source_commit"] == os.environ["GITHUB_SHA"]
         and source_readback["complete_source_bytes_unchanged"] is True,
         "whole source-readback record")
    need(prepared["current_setup_files"] == setup_files
         and read(setup / "step.exit") == b"0\n" and read(setup / "update.argv.txt") == b"apt-get update\n",
         "all current setup original bytes and actual success status")
    expected_install = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(read(setup / "install.argv.txt") == ("\n".join(expected_install) + "\n").encode("ascii"),
         "unchanged fixed package versions and installation argv")
    package_raw = read(restoration / "run/current-dpkg-status.txt")
    need(identity(package_raw) == prepared["current_package_status"]
         and package_inventory(package_raw) == prepared["current_installed_packages"],
         "complete actual current package status")
    for key, name in {"parent": "parent-report.json", "child": "inspection-report.json",
                      "environment": "environment-observation.json", "manifest": "archive-manifest.json"}.items():
        need(identity(read(restoration / "run/original" / name)) == config["original_inspector"][key],
             "complete retained original report: " + key)
    zip_checked = exact_json(read(restoration / "run/original-zip-readback.json"))
    archive_checked = exact_json(read(restoration / "run/original-archive-readback.json"))
    need(zip_checked["whole_zip"] == config["original_inspector"]["ZIP"]
         and zip_checked["all_regular_ZIP_CRCs_checked"] is True
         and zip_checked["complete_original_regular_ZIP_member_count"] == len(config["original_inspector"]["ZIP_inventory"])
         and zip_checked["all56_original_raw_copies_equal_tar_bytes"] is True
         and archive_checked["regular_members"] == 56
         and archive_checked["archive"] == config["original_inspector"]["archive"]
         and archive_checked["complete_gzip_CRC_ISIZE"] is True
         and archive_checked["complete_USTAR_trailer_checked"] is True,
         "all original ZIP/archive checks precede this Analyzer attempt")
    return {"sources": source_rows, "roots": {"restoration": restoration, "setup": setup},
            "expected_roots": {"restoration": data_files, "setup": setup_files},
            "restoration_report_raw": raw, "restored_input_rows_raw": restored_raw,
            "contract": config}


def inspect_physical_task(output, by_role):
    """Charge original data, ZIP/setup/checkout, and every new physical copy."""
    need(type(WORKFLOW_EXTRA_CONTEXT) is dict, "complete external workflow context required")
    original_payload = reread_original_inputs(by_role)
    physical, output_payload = {}, 0
    need(output.is_dir() and not output.is_symlink(), "ordinary fresh task output")
    for path in sorted(output.rglob("*")):
        info = path.lstat()
        need(not path.is_symlink() and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "only ordinary complete physical task files")
        if stat.S_ISDIR(info.st_mode):
            continue
        name = checked_name(path.relative_to(output).as_posix())
        raw = read(path)
        output_payload += len(raw)
        physical[name] = {**identity(raw), "mode": stat.S_IMODE(info.st_mode)}
    checkout_payload = 0
    for name, row in WORKFLOW_EXTRA_CONTEXT["sources"].items():
        path = safe_path(ROOT, name)
        raw = read(path)
        need(identity(raw) == exact_id(row) and stat.S_IMODE(path.lstat().st_mode) == row["mode"],
             "whole physical checkout source remains exact")
        checkout_payload += len(raw)
    external_payload, external_count = 0, 0
    for name, root in WORKFLOW_EXTRA_CONTEXT["roots"].items():
        rows = inventory(root)
        need(rows == WORKFLOW_EXTRA_CONTEXT["expected_roots"][name],
             "whole preparation ZIP/receipts/setup originals remain unchanged")
        external_payload += sum(row["bytes"] for row in rows.values())
        external_count += len(rows)
    total = original_payload + output_payload + checkout_payload + external_payload
    need(total <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB includes172 original inputs, ZIP/setup, checkout and all output copies")
    return physical, {
        "original_input_files": 172, "original_input_payload_bytes": original_payload,
        "additional_task_file_count": len(physical), "additional_task_payload_bytes": output_payload,
        "complete_source_checkout_files": len(WORKFLOW_EXTRA_CONTEXT["sources"]),
        "complete_source_checkout_bytes": checkout_payload,
        "external_preparation_and_setup_files": external_count,
        "external_preparation_and_setup_bytes": external_payload,
        "complete_physical_file_count": 172 + len(physical) + len(WORKFLOW_EXTRA_CONTEXT["sources"]) + external_count,
        "complete_charged_payload_bytes": total, "global_cap_bytes": MAX_ARCHIVE_BYTES,
        "unused_bytes": MAX_ARCHIVE_BYTES - total,
        "infrastructure_package_installation_and_Git_internal_storage_are_not_task_payload": True}

def verify_stack_output(run, by_role, by_path, paths, recipe):
    output = run / "stack"
    files = inventory(output)
    need(set(files) == {"decoded-instructions.jsonl", "report.json"}
         and all(row["mode"] == 0o600 for row in files.values()),
         "exact two complete original stack outputs and original modes")
    raw = read(output / "report.json")
    decoded = read(output / "decoded-instructions.jsonl")
    result = exact_json(raw)
    need(result["schema"] == "heptakernel.vm-stat-account-thirteen-component-stack.v1"
         and result["status"] == "PASS"
         and result["all_files_reread"] is True and result["files_reread"] == 173,
         "complete original thirteen-root stack receipt")
    expected_ledger = {path: {"path": path, **exact_id(item)} for path, item in by_path.items()}
    decoded_path = str((output / "decoded-instructions.jsonl").resolve(strict=True))
    expected_ledger[decoded_path] = {"path": decoded_path, **identity(decoded)}
    need(len(expected_ledger) == 173
         and result["input_and_saved_output_identities"] == expected_ledger,
         "all172 original inputs and the whole decoded transcript, no omitted ledger row")
    for key in ("compiler_invocations", "linker_invocations", "source_interpreter_entries",
                "subject_entries", "provider_entries", "native_prelink_entries",
                "native_libraries_loaded", "guest_executions", "new_readonly_tool_processes"):
        need(type(result[key]) is int and result[key] == 0, "original no-entry scope: " + key)
    need(result["retained_readonly_objdump_processes"] == 1
         and result["runtime_activation"] is False
         and result["full_linux_acceptance"] == "HOLD"
         and result["whole_boot_stack_qualified"] is False
         and result["whole_syscall_stack_qualified"] is False
         and result["actual_assembly_caller_debt_included"] is False
         and result["fault_entry_stack_included"] is False,
         "original synchronous component-only limitations")
    link = result["independent_link_readback"]
    need(link["status"] == "PASS"
         and link["whole_image"] == exact_id(by_role["graph:analysis.elf"])
         and link["object_count"] == 99 and link["public_exports"] == 111
         and link["import_record_count"] == 96 and link["actual_CALL_relocations"] == 136
         and link["retained_prior_objects"] == 97 and link["replaced_prior_objects"] == 1 and link["appended_objects"] == 1
         and link["retained_accounting_objects"] == 2
         and link["entry_addresses"] == recipe["thirteen_roots"]
         and len(link["bound_object_texts"]) == len(link["original_objects"]) == 99
         and len(link["bound_CALL_relocations"]) == 136
         and link["historical_static_linker_calls"] == 1
         and link["new_static_linker_calls"] == 0,
         "same complete99-object,111-export,96-import,136-CALL binding")
    model = result["original_analyzer"]
    need(model["original_git_blob"] == "21dc285a6edaff200e0207a59ad6c95a097646c6"
         and model["original_source"] ==
             {"path": str(paths["analyzer"]), **exact_id(by_role["analyzer"])}
         and model["helper_source"] ==
             {"path": str(paths["helper"]), **exact_id(by_role["helper"])}
         and model["policy_source"] ==
             {"path": str(paths["policy"]), **exact_id(by_role["policy"])}
         and model["selected_definitions"] == [
             "ProofError", "require", "Instruction", "direct_target",
             "push_pop_register", "immediate", "_frame_access", "Analyzer"]
         and model["selected_constants"] == [
             "ENTER_TAIL", "CONDITIONAL", "ORDINARY", "READ_ONLY",
             "SP_NAMES", "BP_NAMES", "R12_NAMES", "REG64"]
         and model["helper_loaded_from_same_verified_raw_bytes"] is True
         and model["helper_main_invoked"] is False
         and model["helper_decode_function_invoked"] is False
         and model["helper_analysis_AST_compilations"] == model["python_analysis_AST_compilations"] == 1
         and model["selected_AST_unmodified"] is True
         and model["same_verified_source_bytes_parsed"] is True
         and model["instruction_allowlist_changed"] is False
         and model["analyzer_source_changed"] is False,
         "original selected Analyzer and helper bytes/rules, without helper decode or main")
    observation = result["disassembly"]
    need(observation["observation_receipt"] == ACTUAL_BINDING["inspection_report"]
         and observation["historical_readonly_objdump_processes"] == 1
         and observation["new_tool_processes_in_this_analysis"] == 0
         and observation["complete_original_image_text_covered"] is True
         and observation["decoded_transcript"] == expected_ledger[decoded_path],
         "complete original recorded disassembly, no new objdump")
    stack = result["stack"]
    need(stack["requested_entry_count"] == len(stack["roots"]) == 13
         and stack["analyzer_limit"] == 262144
         and stack["linked_external_CALL_operands_bound"] == 136
         and stack["original_instruction_subset_changed"] is False
         and stack["original_stack_merge_rules_changed"] is False
         and stack["recursive_calls"] == stack["unknown_reachable_stack_effects"]
             == stack["inconsistent_stack_merges"] == 0
         and stack["all_99_objects_byte_bound"] is True
         and stack["all_97_retained_original_objects_byte_bound"] is True
         and stack["new_VM_replacement_object_byte_bound"] is True
         and stack["new_transaction_object_byte_bound"] is True
         and stack["both_existing_accounting_objects_byte_bound"] is True
         and stack["old_retired_object_bytes_counted_as_retained"] is False
         and stack["current_first_98_roles_byte_bound"] is True
         and stack["original_parent98_not_relinked"] is True
         and stack["original_analyze_roots_function_unchanged"] is True
         and stack["old_image_addresses_or_source_stack_predictions_used"] is False
         and stack["actual_runtime_shadow_stack_config_selected"] is False
         and stack["live_MM_counter_capture_or_publication_qualified"] is False
         and stack["component_stack_analysis_only"] is True
         and stack["all_image_instructions_decoded"] is True
         and stack["assembly_caller_included"] is False
         and stack["interrupt_nesting_included"] is False
         and stack["whole_runtime_stack_qualified"] is False,
         "complete thirteen-root analysis with the original algorithm and limits")
    need(stack["historical_report_literal_corrections"] == {
        "linked_external_CALL_operands_bound": {"from": 130, "to": 136},
        "all_96_objects_byte_bound": {"removed": True, "replacement": "all_99_objects_byte_bound"}},
         "only the two disclosed original reporting literals were corrected")
    need(link["original_graph_files_reread"] == 159
         and link["original_e8f_compiler_receipts"] == recipe["literal_values"]["NEW_COMPILER_REPORT_IDS"]
         and link["independent_object_reviews"] == recipe["literal_values"]["NEW_OBJECT_REVIEW_IDS"]
         and link["independent_link_review"] == exact_id(by_role["graph-independent-review"]),
         "same two original compiler packets, object reviews and full actual graph")
    roots = {}
    for item in stack["roots"]:
        name = item["export"]
        need(name in recipe["thirteen_roots"] and name not in roots
             and item["entry_address"] == recipe["thirteen_roots"][name],
             "exact original thirteen new99 entry addresses")
        bound = item["component_bound_bytes"]
        need(type(bound) is int and bound >= 0
             and item["incoming_call_return_address_bytes"] == 8
             and item["incoming_call_inclusive_bytes"] == bound + 8
             and item["required_standalone_capacity_bytes"] == 3 * (bound + 8) + 4096
             and item["minimum_capacity_multiple"] == 3
             and item["additional_reserve_bytes"] == 4096
             and item["actual_external_caller_debt_included"] is False
             and item["exceptions_and_interrupts_included"] is False,
             "unchanged original per-root bound formula; no numerical result prediction")
        required = item["required_standalone_capacity_bytes"]
        need(item["capacities"] == [
            {"name": kind, "bytes": capacity,
             "component_only_policy_fits": required <= capacity,
             "component_only_margin_bytes": capacity - required, "full_runtime_qualified": False}
            for kind, capacity in (("boot", 65536), ("syscall", 262144))],
            "same65536 boot and262144 syscall comparisons, including honest negative margins")
        roots[name] = {key: item[key] for key in (
            "export", "incoming_call_inclusive_bytes", "required_standalone_capacity_bytes")}
    need(set(roots) == set(recipe["thirteen_roots"]) == set(ROOTS), "no missing requested root")
    acceptance = [{
        "export": item["export"], "incoming": item["incoming_call_inclusive_bytes"],
        "required": item["required_standalone_capacity_bytes"], "boot_bytes": 65536,
        "margin": 65536 - item["required_standalone_capacity_bytes"],
        "fits": item["required_standalone_capacity_bytes"] <= 65536}
        for item in stack["roots"]]
    need(result["thirteen_root_boot_policy_acceptance"] == acceptance
         and len(acceptance) == 13 and all(row["fits"] for row in acceptance),
         "every actual new99 root passes3*incoming+4096<=65536, without relaxing one root")
    summary = exact_json(read(run / "invocations/stack.stdout"))
    need(summary == {"status": "PASS", "report": identity(raw), "subject_entries": 0,
                     "compiler_invocations": 0, "linker_invocations": 0, "new_tool_processes": 0,
                     "roots": [roots[item["export"]] for item in stack["roots"]]}
         and read(run / "invocations/stack.stderr") == b"",
         "whole original child summary and empty stderr match its complete raw receipt")
    need(read(output / "report.json") == raw and inventory(output) == files,
         "all complete original stack output bytes finally unchanged")
    reread_original_inputs(by_role)
    return raw, files, {"actual_original_stack_children": 1,
                        "actual_original_Analyzer_invocations": 1,
                        "original_stack_report": identity(raw),
                        "original_decoded_transcript": identity(decoded),
                        "original_input_and_decoded_ledger_rows": 173,
                        "original_component_roots": stack["roots"],
                        "thirteen_root_boot_policy_acceptance": acceptance,
                        "whole_original_inputs_and_outputs_reread": True,
                        "boot_budget_bytes": 65536, "syscall_budget_bytes": 262144,
                        "Analyzer_limit": 262144,
                        "full_runtime_stack_qualified": False}



def final_source_readback(saved, run):
    for name, raw in saved.items():
        need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
             "all fixed source and custody originals and inert copies finally unchanged")


def main():
    global WORKFLOW_EXTRA_CONTEXT
    # No input read, output, helper loading or project process before these gates.
    need(type(ACTUAL_BINDING) is dict and type(RESTORATION_BINDING) is dict
         and type(SOURCE_REVIEW_BINDING) is dict and type(CATALOG_ID) is dict,
         "PENDING: complete original inspection bytes and reviewed exact bound source")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:3] == (3, 13, 5), "same explicit original inspector Python version")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "exact development branch and push event")
    need(TRANSPORT_MODE == "whole-original-stack-data-log-and-artifact-v1",
         "fixed complete-original transport, without truncating disassembly")
    saved, recipe = source_inputs()
    temporary = Path(os.environ["RUNNER_TEMP"])
    need(temporary.is_absolute() and temporary.is_dir() and not temporary.is_symlink()
         and temporary.resolve(strict=True) == temporary, "canonical runner temporary root")
    input_root, output = args.input_root.absolute(), args.output.absolute()
    need(input_root == temporary / INPUT_DIRECTORY_NAME
         and input_root.is_dir() and not input_root.is_symlink()
         and input_root.resolve(strict=True) == input_root,
         "exact separately restored original-input root")
    need(output == temporary / OUTPUT_DIRECTORY_NAME
         and not output.exists() and not output.is_symlink()
         and not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output)
         and not output.is_relative_to(input_root) and not input_root.is_relative_to(output),
         "fresh output separate from all exact original inputs and checkout")
    by_role, by_path, paths, bound = read_original_input_layout(input_root, recipe, saved)
    need(paths["inspection"].is_relative_to(temporary)
         and not output.is_relative_to(paths["inspection"])
         and not paths["inspection"].is_relative_to(output)
         and not paths["inspection"].is_relative_to(ROOT)
         and not ROOT.is_relative_to(paths["inspection"]),
         "the recorded original absolute inspection path is a separate inert task tree")
    input_groups = checked_input_group_map(by_role)
    WORKFLOW_EXTRA_CONTEXT = load_workflow_extra_context(saved, temporary, input_root, output, by_role, paths)
    output.mkdir(mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    receipt = run / "report.json"
    report = {
        "schema": CI_SCHEMA, "status": "STARTED", "transport_mode": TRANSPORT_MODE,
        "repository": os.environ["GITHUB_REPOSITORY"], "source_commit": os.environ["GITHUB_SHA"],
        "source_ref": os.environ["GITHUB_REF"], "python_version": sys.version,
        "inputs": {name: identity(raw) for name, raw in sorted(saved.items())},
        "source_input_count": len(saved), "phases": {},
        "planned_original_stack_children": 1, "actual_original_stack_children": None,
        "planned_original_Analyzer_invocations": 1, "actual_original_Analyzer_invocations": None,
        "actual_binding": ACTUAL_BINDING, "restoration_binding": RESTORATION_BINDING,
        "source_review_binding": SOURCE_REVIEW_BINDING,
        "input_recipe": identity(saved[RECIPE]),
        "complete_preparation_report": identity(WORKFLOW_EXTRA_CONTEXT["restoration_report_raw"]),
        "whole_workflow_ZIP_setup_checkout_and_output_payloads_charged": True,
        "original_input_roles": {
            role: {key: value for key, value in item.items() if key != "path"}
            | {"path": str(item["path"])} for role, item in sorted(by_role.items())},
        "original_input_file_count": 172, "whole_original_inputs_and_outputs_reread": False,
        "original_stack_report": None, "original_decoded_transcript": None,
        "historical_readonly_objdump_processes": 1, "new_readonly_objdump_processes": 0,
        "new_Inspector_invocations": 0, "compiler_invocations": 0, "linker_invocations": 0,
        "HIA_model_invocations": 0, "subject_entries": 0, "provider_entries": 0,
        "native_prelink_entries": 0, "guest_entries": 0, "runtime_activation": False,
        "target_image_or_objects_executed": False,
        "original_Analyzer_rules_or_instruction_allowlist_changed": False,
        "original_helper_main_or_decode_called": False,
        "original_report_path_or_stream_bytes_rewritten": False,
        "boot_budget_bytes": 65536, "syscall_budget_bytes": 262144, "Analyzer_limit": 262144,
        "all_thirteen_roots_required_to_pass": True, "requested_roots": ROOTS,
        "actual_external_caller_or_interrupt_nesting_included": False,
        "whole_runtime_stack_qualified": False, "full_linux_acceptance": "HOLD",
        "remote_artifact_custody_complete": False,
        "complete_original_archive_export_upload_and_independent_readback_required": True}
    phase_raw, stack_raw, expected_artifacts = {}, None, None
    group_files, input_receipt_raw = {}, None
    preparation_files = {}
    try:
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        for name, key in (("restoration-report.json", "restoration_report_raw"),
                          ("restored-inputs.json", "restored_input_rows_raw")):
            value = WORKFLOW_EXTRA_CONTEXT[key]
            save(run / "preparation" / name, value)
            preparation_files["preparation/" + name] = {**identity(value), "mode": 0o600}
        unused, initial_budget = inspect_physical_task(output, by_role)
        report["initial_physical_budget"] = initial_budget
        for label, items in input_groups.items():
            group_files.update(archive_input_group(label, items, run))
            inspect_physical_task(output, by_role)
        need(len(group_files) == 10, "five complete original input packets and manifests")
        input_receipt_raw = serialized({
            "schema": "heptakernel.vm-stat-account-thirteen-stack-input-readback.v1",
            "status": "COMPLETE_ORIGINAL_INPUT_READBACK_NO_ANALYZER_YET",
            "input_recipe": identity(saved[RECIPE]),
            "bound_stack_source": identity(bound),
            "original_inspection_report": ACTUAL_BINDING["inspection_report"],
            "original_inspection_directory": str(paths["inspection"]),
            "original_absolute_command_path_gate_unchanged": True,
            "original_input_file_count": 172, "complete_inputs": report["original_input_roles"],
            "original_input_identities_frozen_before_attempt": 172, "unbound_input_roles_at_execution": 0,
            "groups": {label: [item["role"] for item in items] for label, items in input_groups.items()},
            "group_transports": group_files, "all_original_modes_preserved": True,
            "Inspector_or_objdump_rerun": False, "new_Analyzer_invocations": 0})
        save(run / "input-readback.json", input_receipt_raw)
        report["original_input_readback"] = identity(input_receipt_raw)
        unused, before_budget = inspect_physical_task(output, by_role)
        report["before_child_physical_budget"] = before_budget
        final_source_readback(saved, run)
        reread_original_inputs(by_role)
        phase_raw.update(run_phase("stack", run, {"bound-stack-driver": bound}, report, paths))
        stack_raw, stack_files, checked = verify_stack_output(run, by_role, by_path, paths, recipe)
        report.update(checked)
        need(set(report["phases"]) == {"stack"}
             and report["phases"]["stack"]["spawn_attempts"] == 1
             and report["phases"]["stack"]["process_starts"] == 1
             and report["phases"]["stack"]["command"]["exit_code"] == 0,
             "one exact original stack child, no retry or additional project process")
        expected_artifacts = {
            "inputs/" + name: {**identity(raw), "mode": 0o600} for name, raw in saved.items()}
        expected_artifacts.update(group_files)
        expected_artifacts.update(preparation_files)
        expected_artifacts["input-readback.json"] = {**identity(input_receipt_raw), "mode": 0o600}
        expected_artifacts.update({"stack/" + name: row for name, row in stack_files.items()})
        expected_artifacts.update({
            "invocations/" + name: {**identity(raw), "mode": 0o600} for name, raw in phase_raw.items()})
        need(len(expected_artifacts) == len(saved) + 19
             and len(expected_artifacts) + 1 <= MAX_ARCHIVE_FILES
             and inventory(run) == expected_artifacts,
             "complete bounded original inputs/outputs/streams and parent packet inventory")
        final_source_readback(saved, run)
        reread_original_inputs(by_role)
        unused, before_receipt_budget = inspect_physical_task(output, by_role)
        report.update(status="PASS", before_receipt_physical_budget=before_receipt_budget,
                      artifacts_excluding_ci_report=expected_artifacts,
                      complete_original_decoded_transcript_preserved=True,
                      complete_original_objdump_stdout_preserved=True,
                      original_stack_regular_files=2, original_input_group_count=5,
                      original_input_member_count=172,
                      original_synchronous_component_only_scope_preserved=True)
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified stack parent PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup)
        phase = report["phases"].get("stack")
        if phase is not None:
            report["actual_original_stack_children"] = phase["process_starts"]
        report["retained_original_receipts"] = {}
        path = run / "stack/report.json"
        try:
            if path.exists():
                report["retained_original_receipts"]["original_stack_report"] = identity(read(path))
        except BaseException as secondary:
            report["retained_original_receipts"]["read_error"] = {
                "type": type(secondary).__name__, "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = inventory(run)
        except BaseException as secondary:
            report["partial_inventory_error"] = {"type": type(secondary).__name__,
                                                "message": str(secondary)}
    try:
        baseline = inventory(run)
        if report["status"] == "PASS":
            need(expected_artifacts is not None and baseline == expected_artifacts,
                 "same verified raw baseline before parent receipt")
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        complete = {**baseline, "report.json": {**identity(receipt_raw), "mode": 0o600}}
        need(inventory(run) == complete, "all complete original parent packet files and modes")
        if report["status"] == "PASS":
            need(len(complete) == len(saved) + 20, "exact successful outer packet file count")
        inspect_physical_task(output, by_role)
        packed, manifest, manifest_raw = archive(run, output)
        need(manifest["members"] == complete and inventory(run) == complete,
             "all original parent and nested group members preserve verified whole bytes")
        expected_physical = {"run/" + name: row for name, row in complete.items()}
        expected_physical["evidence.tar.gz"] = {**identity(packed), "mode": 0o600}
        expected_physical["archive-manifest.json"] = {**identity(manifest_raw), "mode": 0o600}
        physical, physical_budget = inspect_physical_task(output, by_role)
        need(physical == expected_physical, "no unrecorded physical task file or omitted payload")
        named = [("evidence.tar.gz", packed), ("archive-manifest.json", manifest_raw),
                 ("run/report.json", receipt_raw)]
        path = run / "stack/report.json"
        if path.exists():
            retained = read(path)
            need(identity(retained) == exact_id(complete["stack/report.json"]),
                 "whole retained original stack receipt equals the packet baseline")
            if stack_raw is not None:
                need(retained == stack_raw, "same verified complete original stack receipt")
            named.append(("run/stack/report.json", retained))
        path = run / "input-readback.json"
        if path.exists():
            retained = read(path)
            need(identity(retained) == exact_id(complete["input-readback.json"]),
                 "same complete original input readback receipt")
            if input_receipt_raw is not None:
                need(retained == input_receipt_raw, "whole initial input receipt unchanged")
            named.append(("run/input-readback.json", retained))
        if report["status"] == "PASS":
            need([name for name, raw in named] == [
                "evidence.tar.gz", "archive-manifest.json", "run/report.json",
                "run/stack/report.json", "run/input-readback.json"],
                 "whole original data archive and four complete receipts")
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw and inventory(run) == complete,
             "whole original exported bytes finally reread")
        final_source_readback(saved, run)
        reread_original_inputs(by_role)
        physical, physical_budget = inspect_physical_task(output, by_role)
        need(physical == expected_physical, "final full physical-byte closure")
        print(json.dumps({
            "status": report["status"], "report": identity(receipt_raw),
            "archive": identity(packed), "archive_manifest": identity(manifest_raw),
            "archive_regular_members": len(manifest["members"]),
            "original_input_groups": 5, "original_input_members": 172,
            "physical_task_files": physical_budget["complete_physical_file_count"],
            "complete_physical_payload_budget": physical_budget,
            "actual_original_stack_children": report["actual_original_stack_children"],
            "actual_original_Analyzer_invocations": report["actual_original_Analyzer_invocations"],
            "original_stack_report": report["original_stack_report"],
            "new_objdump_processes": 0, "subject_entries": 0,
            "boot_budget_bytes": 65536, "Analyzer_limit": 262144,
            "complete_full_archive_exported": True,
            "remote_artifact_custody_complete": False,
            "artifact_upload_and_independent_readback_required": True,
            "whole_runtime_stack_qualified": False}, sort_keys=True), flush=True)
        return 0 if report["status"] == "PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified parent receipt after export failure")
        failure = {
            "schema": "heptakernel.vm-stat-account-thirteen-stack-ci-export-failure.v1", "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup, "phases": report["phases"],
            "actual_original_stack_children": report["actual_original_stack_children"],
            "actual_original_Analyzer_invocations": report["actual_original_Analyzer_invocations"],
            "original_stack_report": report["original_stack_report"],
            "original_child_report_and_streams_not_modified_or_removed": True,
            "complete_original_input_and_decoded_bytes_not_truncated": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "full_available_artifact_required": True, "remote_artifact_custody_complete": False,
            "original_log_base64_cap": MAX_LOG_BASE64_CHARS,
            "original_global_payload_cap": MAX_ARCHIVE_BYTES,
            "boot_budget_bytes": 65536, "Analyzer_limit": 262144,
            "new_Inspector_invocations": 0, "new_objdump_processes": 0,
            "compiler_invocations": 0, "linker_invocations": 0,
            "HIA_model_invocations": 0, "subject_entries": 0,
            "runtime_activation": False, "whole_runtime_stack_qualified": False}
        try:
            save(output / "export-failure.json", serialized(failure))
        except BaseException as secondary:
            try:
                error.add_note("failure receipt: " + repr(secondary))
            except BaseException:
                pass
        try:
            print(json.dumps(failure, sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
