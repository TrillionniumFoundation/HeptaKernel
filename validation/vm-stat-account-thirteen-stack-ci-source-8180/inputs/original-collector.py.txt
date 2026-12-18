#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE_ONLY: one original five-root Analyzer after exact input restoration.

Three real whole-byte source/custody bindings retain the original05f gates.
A separately reviewed data restorer downloads the exact original Inspector ZIP,
verifies all58 ZIP records and all56 original tar members, and restores the
same126 original inputs. This collector checks its complete restoration receipt,
whole source bytes, original paths and modes before one isolated original child.
No Inspector, objdump, compiler, linker, HIA interpreter or subject is rerun.

The original63f-derived bound driver, original21dc Analyzer, helper6e9e and
policy69d9 remain unchanged. The original Python3.13.5 child has an empty PATH
and a600-second supervisor. Boot65536, syscall262144, Analyzer262144 and all
original instruction and analysis rules remain unchanged.

The whole128MiB task bound includes the retained original ZIP, all126 restored
inputs, every restoration/setup receipt, the exact36 checkout sources, all new
output files, source copies, nested transports and outer archive. Five bounded
input groups preserve every original byte/mode. Whole decoded-instructions.jsonl,
original stack report, streams and invocation records remain mandatory.
The unchanged24MiB aggregate log gate is planned before FILE markers; an excess
retains original data and fails. No evidence is truncated to satisfy a budget.

This is reviewed-source preparation, not a completed Analyzer result. Root owns
activation. New download, restoration, Analyzer output and stack qualification
are all unobserved until that one actual workflow executes.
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
OWN_PATH = "tools/check_disk_init_combined_outline_stack_ci.py"
WORKFLOW = ".github/workflows/disk-init-combined-outline-stack.yml"
ACTUAL_BINDING = {"inspection_report": {"bytes": 3483, "git_blob": "6d9a5660f7fa5f8983b72b7d48afd978b928d56f", "sha256": "9ec6af9ca4e7f5959c10055a25c51bb0abe91e2477e66aa53e992fccc0ba7cbf"}, "inspection_stdout": {"bytes": 34587758, "git_blob": "f97a03eaec9e0406d03c9e8a254c9adea30b314d", "sha256": "51c2fda3828c91d35a98788d5fc8428df96c7b62b805a4c874f694a9a488aa2d"}, "inspection_stderr": {"bytes": 0, "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}, "inspection_directory": "/__w/_temp/heptakernel-combined-outline-original98-inspector/run/inspection", "bound_stack_source": {"bytes": 55578, "sha256": "ccd115600979c5b6ab3a7d64e4c3f44c471ac0d1f2f111937c13a89d85324535", "git_blob": "675627d92902dfaa5cec6df5d19e99d962eddce7"}}
RESTORATION_BINDING = {"recipe": {"bytes": 54771, "sha256": "13692744c5d9dd8772d098d445623c07ae695f3cf179bb28784b29e21952c69c", "git_blob": "f51872d87b33046ae93a45f1599f858a4329f919"}, "original_inspection_custody": {"path": "validation/combined-outline-original98-inspector-ci-50114185774/root-original-data-custody.json", "identity": {"bytes": 7978, "sha256": "eec0771fb9a7f5841cc71a541f7fdf50bf455f59b63cc416aa4ae6b760335da5", "git_blob": "f1e274ed7bf3996f79d2ee6247865612ba5e6bf5"}, "required_fields": {"schema": "heptakernel.combined-outline-original98-inspector-root-data-custody.v1", "status": "ORIGINAL_DATA_CUSTODY_PASS", "blocking_findings": [], "original_inspection_report": {"bytes": 3483, "git_blob": "6d9a5660f7fa5f8983b72b7d48afd978b928d56f", "sha256": "9ec6af9ca4e7f5959c10055a25c51bb0abe91e2477e66aa53e992fccc0ba7cbf"}, "original_objdump_stdout": {"bytes": 34587758, "git_blob": "f97a03eaec9e0406d03c9e8a254c9adea30b314d", "sha256": "51c2fda3828c91d35a98788d5fc8428df96c7b62b805a4c874f694a9a488aa2d"}, "original_objdump_stderr": {"bytes": 0, "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}, "original_inspection_directory": "/__w/_temp/heptakernel-combined-outline-original98-inspector/run/inspection", "original_ZIP": {"bytes": 14087950, "git_blob": "8fb5b7a4044c719e054ea346d1446f0fee85f732", "sha256": "1e2ea91fcb43b2637dc1ca8b6b89b3d7cf381674f18d64871219bceb84e4cb95"}, "original_archive": {"bytes": 6872813, "git_blob": "4fc603d5518330435c5f726e4fa4e14f8bfd6090", "sha256": "4f90c595dede3014a5e8fd5dcef40d32fc1e5d5aba2e9682667e6a21b2cd4c4c"}, "original_manifest": {"bytes": 15129, "git_blob": "33771d69a1a4ab89ef9fd56ee4c5f0a257d641ff", "sha256": "307fe795bb63567544a845804ef73ede17547cfd173fc0962f183dba60cff10e"}, "all_original56_members_fully_read_and_verified": True, "complete_original_ZIP_bytes_verified": True, "all_original_ZIP_member_CRCs_verified": True, "complete_gzip_CRC_ISIZE_verified": True, "complete_USTAR_trailer_verified": True, "all_original56_raw_ZIP_copies_equal_tar_bytes": True, "all_eight_original_inspection_files": {"inputs/analysis.elf": {"bytes": 2583256, "git_blob": "715476d57d8c4d29ccd985b0c5320c678a0f9e28", "mode": 384, "sha256": "9ffcb0e4cfac5411724bf8b1d44b92915798340550d182a6264526ae7e0850df"}, "inputs/graph-independent-review.json": {"bytes": 269489, "git_blob": "b5dcc9da3a54a48729c11dedd2f9b0c16a2c70ef", "mode": 384, "sha256": "43cfad2f453c0fd59ee4bdc9721912497de8c7c97c5410b73112a048d612db78"}, "inputs/graph-report.json": {"bytes": 399799, "git_blob": "1ddd2018e10e2f8509c95115ab4b9b9d8dcbc467", "mode": 384, "sha256": "799380622ade03e3d472840292cea28df097a4ccb37d63d2317cf30c8826502e"}, "inputs/objdump": {"bytes": 396336, "git_blob": "adf9d6cfa9d6d590a505ed5f842327a0b0a90209", "mode": 384, "sha256": "96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f"}, "inputs/observer.py": {"bytes": 9720, "git_blob": "e60564ecc85b679651eef977012bc692effdbb2f", "mode": 384, "sha256": "a2f79aa9067f4ee9b1a5b8f6617b3911956e3ed8735101211daf710398f7da32"}, "objdump.stderr": {"bytes": 0, "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", "mode": 384, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}, "objdump.stdout": {"bytes": 34587758, "git_blob": "f97a03eaec9e0406d03c9e8a254c9adea30b314d", "mode": 384, "sha256": "51c2fda3828c91d35a98788d5fc8428df96c7b62b805a4c874f694a9a488aa2d"}, "report.json": {"bytes": 3483, "git_blob": "6d9a5660f7fa5f8983b72b7d48afd978b928d56f", "mode": 384, "sha256": "9ec6af9ca4e7f5959c10055a25c51bb0abe91e2477e66aa53e992fccc0ba7cbf"}}}}, "input_root_basename": "heptakernel-combined-outline-original98-stack-inputs", "original_inspection_directory": "/__w/_temp/heptakernel-combined-outline-original98-inspector/run/inspection", "read_only_input_payload": 47577279}
SOURCE_REVIEW_BINDING = {"bound_stack_peer": {"path": "validation/combined-outline-original98-stack-bound-8180/independent-source-review.json", "identity": {"bytes": 12134, "sha256": "0c1ca19aacefae54fdff559276de5f13dcff780c549c4a7623e0296b4ebd070d", "git_blob": "3ec01c59e3008c8a371c907bda1469a2af521736"}, "required_fields": {"schema": "heptakernel.combined-outline-original98-stack-bound-independent-source-review.v1", "status": "STATIC_SOURCE_REVIEW_PASS", "blocking_findings": [], "candidate": {"bytes": 55578, "sha256": "ccd115600979c5b6ab3a7d64e4c3f44c471ac0d1f2f111937c13a89d85324535", "git_blob": "675627d92902dfaa5cec6df5d19e99d962eddce7"}}}, "bound_stack_root": {"path": "validation/combined-outline-original98-stack-bound-8180/root-source-review.json", "identity": {"bytes": 12887, "sha256": "8a125e7e7b00f976e55d038c72852cbde17b91f723f1c78b87b6613469e4323c", "git_blob": "4a307b3ebce1a3e18b426a0772e232b095f01b82"}, "required_fields": {"schema": "heptakernel.combined-outline-original98-stack-bound-root-source-review.v1", "status": "STATIC_SOURCE_REVIEW_PASS", "blocking_findings": [], "candidate": {"bytes": 55578, "sha256": "ccd115600979c5b6ab3a7d64e4c3f44c471ac0d1f2f111937c13a89d85324535", "git_blob": "675627d92902dfaa5cec6df5d19e99d962eddce7"}, "original_inspection_data_custody": {"bytes": 7978, "sha256": "eec0771fb9a7f5841cc71a541f7fdf50bf455f59b63cc416aa4ae6b760335da5", "git_blob": "f1e274ed7bf3996f79d2ee6247865612ba5e6bf5"}}}}
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
PHASE_TIMEOUT_SECONDS = {"stack": 600}
FILE_MARKER = "HEPTAKERNEL_COMBINED_OUTLINE_STACK_FILE_V1"
PART_MARKER = "HEPTAKERNEL_COMBINED_OUTLINE_STACK_PART_V1"
CI_SCHEMA = "heptakernel.combined-outline-original98-stack-ci.v1"
TRANSPORT_MODE = "whole-original-stack-data-log-and-artifact-v1"
RESTORER = "tools/restore_original98_stack_inputs.py"
RESTORATION_CATALOG = "compatibility/combined-outline-original98-stack-restoration-inputs.json"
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


RECIPE = "validation/combined-outline-original98-next-stack-source-8180/input-recipe.json"
BASE_STACK = "tools/check_disk_init_combined_outline_vm_account_component_stack.py.in"
INPUT_DIRECTORY_NAME = "heptakernel-combined-outline-original98-stack-inputs"
OUTPUT_DIRECTORY_NAME = "heptakernel-combined-outline-original98-stack"
BOUND_DOCSTRING = "\"\"\"Analyze five component stack roots in the qualified original98 image.\n\nEleven identity/schema assignments bind the unchanged original graph,\nfour-compiler receipts, image review and complete recorded Inspector output.\nNo compiler, linker, objdump, HIA interpreter, provider, native entry, library\nor guest is called by this driver. The original Analyzer, instruction rules,\npolicy, complete helper bodies and analyze_roots function remain unchanged.\nThe historical all_96_objects_byte_bound field describes the current first96\nroles, including the two outline replacements. No retired bytes are treated\nas retained, and no external caller, exception or interrupt nesting is claimed.\n\"\"\""
FIXED_INPUTS = json.loads(r'''{
  "validation/combined-outline-original98-next-stack-source-8180/input-recipe.json": {
    "bytes": 54771,
    "sha256": "13692744c5d9dd8772d098d445623c07ae695f3cf179bb28784b29e21952c69c",
    "git_blob": "f51872d87b33046ae93a45f1599f858a4329f919"
  },
  "tools/check_disk_init_combined_outline_vm_account_component_stack.py.in": {
    "bytes": 54632,
    "sha256": "772cf4a950f7fbc55ee03a821d41a5c03d200f43591a22db43b7a15a41531759",
    "git_blob": "63f85384b3175342ee32e2003afee36ad24f670e"
  },
  "tools/check_disk_init_combined_outline_inspector_ci.py": {
    "bytes": 74401,
    "sha256": "0e5072180a21cf58e7af453c5d6fd35f474b95c43c7901d027a974f5303f2bad",
    "git_blob": "fc44421ffbff89d0ea6969a2f7c6327bd91584de"
  },
  "validation/combined-outline-original98-stack-ci-source-8180/known-inputs.json": {
    "bytes": 46688,
    "sha256": "d9239441f864d99b5481946adc216e774ece4abc926836f1a2a5f9d02d176573",
    "git_blob": "b3869dc0889551c23426376e890d8518c9591717"
  },
  "validation/combined-outline-original98-stack-ci-source-8180/output-expectation.json": {
    "bytes": 4668,
    "sha256": "4f11d8911ff26301016a3531a3fcfe0473d686836d08192c30d02e8cc000afb1",
    "git_blob": "4abfdee2669d6ccb9352f4c4119dc08d893d1ca3"
  },
  "validation/combined-outline-original98-stack-ci-source-8180/execution-connection.json": {
    "bytes": 15076,
    "sha256": "36925cc07216a2673ad00ec898ced8f77f7474c9c9be8dcae261faecfee75673",
    "git_blob": "a962c8d98f583df756019eb14e6dbab27d4a70cc"
  },
  "validation/combined-outline-original98-inspector-ci-50114185774/api-run.json": {
    "bytes": 14248,
    "sha256": "fadcd3ae7b3a07d400f732a0027b0858cec3d0d6e99cd3a16a9213f383353d30",
    "git_blob": "fd8e62f439b5cb4344d6284402063961e9fa6121"
  },
  "validation/combined-outline-original98-inspector-ci-50114185774/api-jobs.json": {
    "bytes": 3111,
    "sha256": "8c802fb387b64c0e922bc756246c893f6804daccde07d7fe04a03c4a9fb99555",
    "git_blob": "9f13eef3e09ae8735e2df0452f7ce8f1111e8d13"
  },
  "validation/combined-outline-original98-inspector-ci-50114185774/api-artifacts.json": {
    "bytes": 828,
    "sha256": "38be96dd663cea816af878138201deeda416c6475a2c30f69c8d53c18235b0d2",
    "git_blob": "557ddcd754d8d510e220103f1e407849c82cff1a"
  },
  "compatibility/combined-outline-original98-inspector-ci-inputs.json": {
    "bytes": 10989,
    "sha256": "c2add1e4265ca888d035eaad734be2eff57bdd16ceb5999b3e8ece1df9298959",
    "git_blob": "66b9179358ac74df155c05ac8ec877c41b482d31"
  },
  ".github/workflows/disk-init-combined-outline-inspector.yml": {
    "bytes": 8088,
    "sha256": "d23b51248896d9c0febc93698bc31c60e2cd4711fea26ec6a9c166b44a3fa31e",
    "git_blob": "1dd3fb1b7fa31501c1b3c886f5c359b4399fd253"
  },
  "tools/inspect_disk_init_combined_outline_vm_account_text_bound.py.in": {
    "bytes": 9720,
    "sha256": "a2f79aa9067f4ee9b1a5b8f6617b3911956e3ed8735101211daf710398f7da32",
    "git_blob": "e60564ecc85b679651eef977012bc692effdbb2f"
  },
  "validation/combined-outline-original98-link-ci-50078267297/original-environment-observation.json": {
    "bytes": 51078,
    "sha256": "265d69df2e2a4540c7c9764b0d2dda1685db27a2aabdd0a3ecb9b2342f502336",
    "git_blob": "b2f1999e38824d253559531bed14812f898afc27"
  },
  "validation/combined-outline-original98-inspector-bound-8180/actual-binding.json": {
    "bytes": 7717,
    "sha256": "1deac237e57d61706f3ca5de484b0fb0dea3a340760792abfc27f4dc6f334519",
    "git_blob": "52294418e896e90d7d490225d843aa376e68de27"
  },
  "validation/combined-outline-original98-inspector-data-recovery-source-8180/inputs/original-recovery-ed345.py.txt": {
    "bytes": 43125,
    "sha256": "8bdedd7a86a3111bca64e4446f1fefec7a87313ebe0f638c20a08bbdeeaf0071",
    "git_blob": "ed345eda5d45270ac86c3d6843ce36133ed941cd"
  },
  "validation/combined-outline-original98-inspector-data-recovery-source-8180/inputs/original-recovery-a0c701.yml.txt": {
    "bytes": 6099,
    "sha256": "239c513419d6d9c9dd650e242221c2acbdfc4bd163590112dd6eda3ee11db363",
    "git_blob": "a0c701f671dd86f105546198bd9cf1066bdb8a64"
  },
  "validation/combined-outline-original98-inspector-data-recovery-source-8180/source-inputs.json": {
    "bytes": 6173,
    "sha256": "271098fa8a3a3722e563abca208c71017433db62943f03a5f4fbed5b7f9274a4",
    "git_blob": "3826909bcdb433cf19e19544c5b20138a176d326"
  },
  "validation/combined-outline-original98-stack-connected-ci-source-8180/inputs/original-stack-ci-05f.py.txt": {
    "bytes": 67697,
    "sha256": "edeb87f85c57ea39f4fdae03991b287f1660ec73282966ec70833d9fec997ef1",
    "git_blob": "05f3e8d267d669ecf9460b4705141ea19f897d73"
  },
  "validation/combined-outline-original98-stack-connected-ci-source-8180/inputs/original-data-verifier-d4a8.py.txt": {
    "bytes": 72031,
    "sha256": "9cf8946af3a032986ca2f583882e1c2831e88da6e71fe9840182ad9418350e6b",
    "git_blob": "d4a8bd6722a9b7c2e273bafeca414fa32c513034"
  },
  "tools/check_disk_init_combined_outline_vm_account_component_stack_bound.py.in": {
    "bytes": 55578,
    "sha256": "ccd115600979c5b6ab3a7d64e4c3f44c471ac0d1f2f111937c13a89d85324535",
    "git_blob": "675627d92902dfaa5cec6df5d19e99d962eddce7"
  },
  "compatibility/combined-outline-original98-stack-actual-binding.json": {
    "bytes": 10299,
    "sha256": "85dfd2fee29ad1cdc147ef56c46c0ec7b8b1c5a3697b647421725b79b2a8b688",
    "git_blob": "28b6ee3e26a4e7fdb32ca4e3965e5228f67d70c0"
  },
  "validation/combined-outline-original98-stack-bound-8180/original-input-table.json": {
    "bytes": 53826,
    "sha256": "d11586cea3be48fadc9bf55c2993b8016bfb1f63c892437745683e142e17ec4d",
    "git_blob": "b82a0e684cf92b8e758282115d496cd9e3071f8d"
  },
  "validation/combined-outline-original98-link-ci-50078267297/independent-image-review.json": {
    "bytes": 269489,
    "sha256": "43cfad2f453c0fd59ee4bdc9721912497de8c7c97c5410b73112a048d612db78",
    "git_blob": "b5dcc9da3a54a48729c11dedd2f9b0c16a2c70ef"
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
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-a/evidence.tar.gz.b64": {
    "bytes": 449061,
    "sha256": "5f7403a772250af57b8191368025e15411e2e177d3dd7bd9776b5210286d41d7",
    "git_blob": "301881b18aabba25d76e7d40e1bc6309a746398e"
  },
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-b/evidence.tar.gz.b64": {
    "bytes": 212809,
    "sha256": "1fd16123a75e8f82b0aa9d78b17d45901198f0f5487e930ea4266fdbd08b724b",
    "git_blob": "5cd5991820a77ed1a0c0ecdbfc4bf5a31f9b8129"
  },
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-other/evidence.tar.gz.b64": {
    "bytes": 1364073,
    "sha256": "d34b4ea5ce18413c11b49861f41d541291d8139180b2d0a18b60ecf0e295c516",
    "git_blob": "1ede73aae06c3e36fa0ed00799d23f357a89a33f"
  },
  "compatibility/combined-outline-original98-stack-restoration-inputs.json": {
    "bytes": 27434,
    "sha256": "22817c837802e54588808baf4ca13c720d2f5a2122ff33a50cc1ad5688853eb4",
    "git_blob": "d1df13da2fe1d640208764c62c11e4a2af45f7a8"
  },
  "tools/restore_original98_stack_inputs.py": {
    "bytes": 73141,
    "sha256": "a04a030961c3aa0cd45f69792b371017308aa78bb6fc39f52ac96e8218dae5dc",
    "git_blob": "493c2595b10d5cbbe6ffd53d3e6c9d0f127ecfa8"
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
    manifest = {"schema": "heptakernel.combined-outline-original98-stack-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw



def run_phase(phase, run, saved, report, paths):
    need(phase == "stack", "only the one original five-root stack analysis phase")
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
    start_raw = serialized({"schema": "heptakernel.original98-stack-invocation-start.v1",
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
        result = {"schema": "heptakernel.original98-stack-invocation-result.v1",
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


def source_inputs():
    # These three None gates precede all project/source/evidence byte reads.
    need(type(ACTUAL_BINDING) is dict and type(RESTORATION_BINDING) is dict
         and type(SOURCE_REVIEW_BINDING) is dict,
         "PENDING: complete original Inspector data, bound source and source reviews")
    need(set(ACTUAL_BINDING) == {"inspection_report", "inspection_stdout",
         "inspection_stderr", "inspection_directory", "bound_stack_source"},
         "only the four pending-role identities and original absolute directory")
    for key in ("inspection_report", "inspection_stdout", "inspection_stderr", "bound_stack_source"):
        item = ACTUAL_BINDING[key]
        need(type(item) is dict and set(item) == {"bytes", "sha256", "git_blob"},
             "fixed complete pending identity: " + key)
        exact_id(item)
    need(ACTUAL_BINDING["inspection_report"]["bytes"] > 0
         and ACTUAL_BINDING["inspection_stdout"]["bytes"] > 0
         and ACTUAL_BINDING["inspection_stderr"] == identity(b"")
         and ACTUAL_BINDING["bound_stack_source"]["bytes"] > 0,
         "all three original files and future bound source have real complete identities")
    need(set(RESTORATION_BINDING) == {"recipe", "original_inspection_custody",
         "input_root_basename", "original_inspection_directory", "read_only_input_payload"},
         "fixed preparation contract fields")
    need(RESTORATION_BINDING["recipe"] == FIXED_INPUTS[RECIPE]
         and RESTORATION_BINDING["input_root_basename"] == INPUT_DIRECTORY_NAME
         and RESTORATION_BINDING["original_inspection_directory"] == ACTUAL_BINDING["inspection_directory"],
         "unchanged126 role recipe and actual original absolute directory")
    need(set(SOURCE_REVIEW_BINDING) == {"bound_stack_peer", "bound_stack_root"},
         "two real whole-byte source reviews of the future bound stack source")
    saved = {}
    for path, expected in FIXED_INPUTS.items():
        saved[path] = frozen_row(read(safe_path(ROOT, path)), expected, path)
    for label, descriptor in [
            *SOURCE_REVIEW_BINDING.items(),
            ("original_inspection_custody", RESTORATION_BINDING["original_inspection_custody"])]:
        need(type(descriptor) is dict and set(descriptor) == {
             "path", "identity", "required_fields"}, "whole fixed review/custody descriptor")
        path = checked_name(descriptor["path"])
        need(path not in saved, "review/custody source role is unique")
        raw = frozen_row(read(safe_path(ROOT, path)), descriptor["identity"], label)
        value = exact_json(raw)
        exact_required_fields(value, descriptor["required_fields"], label)
        if label in SOURCE_REVIEW_BINDING:
            need(value["status"] == "STATIC_SOURCE_REVIEW_PASS"
                 and value["blocking_findings"] == []
                 and descriptor["required_fields"].get("candidate")
                     == ACTUAL_BINDING["bound_stack_source"],
                 "real static source reviews bind this complete future source")
        else:
            need(descriptor["required_fields"].get("original_inspection_report")
                     == ACTUAL_BINDING["inspection_report"],
                 "original raw inspection custody binds the exact complete receipt")
        saved[path] = raw
    own = read(safe_path(ROOT, OWN_PATH))
    workflow = read(safe_path(ROOT, WORKFLOW))
    need(identity(own)["git_blob"] == os.environ.get("EXPECTED_ENTRY_GIT_BLOB")
         and identity(workflow)["git_blob"] == os.environ.get("EXPECTED_WORKFLOW_GIT_BLOB"),
         "exact clean HEAD wrapper and workflow raw bytes")
    saved[OWN_PATH], saved[WORKFLOW] = own, workflow
    need(len(saved) == len(FIXED_INPUTS) + 5 and len(saved) <= MAX_ARCHIVE_FILES,
         "fixed source closure, three reviews/custody, own and workflow")
    recipe = exact_json(saved[RECIPE])
    need(recipe["schema"] == "heptakernel.combined-outline-original98-original-Analyzer-next-stage-input-plan.v1"
         and recipe["planned_distinct_input_file_count"] == 126
         and recipe["known_input_file_count"] == 122
         and recipe["known_input_payload_bytes"] == 12930460
         and recipe["future_unknown_file_count"] == 4
         and recipe["original_source_unmodified"] is True
         and recipe["apply_binding_now"] is False,
         "exact historical pending recipe; no implicit qualification")
    policy = recipe["unchanged_policy"]
    need(policy["boot_capacity_bytes"] == 65536
         and policy["syscall_capacity_bytes"] == policy["Analyzer_limit"] == 262144
         and policy["minimum_capacity_multiple"] == 3
         and policy["additional_reserve_bytes"] == 4096
         and policy["incoming_return_address_bytes"] == 8,
         "unchanged original component budgets and formula")
    return saved, recipe


def verify_literal_bound_source(baseline, bound, recipe):
    expected = baseline.decode("utf-8")
    need(identity(baseline) == recipe["original_stack_source"],
         "same complete original63f source")
    values = dict(recipe["observed_prerequisite_values_for_future_literal_binding"])
    need(values["INSPECTION_REPORT_SHA"] is None and len(values) == 11,
         "only the actual original inspection hash was pending")
    values["INSPECTION_REPORT_SHA"] = ACTUAL_BINDING["inspection_report"]["sha256"]
    pending = recipe["original_11_pending_assignment_lines"]
    need(len(pending) == 11, "all original pending lines")
    for old in pending:
        name = old.split(" = ", 1)[0]
        value = values[name]
        need(value is not None and expected.count(old + "\n") == 1,
             "one complete pending assignment for " + name)
        if type(value) is str:
            literal = repr(value)
        else:
            need(type(value) is dict, "original identity dictionary assignment")
            literal = json.dumps(value, sort_keys=True, separators=(",", ":"))
        expected = expected.replace(old + "\n", name + " = " + literal + "\n", 1)
    marker = '"""'
    start = expected.index(marker)
    end = expected.index(marker, start + len(marker)) + len(marker)
    expected = expected[:start] + BOUND_DOCSTRING + expected[end:]
    need(bound == expected.encode("utf-8"),
         "complete source is exactly eleven literal bindings and one accurate docstring")
    need(bound.split(b"\ndef need(", 1)[1] == baseline.split(b"\ndef need(", 1)[1],
         "all twelve original functions and module tail remain complete unchanged bytes")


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
    overrides = {
        "inspection:objdump.stdout": ACTUAL_BINDING["inspection_stdout"],
        "inspection:objdump.stderr": ACTUAL_BINDING["inspection_stderr"],
        "inspection:report.json": ACTUAL_BINDING["inspection_report"],
        "future-bound-original-stack-driver": ACTUAL_BINDING["bound_stack_source"]}
    by_role, by_path, relative_sets, total = {}, {}, {name: set() for name in roots}, 0
    rows = recipe["required_input_roles"]
    need(len(rows) == 126, "complete original role list")
    for row in rows:
        role, group, name = row["role"], row["relative_to"], checked_name(row["path"])
        need(role not in by_role and group in roots, "unique fixed original input role")
        expected = row["identity"]
        if expected is None:
            need(role in overrides, "only one of the explicit four pending roles")
            expected = overrides[role]
        else:
            need(role not in overrides, "no already-known original identity changes")
        path = safe_path(roots[group], name)
        raw = frozen_row(read(path), expected, role)
        need(stat.S_IMODE(path.lstat().st_mode) == row["mode"] == 0o600,
             "original inert file mode600")
        resolved = str(path.resolve(strict=True))
        need(resolved not in by_path, "all126 original ledger paths are distinct")
        entry = {"role": role, "group": group, "name": name, "path": path,
                 **identity(raw), "mode": 0o600}
        by_role[role] = entry
        by_path[resolved] = entry
        relative_sets[group].add(name)
        total += len(raw)
        need(total <= MAX_ARCHIVE_BYTES, "unchanged128MiB original input bound")
    need(len(by_role) == len(by_path) == 126
         and [len(relative_sets[group]) for group in roots] == [113, 5, 8],
         "exact113 graph,5 review/source/helper,8 original inspection files")
    for group, root in roots.items():
        need(ordinary_tree_names(root) == relative_sets[group],
             "complete exact original data tree: " + group)
    need(ordinary_tree_names(input_root) ==
         {"link/" + name for name in relative_sets["LINK_DIRECTORY"]}
         | {"original-inputs/" + name for name in relative_sets["REVIEW_INPUT_ROOT"]},
         "no unaccounted physical restored-input file")
    expected_total = 12930460 + sum(row["bytes"] for row in overrides.values())
    need(total == expected_total == RESTORATION_BINDING["read_only_input_payload"],
         "known122 bytes plus four actual identities, with no omitted physical input")
    paths = {
        "link": link, "review": review / "independent-image-review.json",
        "helper": review / "original-views-stack-helper.py",
        "analyzer": review / "original-Analyzer.py",
        "policy": review / "original-stack-policy.json",
        "bound_source": review / "original-stack-bound.py",
        "inspection": inspection}
    bound = read(paths["bound_source"])
    verify_literal_bound_source(saved[BASE_STACK], bound, recipe)
    inspection_raw = read(inspection / "report.json")
    result = exact_json(inspection_raw)
    need(result["schema"] == "heptakernel.combined-outline-vm-account-objdump-observation.v1"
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
    need(result["outline_objects"] ==
         recipe["observed_prerequisite_values_for_future_literal_binding"]["OUTLINE_OBJECT_IDS"],
         "same two actual compiled outline objects")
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
    need(len(by_role) == 126 and total <= MAX_ARCHIVE_BYTES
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
         "entire restored input task remains exactly the118 declared files")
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
    need(len(objects) == 98 and len(other) == 15 and len(reviews) == 5 and len(inspection) == 8,
         "exact fixed original graph/review/inspection groups")
    groups = {
        "graph-objects-a": objects[:64], "graph-objects-b": objects[64:],
        "graph-other": other, "original-inputs": reviews, "inspection": inspection}
    roles = [item["role"] for items in groups.values() for item in items]
    need(len(roles) == 126 and set(roles) == set(by_role)
         and len(set(roles)) == 126
         and [len(items) for items in groups.values()] == [64, 34, 15, 5, 8],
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
        "schema": "heptakernel.original98-stack-original-input-group.v1",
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
    need(prepared["schema"] == "heptakernel.original98-stack-original-input-restoration.v1"
         and prepared["status"] == "COMPLETE_ORIGINAL126_INPUT_RESTORATION_NO_ANALYZER"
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
         and prepared["source_count"] == len(saved) == 36,
         "whole source and custody prerequisites")
    source_rows = {name: {**identity(value), "mode": stat.S_IMODE(safe_path(ROOT, name).lstat().st_mode)}
                   for name, value in saved.items()}
    need(prepared["sources"] == source_rows, "whole source bytes and modes equal preparation")
    need(prepared["original_ZIP"] == config["original_inspector"]["ZIP"]
         and exact_id(data_files["original.zip"]) == prepared["original_ZIP"]
         and prepared["original_archive"] == config["original_inspector"]["archive"]
         and prepared["original_manifest"] == config["original_inspector"]["manifest"],
         "same complete qualified original ZIP and archive")
    for field in ("all_original58_regular_ZIP_CRCs_checked",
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
         and prepared["original_126_file_count"] == 126 and prepared["original_126_payload_bytes"] == 47577279
         and prepared["original_inspection_directory"] == str(paths["inspection"]),
         "data restoration is not an Analyzer result")
    restored_raw = read(restoration / "run/restored-inputs.json")
    restored = exact_json(restored_raw)
    expected_rows = {role: {key: (str(value) if key == "path" else value)
                           for key, value in row.items()} for role, row in by_role.items()}
    need(identity(restored_raw) == prepared["original_126_complete_readback"]
         and restored["schema"] == "heptakernel.original98-stack-restored126-inputs.v1"
         and restored["status"] == "COMPLETE_ORIGINAL_INPUT_BYTES_AND_MODES_READ_BACK"
         and restored["input_count"] == 126 and restored["input_payload_bytes"] == 47577279
         and restored["inputs"] == expected_rows
         and restored["original_inspection_directory"] == str(paths["inspection"])
         and restored["old_absolute_path_check_changed"] is False
         and restored["original_Analyzer_calls"] == 0,
         "complete126 actual restored byte/mode/path rows")
    need(prepared["artifacts_excluding_report"] ==
         {name[len("run/"):]: row for name, row in data_files.items()
          if name.startswith("run/") and name != "run/report.json"},
         "all twelve pre-report restoration records")
    source_readback_raw = read(restoration / "run/source-readback.json")
    source_readback = exact_json(source_readback_raw)
    need(identity(source_readback_raw) == prepared["source_readback"]
         and source_readback["sources"] == source_rows and source_readback["complete_source_count"] == 36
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
         and zip_checked["complete_original_regular_ZIP_member_count"] == 58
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
         "unchanged128MiB includes126 original inputs, ZIP/setup, checkout and all output copies")
    return physical, {
        "original_input_files": 126, "original_input_payload_bytes": original_payload,
        "additional_task_file_count": len(physical), "additional_task_payload_bytes": output_payload,
        "complete_source_checkout_files": len(WORKFLOW_EXTRA_CONTEXT["sources"]),
        "complete_source_checkout_bytes": checkout_payload,
        "external_preparation_and_setup_files": external_count,
        "external_preparation_and_setup_bytes": external_payload,
        "complete_physical_file_count": 126 + len(physical) + len(WORKFLOW_EXTRA_CONTEXT["sources"]) + external_count,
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
    need(result["schema"] == "heptakernel.combined-outline-vm-account-component-stack.v1"
         and result["status"] == "PASS"
         and result["all_files_reread"] is True and result["files_reread"] == 127,
         "complete original five-root stack receipt")
    expected_ledger = {path: {"path": path, **exact_id(item)} for path, item in by_path.items()}
    decoded_path = str((output / "decoded-instructions.jsonl").resolve(strict=True))
    expected_ledger[decoded_path] = {"path": decoded_path, **identity(decoded)}
    need(len(expected_ledger) == 127
         and result["input_and_saved_output_identities"] == expected_ledger,
         "all126 original inputs and the whole decoded transcript, no omitted ledger row")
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
         and link["object_count"] == 98 and link["public_exports"] == 109
         and link["import_record_count"] == 93 and link["actual_CALL_relocations"] == 130
         and link["retained_prior_objects"] == 94 and link["replaced_prior_objects"] == 2
         and link["retained_accounting_objects"] == 2
         and link["entry_addresses"] == recipe["five_roots"]
         and len(link["bound_object_texts"]) == len(link["original_objects"]) == 98
         and len(link["bound_CALL_relocations"]) == 130
         and link["historical_static_linker_calls"] == 1
         and link["new_static_linker_calls"] == 0,
         "same complete98-object,109-export,93-import,130-CALL binding")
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
    need(stack["requested_entry_count"] == 5 and len(stack["roots"]) == 5
         and stack["analyzer_limit"] == 262144
         and stack["linked_external_CALL_operands_bound"] == 130
         and stack["original_instruction_subset_changed"] is False
         and stack["original_stack_merge_rules_changed"] is False
         and stack["recursive_calls"] == stack["unknown_reachable_stack_effects"]
             == stack["inconsistent_stack_merges"] == 0
         and stack["all_98_objects_byte_bound"] is True
         and stack["all_94_retained_original_objects_byte_bound"] is True
         and stack["both_outline_replacement_objects_byte_bound"] is True
         and stack["both_existing_accounting_objects_byte_bound"] is True
         and stack["old_retired_object_bytes_counted_as_retained"] is False
         and stack["retained_original_96_subset_byte_bound"] is False
         and stack["current_first_96_roles_byte_bound"] is True
         and stack["original_analyze_roots_function_unchanged"] is True
         and stack["component_stack_analysis_only"] is True
         and stack["all_image_instructions_decoded"] is True
         and stack["assembly_caller_included"] is False
         and stack["interrupt_nesting_included"] is False
         and stack["whole_runtime_stack_qualified"] is False,
         "unchanged complete five-root analysis and original policy limits")
    roots = {}
    for item in stack["roots"]:
        name = item["export"]
        need(name in recipe["five_roots"] and name not in roots
             and item["entry_address"] == recipe["five_roots"][name],
             "exact original five entry addresses")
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
    need(set(roots) == set(recipe["five_roots"]), "no missing requested root")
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
                        "original_input_and_decoded_ledger_rows": 127,
                        "original_component_roots": stack["roots"],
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
         and type(SOURCE_REVIEW_BINDING) is dict,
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
        "original_input_file_count": 126, "whole_original_inputs_and_outputs_reread": False,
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
            "schema": "heptakernel.original98-stack-input-readback.v1",
            "status": "COMPLETE_ORIGINAL_INPUT_READBACK_NO_ANALYZER_YET",
            "input_recipe": identity(saved[RECIPE]),
            "bound_stack_source": identity(bound),
            "original_inspection_report": ACTUAL_BINDING["inspection_report"],
            "original_inspection_directory": str(paths["inspection"]),
            "original_absolute_command_path_gate_unchanged": True,
            "original_input_file_count": 126, "complete_inputs": report["original_input_roles"],
            "known_historical_input_roles": 122, "actual_pending_roles_now_frozen": 4,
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
                      original_input_member_count=126,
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
            "original_input_groups": 5, "original_input_members": 126,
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
            "schema": "heptakernel.original98-stack-ci-export-failure.v1", "status": "FAIL",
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
