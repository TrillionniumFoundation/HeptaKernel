#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Analyze thirteen component stack roots in the qualified new99 image.

Only fifteen identity/schema assignments and this docstring differ from the
reviewed fce72 template. The original Analyzer, policy, full twelve functions,
instruction decoder and analysis algorithm remain unchanged. Each requested
root must satisfy 3 * incoming + 4096 <= 65536. External caller, IRQ, fault,
live MM and runtime authority remain unqualified. No original tool is rerun.
"""
from __future__ import annotations
import argparse
import ast
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import types

sys.dont_write_bytecode = True
if not sys.flags.isolated or not sys.flags.no_site or sys.flags.optimize or not __debug__:
    raise SystemExit('run this analysis tool with Python -I -S -B and assertions')


PARENT_REPORT_SHA = '799380622ade03e3d472840292cea28df097a4ccb37d63d2317cf30c8826502e'
PARENT_REVIEW_SHA = '43cfad2f453c0fd59ee4bdc9721912497de8c7c97c5410b73112a048d612db78'
PARENT_REVIEW_SCHEMA = 'heptakernel.combined-outline-vm-account-original-image-independent-review.v1'
GRAPH_SCHEMA = 'heptakernel.vm-stat-account-linked-analysis-graph.v1'
LINK_REPORT_SHA = '82c583c79741c2196fb92310921d5d94df767eef17fe3f02d05d570407f30566'
LINK_REVIEW_SHA = 'effa22eada4351465bc56611af2815b34927b7cccc738245dffcc28d33695370'
LINK_REVIEW_SCHEMA = 'heptakernel.vm-stat-account-linked-image-independent-review.v1'
LINK_DRIVER_BLOB = '55ffeb0fc22c93f8db3c9a276e0494d5f7379ded'
IMAGE_SHA = '6042c1608fcd28adf42540fe6beea867c477bf0b4206d549d66ec54b0fdc9b35'
INSPECTION_REPORT_SHA = '04e340ff12b4d7ddea7612e23036f062fd310ea22491b777bd0c588b57be760f'
INSPECTION_SCHEMA = 'heptakernel.vm-stat-account-objdump-observation.v1'
INSPECTION_OBJECTS_FIELD = 'vm_account_objects'
INSPECTOR_BLOB = '2bb5c1b597ed01eed9affa9294fdd608614e824e'
NEW_COMPILER_REPORT_IDS = {"account_transaction":{"bytes":9939,"git_blob":"6526e46452b579c1656579afb547390c389ace11","sha256":"d748053f74a90f5255fbdf34890dfd730fbe18397eab1207ca872419b999f2c1"},"vm":{"bytes":17492,"git_blob":"927a501a3e0ed25406a04ca9d02b85992e3f27f1","sha256":"362b90e11233671b45e300abf435c6ba4b6c596b9374c2c2a7086e4237cde047"}}
NEW_OBJECT_REVIEW_IDS = {"account_transaction":{"bytes":9792,"git_blob":"083034480aed685bbe53d68226c13b50d7dccf7d","sha256":"7490a55f74b00a200f223ef3119b3d8526960b1aeac60e89138305d53e5c938f"},"vm":{"bytes":20335,"git_blob":"83e0d85b2b82106d9d5344f5d7e70005d50cad65","sha256":"43d3de1fac81c526b2f3ffce117a6de8ca18db9945111b1180be0a24b6b1a897"}}
NEW_OBJECT_REVIEW_SCHEMA = 'heptakernel.vm-account-original-e8f-object-independent-review.v1'
NEW_CONFIG_IDS = {"account_transaction":{"bytes":5453,"git_blob":"e192bfda56c2d98bcc202a02f524cf40884083cd","sha256":"2110df8bdd19a8351ac7b17d201654cffeddb739ef849f886e17d8a4eaf5753c"},"vm":{"bytes":5453,"git_blob":"83f7021b8ce3762d92adf4c878af6a78d252986c","sha256":"282fe58849846aa607d417a5105b0922f29db6d01edb1caf94a1952aea46ea0f"}}
NEW_WORKFLOW_IDS = {"account_transaction":{"bytes":3183,"git_blob":"cd3c010deac74aa6a39c19c695ebf7ec9ea9bced","sha256":"142d418558c218efb78cb996872e09a6359b6673b72ca066e7ad6d7f96e5a430"},"vm":{"bytes":3172,"git_blob":"cbced8a59f9a3a38f587399945264d892fabc379","sha256":"1181c9e504f59a4730459d56fd81285364527db86d43a7459de0d5380597ad67"}}
NEW_CI_RUNS = {"account_transaction":{"run_attempt":"1","run_id":"50179084529","source_commit":"1bd6f96d45b8b0555068a8206e4c89d55f6a8dd9"},"vm":{"run_attempt":"1","run_id":"50177498803","source_commit":"b79351fb03c5886886689889b018c47a600f3539"}}
NEW_OBJECT_IDS = {"account_transaction":{"bytes":24776,"git_blob":"2a3d565173de591a93e8810b51d200b9df6bf6c1","sha256":"e3b752b21fc5d4b82c8ea3d373ecef7c8128df517bda87985b283d4667136d59"},"vm":{"bytes":205896,"git_blob":"211b0850ea552cc978fabf3ab05f35843bbd2c43","sha256":"07b797385ebf012b21af3bfb247e96d2f3bd98b930b6f1651ffe6648be209c29"}}
NEW_SOURCE_IDS = {
    "vm": {
        "bytes": 325640,
        "sha256": "50f2cc9468d25762f7d2a23a17a8a05536ecf496bb00318f82adb5e3b8ce01e9",
        "git_blob": "b10942238a89053b0f0e9d1beb08f600d7f0525f"
    },
    "account_transaction": {
        "bytes": 30449,
        "sha256": "fb3266914da0726a6e15d088b4db87bb0a3fc898f16b29f4ab3be3d3e02aa402",
        "git_blob": "e6850b0382555fde44ed9669895bf5b385f4fdbf"
    }
}
NEW_SOURCE_PATHS = {
    'vm': 'src/disk_init_brk_mlock_account_vm_frame.hepta.in',
    'account_transaction': 'src/disk_init_vm_account_transaction.hepta.in',
}
NEW_LABELS = {
    'vm': 'brk-mlock-account-vm-frame',
    'account_transaction': 'vm-account-transaction',
}
RETIRED_VM_LABEL = 'brk-mlock-stack-vm-frame'
EXPECTED_INTERFACES = {
    "vm": {
        "imports": {
            "native_disk_init_combined_ownership": [
                [
                    6,
                    6,
                    6
                ],
                1,
                10,
                2
            ],
            "native_disk_init_pmm_pages": [
                [
                    6,
                    7,
                    7
                ],
                3,
                14,
                1
            ],
            "native_disk_init_anon_map": [
                [
                    6,
                    7,
                    7
                ],
                3,
                14,
                2
            ],
            "native_disk_init_anon_shadow": [
                [
                    6,
                    7,
                    7
                ],
                3,
                14,
                2
            ],
            "native_disk_init_brk_init": [
                [
                    6,
                    7,
                    1
                ],
                1,
                14,
                1
            ],
            "native_disk_init_brk_plan": [
                [
                    6,
                    7,
                    1
                ],
                1,
                14,
                1
            ],
            "native_disk_init_brk_finish": [
                [
                    7,
                    6,
                    1
                ],
                1,
                14,
                2
            ],
            "native_disk_init_brk_shadow": [
                [
                    6,
                    7,
                    7
                ],
                1,
                14,
                2
            ],
            "native_disk_init_anon_publish": [
                [
                    6,
                    7,
                    6
                ],
                1,
                30,
                4
            ],
            "native_disk_init_anon_zero": [
                [
                    6,
                    6,
                    6
                ],
                1,
                30,
                1
            ],
            "native_vfs_frame_bridge": [
                [
                    7,
                    7,
                    7
                ],
                3,
                14,
                1
            ],
            "native_disk_init_vm_account_stage": [
                [
                    7,
                    1
                ],
                3,
                14,
                2
            ],
            "native_disk_init_vm_account_commit": [
                [
                    7
                ],
                3,
                14,
                3
            ]
        },
        "exports": {
            "native_disk_init_shared_anon_init": [
                [
                    6,
                    6,
                    7
                ],
                1,
                30,
                0
            ],
            "native_disk_init_shared_anon_syscall": [
                [
                    6,
                    6,
                    7
                ],
                1,
                30,
                0
            ],
            "native_disk_init_brk_syscall": [
                [
                    6,
                    6,
                    7
                ],
                1,
                30,
                0
            ],
            "native_disk_init_vm_frame": [
                [
                    7,
                    7,
                    7
                ],
                3,
                30,
                0
            ],
            "native_disk_init_anon_init": [
                [
                    6,
                    6,
                    7
                ],
                1,
                30,
                0
            ],
            "native_disk_init_brk_data_syscall": [
                [
                    6,
                    7
                ],
                1,
                30,
                0
            ],
            "native_disk_init_brk_mlock_syscall": [
                [
                    6,
                    7,
                    1
                ],
                1,
                30,
                0
            ]
        }
    },
    "account_transaction": {
        "imports": {
            "native_linux_vm_stat_account_shadow_disabled": [
                [
                    6,
                    7
                ],
                3,
                14,
                1
            ]
        },
        "exports": {
            "native_disk_init_vm_account_stage": [
                [
                    7,
                    1
                ],
                3,
                14,
                0
            ],
            "native_disk_init_vm_account_commit": [
                [
                    7
                ],
                3,
                14,
                0
            ]
        }
    }
}
COMPILER_ID = {'bytes': 885855,
    'sha256': 'e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b',
    'git_blob': '74995db792aa44c4d28b3780cd851481afd206f2'}
COMPILER_SOURCE_PATH = 'validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler'
COMPILER_RUNNER_ID = {
    "bytes": 10717,
    "sha256": "c8bf556173210a670b96ae4248929eb1b55be8ee98df1eeb1df882fe2618ddef",
    "git_blob": "8d87f28fbfbb47070ceb108ad30d2d27c5e61e05"
}
COMPILER_HELPER_IDS = {
    "tools/check_disk_init_shared_frame_objects.py": {
        "bytes": 24027,
        "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
        "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
    },
    "tools/vm_views_contract.py": {
        "bytes": 7283,
        "sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509",
        "git_blob": "30323355710870075cb8793e573262cd9f5afaf1"
    },
    "tests/hia_link_scalar_support.py": {
        "bytes": 10416,
        "sha256": "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7",
        "git_blob": "def4050e08d9a2b64489d4c39e3739a8f0f7853e"
    }
}
FROZEN_GRAPH_INPUTS = {
    "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in": {
        "bytes": 36143,
        "sha256": "1d90cdefbee3ae45cf4aaaaf153c3175da691fdd972c29c49da2ba5cbd952e8a",
        "git_blob": "65cfba0e87f35a9198b6e823ee21bfa3f291d99e"
    },
    "tools/check_disk_init_shared_frame_graph.py": {
        "bytes": 19611,
        "sha256": "20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f",
        "git_blob": "fdaff1b60ff138feb264bcb0cbd68e3f3998836c"
    },
    "tests/hia_link_scalar_support.py": {
        "bytes": 10416,
        "sha256": "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7",
        "git_blob": "def4050e08d9a2b64489d4c39e3739a8f0f7853e"
    },
    "tools/compile_vm_account_original.py": {
        "bytes": 10717,
        "sha256": "c8bf556173210a670b96ae4248929eb1b55be8ee98df1eeb1df882fe2618ddef",
        "git_blob": "8d87f28fbfbb47070ceb108ad30d2d27c5e61e05"
    },
    "tools/check_disk_init_shared_frame_objects.py": {
        "bytes": 24027,
        "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
        "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
    },
    "tools/vm_views_contract.py": {
        "bytes": 7283,
        "sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509",
        "git_blob": "30323355710870075cb8793e573262cd9f5afaf1"
    },
    "src/disk_init_brk_mlock_account_vm_frame.hepta.in": {
        "bytes": 325640,
        "sha256": "50f2cc9468d25762f7d2a23a17a8a05536ecf496bb00318f82adb5e3b8ce01e9",
        "git_blob": "b10942238a89053b0f0e9d1beb08f600d7f0525f"
    },
    "src/disk_init_vm_account_transaction.hepta.in": {
        "bytes": 30449,
        "sha256": "fb3266914da0726a6e15d088b4db87bb0a3fc898f16b29f4ab3be3d3e02aa402",
        "git_blob": "e6850b0382555fde44ed9669895bf5b385f4fdbf"
    },
    "compatibility/disk-init-vm-stat-account-linked-abi.json": {
        "bytes": 8848,
        "sha256": "37f6774ac2b239fda905b958c7fe04e9965c84f3f1894316b4395495e5beff7e",
        "git_blob": "8da618c70ba4188165e294c01ec38bb0fdc914b5"
    },
    "compatibility/disk-init-vm-stat-account-transaction-contract.json": {
        "bytes": 12739,
        "sha256": "f260eefae6911c4ee1b9d372bb68c1ed625bbdc946b311b486688f02baca5c3c",
        "git_blob": "a5ba417b5fa6262b8fa71fe841dc5f3510fb6746"
    },
    "validation/disk-init-vm-stat-account-source-8180/expected-vm-metadata.hex": {
        "bytes": 12865,
        "sha256": "155b89903da6fc9191f1138afc2ec180e4c01a46e5bf7b242a34e492c287822c",
        "git_blob": "3969de7fbacd0437114896ea4dd7dba9a02f15fe"
    },
    "validation/disk-init-vm-stat-account-source-8180/expected-adapter-metadata.hex": {
        "bytes": 1985,
        "sha256": "3c682f6439283755a9910d2964945d7951ea71cbb16b9fc25b488d23f2a50005",
        "git_blob": "9c5cce33f15122c6ccdc3eba14b9d5b700ff81fc"
    },
    "validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler": {
        "bytes": 885855,
        "sha256": "e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b",
        "git_blob": "74995db792aa44c4d28b3780cd851481afd206f2"
    }
}
LINKER_SHA = 'd2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b'
SCALAR_SHA = 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7'
HELPER_BLOB = '6e9e75f1a4e3293e481e36c28636c350fd8a39bc'
HELPER_SHA = 'f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07'
ANALYZER_BLOB = '21dc285a6edaff200e0207a59ad6c95a097646c6'
POLICY_BLOB = '69d99ca24efd3b8eae23675a713657bfe5342869'
OBJDUMP_SHA = '96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f'
ROOTS = (
    'native_disk_init_brk_mlock_admission',
    'native_disk_init_brk_mlock_syscall',
    'native_linux_may_expand_vm',
    'native_linux_vm_stat_account_shadow_disabled',
    'native_linux_vm_stat_account_shadow_enabled',
    'native_disk_init_shared_anon_init',
    'native_disk_init_shared_anon_syscall',
    'native_disk_init_brk_syscall',
    'native_disk_init_vm_frame',
    'native_disk_init_anon_init',
    'native_disk_init_brk_data_syscall',
    'native_disk_init_vm_account_stage',
    'native_disk_init_vm_account_commit',
)
ACCOUNTING_OBJECTS = (
    ('linux-vm-stat-account-shadow-disabled', 'disabled',
     'e34d64c8e895ff805659440eb635fa98bbddd233a145dd6fe0070b6becce657b'),
    ('linux-vm-stat-account-shadow-enabled', 'enabled',
     '8963d4b436b9943d8e44a79f7e040d3017f879c651f1d1223a33365552db5480'),
)


NO_EXECUTION = dict(compiler_invocations=0, linker_invocations=0,
    source_interpreter_entries=0, subject_entries=0, provider_entries=0,
    native_prelink_entries=0, native_libraries_loaded=0, guest_executions=0,
    runtime_activation=False, actual_assembly_caller_debt_included=False,
    fault_entry_stack_included=False, irq_stack_qualified=False,
    whole_boot_stack_qualified=False, whole_syscall_stack_qualified=False,
    memory_safety_qualified=False, full_linux_acceptance='HOLD')


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def read(path, ledger, *, sha=None, blob=None):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), 'regular input: ' + str(path))
    path = path.resolve()
    raw = path.read_bytes(); row = dict(path=str(path), **identity(raw))
    need(sha is None or row['sha256'] == sha, 'SHA256 mismatch: ' + str(path))
    need(blob is None or row['git_blob'] == blob, 'Git blob mismatch: ' + str(path))
    need(str(path) not in ledger or ledger[str(path)] == row, 'changed file: ' + str(path))
    ledger[str(path)] = row
    return raw


def save(path, raw, ledger):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(read(path, ledger) == raw, 'saved raw bytes differ')
    return ledger[str(path.resolve())]


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def parse_elf(raw):
    """Independent bounded ELF64 byte reader; no image mapping or project import."""
    need(len(raw) >= 64, 'short ELF')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(header[0][:7] == b'\x7fELF\x02\x01\x01' and header[2] == 62
         and header[3] == 1 and header[8] == 64 and header[11] == 64,
         'ELF64 little-endian x86_64 header')
    count, at = header[12], header[6]
    need(count > 0 and at <= len(raw) and count <= (len(raw)-at)//64
         and header[13] < count, 'section table bounds')
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, at+64*i) for i in range(count)]
    def data(row):
        start, size = row[4:6]
        need(start <= len(raw) and (row[1] == 8 or size <= len(raw)-start), 'section file bounds')
        return b'' if row[1] == 8 else raw[start:start+size]
    strings = data(rows[header[13]])
    def string(table, offset):
        need(offset < len(table), 'string offset')
        end = table.find(b'\0', offset)
        need(end >= 0, 'unterminated string')
        return table[offset:end].decode('ascii')
    sections = {}
    for index, row in enumerate(rows):
        name = string(strings, row[0])
        need(name not in sections, 'duplicate section name')
        sections[name] = dict(index=index, row=row, data=data(row), address=row[3], size=row[5])
    symbols = {}
    for name, section in sections.items():
        row = section['row']
        if row[1] not in (2, 11):
            continue
        need(row[9] == 24 and row[5] % 24 == 0 and row[6] < count, 'symbol table fields')
        names = data(rows[row[6]])
        items = []
        for off in range(0, row[5], 24):
            n, info, other, index, value, size = struct.unpack_from('<IBBHQQ', section['data'], off)
            items.append(dict(name=string(names,n), info=info, other=other,
                              section=index, value=value, size=size))
        symbols[name] = items
    return dict(header=header, sections=sections, symbols=symbols)


def actual_relocations(obj):
    rows = []
    for section in obj['sections'].values():
        row = section['row']
        if row[1] not in (4, 9) or row[5] == 0:
            continue
        need(row[1] == 4 and row[9] == 24 and row[5] % 24 == 0,
             'only explicit RELA records admitted')
        symtab = next((s for s in obj['sections'].values() if s['index'] == row[6]), None)
        target = next((s for s in obj['sections'].values() if s['index'] == row[7]), None)
        need(symtab is not None and target is obj['sections']['.text'], 'text relocation table binding')
        table_name = next(n for n,s in obj['sections'].items() if s is symtab)
        syms = obj['symbols'][table_name]
        for off in range(0, row[5], 24):
            offset, info, addend = struct.unpack_from('<QQq', section['data'], off)
            index, kind = info >> 32, info & 0xffffffff
            need(kind == 4 and index < len(syms) and syms[index]['section'] == 0
                 and addend == -4, 'original direct PLT32 import relocation')
            text = target['data']
            need(1 <= offset and offset+4 <= len(text) and text[offset-1] == 0xe8
                 and text[offset:offset+4] == b'\0'*4, 'original external CALL operand')
            rows.append(dict(offset=offset, name=syms[index]['name'], addend=addend))
    return rows


def verify_link(args, ledger):
    """Recompute 99 complete object texts, original metadata and all 136 CALLs."""
    report_raw=read(args.link_directory/'report.json',ledger,sha=LINK_REPORT_SHA)
    report=json.loads(report_raw)
    need(report['status']=='PASS' and report['schema']==GRAPH_SCHEMA
         and report['candidate_object_count']==99 and report['unique_exports']==111
         and report['import_record_count']==96 and report['actual_external_CALL_relocations']==136
         and not report['undefined_imports'] and not report['duplicate_exports'],
         'fixed 99-object analysis receipt')
    review_raw=read(args.link_review,ledger,sha=LINK_REVIEW_SHA);review=json.loads(review_raw)
    need(review['schema']==LINK_REVIEW_SCHEMA
         and review['status']=='PASS' and review['blocking_findings']==[]
         and review['original_report']==identity(report_raw)
         and review['candidate_objects']==99 and review['unique_exports']==111
         and review['typed_import_records']==96 and review['external_CALL_relocations']==136,
         'fixed independent review of the same 99-object image')
    parent_raw=read(args.link_directory/'inputs/parent-98-report.json',ledger,sha=PARENT_REPORT_SHA)
    parent=json.loads(parent_raw)
    parent_review_raw=read(args.link_directory/'inputs/parent-98-independent-review.json',
        ledger,sha=PARENT_REVIEW_SHA)
    parent_review=json.loads(parent_review_raw)
    need(parent['schema']=='heptakernel.combined-outline-vm-account-analysis-graph.v1'
         and parent['status']=='PASS' and parent['candidate_object_count']==98
         and parent['unique_exports']==109 and parent['import_record_count']==93
         and parent['actual_external_CALL_relocations']==130
         and not parent['undefined_imports'] and not parent['duplicate_exports']
         and len(parent['candidate_objects'])==98,
         'complete original 98-object parent')
    need(parent_review['schema']==PARENT_REVIEW_SCHEMA
         and parent_review['status']=='PASS' and parent_review['blocking_findings']==[]
         and parent_review['original_report']==identity(parent_raw)
         and parent_review['candidate_objects']==98 and parent_review['unique_exports']==109
         and parent_review['typed_import_records']==93
         and parent_review['external_CALL_relocations']==130,
         'original parent review is not a review of new objects')
    need(report['graph_parent']==identity(parent_raw)
         and report['graph_parent_review']==identity(parent_review_raw)
         and report['retained_prior_objects']==97
         and report['replaced_prior_objects']==1 and report['appended_objects']==1
         and report['retained_accounting_objects']==2,
         '97 retained parent objects, one replaced VM and one appended adapter')
    need(len(report['candidate_objects'])==99
         and len({row['label'] for row in report['candidate_objects']})==99,
         'complete distinct candidate object inventory')
    retired={row['label']:row for row in report['retired_objects']}
    need(len(report['retired_objects'])==1 and set(retired)=={RETIRED_VM_LABEL},
         'exact single retired VM record')
    retained=0;new_rows={}
    for old,current in zip(parent['candidate_objects'],report['candidate_objects'][:98]):
        if old['label']!=RETIRED_VM_LABEL:
            need(all(old[key]==current[key] for key in ('label','identity','text','exports','metadata')),
                 'complete retained original object record preserved in order')
            retained+=1
            continue
        need(all(old[key]==retired[RETIRED_VM_LABEL][key]
                 for key in ('label','identity','text','exports','metadata'))
             and current['label']==NEW_LABELS['vm'],
             'complete retired VM identity and exact replacement position')
        need(set(current['exports'])==set(old['exports'])
             and current['metadata']['section']==old['metadata']['section']=='.hia.vabi',
             'all seven original VM export roles and original profile')
        for kind in ('exports','imports'):
            need(set(old['metadata'][kind])<=set(current['metadata'][kind]),
                 'no original VM public role removed')
            for name,previous in old['metadata'][kind].items():
                item=current['metadata'][kind][name]
                need(all(item[key]==previous[key] for key in
                         ('parameters','result','effects','calls','contract')),
                     'unchanged original VM signature/effects/call count/contract: '+name)
        new_rows['vm']=current
    need(retained==97 and set(new_rows)=={'vm'}
         and report['candidate_objects'][-1]['label']==NEW_LABELS['account_transaction']
         and RETIRED_VM_LABEL not in {row['label'] for row in report['candidate_objects']},
         'exact ordered replacement with no retired duplicate provider')
    new_rows['account_transaction']=report['candidate_objects'][-1]
    need(report['terminal_byte_bindings']==parent['terminal_byte_bindings']
         and report['candidate_native_stack_bound_measured'] is False
         and report['original_profile_gates_changed'] is False
         and report['source_model_entries']==0,
         'original terminal bytes and profile gates; no source stack prediction credited')
    need(set(report['original_e8f_compiler_receipts'])==set(NEW_LABELS)
         and set(report['independent_object_reviews'])==set(NEW_LABELS)
         and set(report['original_e8f_compiler_evidence'])==set(NEW_LABELS)
         and set(report['original_e8f_object_observations'])==set(NEW_LABELS),
         'exact two original compiler receipts and independent object reviews')
    compiler_receipts={};object_reviews={};new_lineage={}
    empty=identity(b'')
    need(report['mapping_scalar_objects_included'] is False
         and report['accounting_profiles_alternative_not_joint_updates'] is True
         and report['linked_accounting_profile']=='disabled'
         and report['actual_runtime_shadow_stack_config_selected'] is False
         and report['live_MM_counter_capture_or_publication_qualified'] is False,
         'exact linked arithmetic provider without live MM or runtime qualification')
    for role,stem in (('vm','vm'),('account_transaction','account-transaction')):
        compile_raw=read(args.link_directory/('inputs/'+stem+'-compile-report.json'),
            ledger,sha=NEW_COMPILER_REPORT_IDS[role]['sha256'])
        compile_review_raw=read(args.link_directory/('inputs/'+stem+'-compile-independent-review.json'),
            ledger,sha=NEW_OBJECT_REVIEW_IDS[role]['sha256'])
        compilation=json.loads(compile_raw);compiled_review=json.loads(compile_review_raw)
        need(identity(compile_raw)==NEW_COMPILER_REPORT_IDS[role]
             and identity(compile_review_raw)==NEW_OBJECT_REVIEW_IDS[role]
             and report['original_e8f_compiler_receipts'][role]==identity(compile_raw)
             and report['independent_object_reviews'][role]==identity(compile_review_raw),
             'complete original compiler and independent review snapshots: '+role)
        need(compilation['schema']=='heptakernel.vm-account-original-e8f-compile.v1'
             and compilation['status']=='ORIGINAL_E8F_DOUBLE_COMPILE_AND_METADATA_PASS'
             and compilation['module']==('vm_frame' if role=='vm' else role)
             and compilation['problem'] is None and compilation['original_compiler_calls']==2
             and compilation['configuration']==NEW_CONFIG_IDS[role]
             and compilation['head']==NEW_CI_RUNS[role]['source_commit']
             and compilation['run_id']==NEW_CI_RUNS[role]['run_id']
             and compilation['run_attempt']==NEW_CI_RUNS[role]['run_attempt']
             and compilation['runtime_qualified'] is False and compilation['stack_qualified'] is False
             and all(compilation[key]==0 for key in
                     ('native_subject_calls','provider_calls','linker_calls','solver_calls')),
             'two original compiler observations only, with exact run provenance')
        expected_inputs={**COMPILER_HELPER_IDS,
            COMPILER_SOURCE_PATH:COMPILER_ID,NEW_SOURCE_PATHS[role]:NEW_SOURCE_IDS[role]}
        need(compilation['original_inputs']==expected_inputs,
             'original compiler, original three helpers and exact new source')
        saved=compilation['original_files_before_report']
        expected_saved={
            'inputs/configuration.json':{**NEW_CONFIG_IDS[role],'mode':0o600},
            'inputs/tools/compile_vm_account_original.py':{**COMPILER_RUNNER_ID,'mode':0o600},
            'inputs/.github/workflows/vm-account-original-compile.yml':{**NEW_WORKFLOW_IDS[role],'mode':0o600},
            'compiler':{**COMPILER_ID,'mode':0o500},
            'candidate.o':{**NEW_OBJECT_IDS[role],'mode':0o600},
            'observer/inputs/tests/hia_link_scalar_support.py':
                {**COMPILER_HELPER_IDS['tests/hia_link_scalar_support.py'],'mode':0o600},
            'observer/inputs/tools/vm_views_contract.py':
                {**COMPILER_HELPER_IDS['tools/vm_views_contract.py'],'mode':0o600},
        }
        expected_saved.update({'inputs/repository/'+path:{**ident,'mode':0o600}
                               for path,ident in expected_inputs.items()})
        need(len(compilation['commands'])==2,'exactly two recorded original compiler calls')
        for index,command in enumerate(compilation['commands'],1):
            label='compile-'+str(index)
            need(command['label']==label and command['started'] is True and command['exit_code']==0
                 and command['timeout_seconds']==120 and command['environment']==dict(PATH='',LC_ALL='C')
                 and command['stdin']==NEW_SOURCE_IDS[role] and command['stdout']==NEW_OBJECT_IDS[role]
                 and command['stderr']==empty
                 and Path(command['cwd']).is_absolute()
                 and command['cwd']==compilation['commands'][0]['cwd']
                 and command['argv']==[str(Path(command['cwd'])/'compiler')],
                 'unchanged two original 120-second compiler calls and complete streams')
            expected_saved[label+'.stdout']={**NEW_OBJECT_IDS[role],'mode':0o600}
            expected_saved[label+'.stderr']={**empty,'mode':0o600}
        need(len(expected_saved)==16 and set(saved)==set(expected_saved)|{'object-observation.json'},
             'complete seventeen original pre-report compiler files')
        for path,expected in expected_saved.items():
            need(saved[path]==expected,'exact original compiler-file identity and mode: '+role+'/'+path)
        for path,expected in saved.items():
            copied=args.link_directory/'compile-evidence'/role/path
            raw=read(copied,ledger)
            need(identity(raw)=={key:expected[key] for key in ('bytes','sha256','git_blob')}
                 and copied.stat().st_mode&0o777==expected['mode'],
                 'complete original compiler-file bytes and mode: '+role+'/'+path)
        need(report['original_e8f_compiler_evidence'][role]==dict(
            source=NEW_SOURCE_IDS[role],original_compiler=COMPILER_ID,
            configuration=NEW_CONFIG_IDS[role],workflow=NEW_WORKFLOW_IDS[role],
            source_commit=NEW_CI_RUNS[role]['source_commit'],run_id=NEW_CI_RUNS[role]['run_id'],
            run_attempt=NEW_CI_RUNS[role]['run_attempt'],commands=compilation['commands'],
            original_files_before_report=saved,all_seventeen_original_files_reread_with_original_modes=True,
            original_reports_reserialized=False),
            'graph preserves the exact original compiler evidence interface')
        observed=compilation['metadata']
        need(report['original_e8f_object_observations'][role]==observed,
             'graph retains the whole original structural observation')
        observed_raw=read(args.link_directory/'compile-evidence'/role/'object-observation.json',ledger)
        need(json.loads(observed_raw)==observed,'whole original compiler observation copy')
        current=new_rows[role]
        need(current['identity']==NEW_OBJECT_IDS[role]==compilation['object']
             and observed['object_sha256']==current['identity']['sha256']
             and observed['text_sha256']==current['text']['sha256']
             and observed['text_bytes']==current['text']['bytes']
             and current['metadata']['section']==observed['metadata_section']=='.hia.vabi'
             and observed['metadata_magic']=='HIAVMW01' and observed['contract']==3
             and observed['exact_privileged_imports_only'] is True
             and observed['ordinary_abi_present'] is False and observed['native_prelink_gate'] is False
             and observed['physical_ownership_proved'] is False,
             'complete new object identity and original structural observer profile')
        expected=EXPECTED_INTERFACES[role]
        need(set(current['exports'])==set(expected['exports'])
             and len(observed['records'])==len(expected['imports'])+len(expected['exports'])
             and len({item['name'] for item in observed['records']})==len(observed['records']),
             'exact new object roles without extra metadata records')
        for kind,tag in (('imports',1),('exports',2)):
            records={item['name']:item for item in observed['records'] if item['kind']==tag}
            need(set(current['metadata'][kind])==set(records)==set(expected[kind]),
                 'original observer and graph agree on all '+role+' '+kind)
            for name,(parameters,result,effects,calls) in expected[kind].items():
                item=current['metadata'][kind][name];original=records[name]
                need([item['parameters'],item['result'],item['effects'],item['calls']]
                         ==[parameters,result,effects,calls]
                     and item['contract']==3
                     and all(original[key]==item[key] for key in
                             ('parameters','result','effects','calls','contract','symbol'))
                     and original['register_words']==sum(2 if value in (6,7) else 1 for value in parameters)
                     and original['register_words']<=6,
                     'complete authored signature and unchanged six-word convention: '+name)
        relocations=[dict(offset=item['offset'],name=item['target'],addend=item['addend'])
                     for item in observed['relocations']]
        need(relocations==current['metadata']['relocations']
             and len(relocations)==(24 if role=='vm' else 1)
             and len({item['offset'] for item in relocations})==len(relocations)
             and all(item['addend']==-4 for item in relocations)
             and all(sum(item['name']==name for item in relocations)==signature[3]
                     for name,signature in expected['imports'].items()),
             'every declared new CALL agrees with original object observation')
        need(compiled_review['schema']==NEW_OBJECT_REVIEW_SCHEMA
             and compiled_review['status']=='PASS' and compiled_review['blocking_findings']==[]
             and compiled_review['original_report']==identity(compile_raw)
             and compiled_review['source']==NEW_SOURCE_IDS[role]
             and compiled_review['object']==NEW_OBJECT_IDS[role]
             and compiled_review['original_compiler']==COMPILER_ID
             and compiled_review['confirmed_original_compiler_invocations']==2
             and compiled_review['entire_original_object_bytes_checked'] is True
             and compiled_review['runtime_qualified'] is False
             and compiled_review['stack_qualified'] is False,
             'independent actual full-object review, not a static source review')
        compiler_receipts[role]=identity(compile_raw);object_reviews[role]=identity(compile_review_raw)
        new_lineage[role]=dict(label=current['label'],source=NEW_SOURCE_IDS[role],
            object=current['identity'],original_compiler_receipt=identity(compile_raw),
            independent_object_review=identity(compile_review_raw),original_compiler_calls=2)
    driver=read(args.link_directory/'inputs/adapter.py',ledger,blob=LINK_DRIVER_BLOB)
    tree=ast.parse(driver)
    process_sites=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
        and isinstance(n.func.value,ast.Name) and n.func.value.id=='subprocess' and n.func.attr=='Popen']
    need(len(process_sites)==1,'one fixed historical static-link process site')
    read(args.link_directory/'inputs/frozen/tests/hia_link_scalar_support.py',ledger,sha=SCALAR_SHA)
    read(args.link_directory/'inputs/frozen/tools/check_disk_init_shared_frame_graph.py',
         ledger,blob='fdaff1b60ff138feb264bcb0cbd68e3f3998836c')
    read(args.link_directory/'inputs/linker',ledger,sha=LINKER_SHA)
    for path,expected in FROZEN_GRAPH_INPUTS.items():
        need(identity(read(args.link_directory/'inputs/frozen'/path,ledger))==expected,
             'complete unchanged fixed graph source input: '+path)
    need(report['actual_static_linker_calls']==1 and len(report['commands'])==1,'one historical static link')
    command=report['commands'][0]
    prefix=['/usr/bin/x86_64-linux-gnu-ld.bfd','-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-e','0','-o']
    need(command['started'] is True and command['exit_code']==0
         and command['environment']==dict(PATH='',LC_ALL='C') and command['argv'][:9]==prefix
         and len(command['argv'])==109 and Path(command['argv'][9]).name=='analysis.elf'
         and Path(command['cwd']).is_absolute(),
         'one exact 99-object link command')
    original_output=Path(command['cwd'])
    need(len(report['original_snapshots'])==56
         and set(report['original_snapshot_modes'])==set(report['original_snapshots']),
         'complete56 original snapshots and original modes')
    for path,expected in report['original_snapshots'].items():
        original=Path(path)
        need(original.is_absolute() and '..' not in original.parts,
             'absolute original snapshot without traversal')
        relative=original.relative_to(original_output)
        need(relative.parts and relative.parts[0] in ('inputs','compile-evidence'),
             'original snapshot is in its exact graph output subtree')
        snapshot=args.link_directory/relative
        need(identity(read(snapshot,ledger))==expected
             and (snapshot.stat().st_mode&0o777)==report['original_snapshot_modes'][path],
             'complete original nested link-input snapshot and mode')
    for name in ('stdout','stderr'):
        raw=read(args.link_directory/('link.'+name),ledger)
        need(identity(raw)==command[name] and not raw,'whole original link streams')
    for key in ('compiler_calls','subject_entries','provider_entries','native_prelink_entries',
                'native_libraries_loaded','guest_executions'):
        need(report[key]==0,'original link-only execution scope')
    need(report['runtime_activation'] is False and report['assembly_object_included'] is False
         and report['whole_assembly_callsite_binding'] is False
         and report['full_integrated_stack_proved'] is False and report['full_linux_acceptance']=='HOLD',
         'component-only original boundary')
    image_raw=read(args.link_directory/'analysis.elf',ledger,sha=IMAGE_SHA)
    need(identity(image_raw)==report['image'],'whole original analysis ELF')
    image=parse_elf(image_raw);header,sections=image['header'],image['sections']
    need(header[1]==3 and header[4]==0 and '.text' in sections,'ET_DYN zero-entry analysis image')
    need(set(image['symbols'])=={'.dynsym','.symtab'},'both original linked symbol tables')
    for name,section in sections.items():
        row=section['row']
        need(not row[2]&4 or name=='.text','only bound text executable')
        need(row[1] not in (4,9) or row[5]==0,'no unresolved runtime relocations')
        if row[1]==6:
            need(row[5]%16==0,'dynamic-table stride')
            for off in range(0,row[5],16):
                tag,_=struct.unpack_from('<qQ',section['data'],off)
                need(tag not in (1,12,13,25,26,32),'no dependency or dynamic entry hook')
    need(header[9]==56 and header[10]>0 and header[5]<=len(image_raw)
         and header[10]<=(len(image_raw)-header[5])//56,'program-header bounds')
    stack_segments=[]
    for index in range(header[10]):
        ph=struct.unpack_from('<IIQQQQQQ',image_raw,header[5]+56*index)
        need(ph[2]<=len(image_raw) and ph[5]<=len(image_raw)-ph[2] and ph[5]<=ph[6],'segment extents')
        if ph[0]==0x6474e551:
            stack_segments.append(ph);need(not ph[1]&1,'nonexecutable GNU stack')
    need(len(stack_segments)==1,'one nonexecutable stack declaration')
    tables={}
    for name,rows in image['symbols'].items():
        public={}
        for index,row in enumerate(rows):
            need(index==0 or row['section']!=0,'no undefined linked symbol')
            if row['info']>>4:
                need(row['info']==18 and row['other']==0 and row['section']==sections['.text']['index']
                     and row['name'] not in public,'unique visible function')
                public[row['name']]=row
        tables[name]=public
    need(tables['.dynsym']==tables['.symtab'],'both public symbol tables agree')
    definitions=tables['.symtab'];all_export_names=set()
    whole_text=sections['.text']['data'];text_base=sections['.text']['address']
    need(identity(whole_text)==report['text'] and text_base==report['text_virtual_address'],
         'complete linked text identity')
    spans,rewrites,object_rows,metadata=[],[],[],{}
    need(len(report['candidate_objects'])==99,'complete candidate object inventory')
    for number,row in enumerate(report['candidate_objects']):
        path=args.link_directory/'objects'/(row['label']+'.o')
        need(Path(command['argv'][10+number]).name==path.name,'exact link object order')
        raw=read(path,ledger,sha=row['identity']['sha256'])
        need(identity(raw)==row['identity'],'whole original object identity')
        original=parse_elf(raw)
        need(original['header'][1]==1 and set(original['symbols'])=={'.symtab'},'original relocatable object')
        exports={s['name']:s for s in original['symbols']['.symtab'] if s['info']==18 and s['section']!=0}
        need(exports==row['exports'] and exports and not (set(exports)&all_export_names),'exact distinct exports')
        all_export_names.update(exports)
        relocations=actual_relocations(original)
        need(relocations==row['metadata']['relocations'],'all actual RELA records match fixed graph')
        starts={definitions[name]['value']-s['value'] for name,s in exports.items()}
        need(len(starts)==1,'each original export agrees on object base')
        base=starts.pop();text=original['sections']['.text']['data']
        need(identity(text)==row['text'],'whole original text identity')
        patched=bytearray(text);offsets=set()
        for relocation in relocations:
            offset,name=relocation['offset'],relocation['name']
            need(name in definitions and not (set(range(offset,offset+4))&offsets),'unique defined CALL operand')
            offsets.update(range(offset,offset+4))
            target=definitions[name]['value'];displacement=target-(base+offset+4)
            need(-(1<<31)<=displacement<(1<<31),'signed rel32 displacement')
            patched[offset:offset+4]=struct.pack('<i',displacement)
            rewrites.append(dict(caller=row['label'],name=name,operand_address=base+offset,target=target,
                before_hex=text[offset:offset+4].hex(),after_hex=patched[offset:offset+4].hex()))
        at=base-text_base
        need(0<=at and at+len(text)<=len(whole_text) and whole_text[at:at+len(text)]==bytes(patched),
             'whole original text preserved except exact declared CALL operands')
        for name,symbol in exports.items():
            actual=definitions[name]
            need(actual['value']==base+symbol['value'] and actual['size']==symbol['size'],'original export extent')
        for name,section in original['sections'].items():
            if name.startswith('.hia.'):
                metadata.setdefault(name,bytearray()).extend(section['data'])
        spans.append(dict(label=row['label'],base=base,end=base+len(text),
            original_text=identity(text),linked_text=identity(bytes(patched))))
        object_rows.append(dict(label=row['label'],identity=row['identity'],exports=list(exports),relocations=len(relocations)))
    spans.sort(key=lambda row:row['base'])
    need(all_export_names==set(definitions) and len(definitions)==111,'all 111 public linked symbols')
    need(spans==report['bound_object_texts'] and rewrites==report['bound_CALL_relocations']
         and len(rewrites)==report['actual_external_CALL_relocations']==136,'all 99 texts and 136 CALLs reproduced')
    need(spans[0]['base']==text_base and spans[-1]['end']==text_base+len(whole_text)
         and all(a['end']<=b['base'] and b['base']-a['end']<16 for a,b in zip(spans,spans[1:])),
         'complete disjoint text spans')
    gaps=[dict(start=a['end'],end=b['base'],hex=whole_text[a['end']-text_base:b['base']-text_base].hex())
        for a,b in zip(spans,spans[1:]) if a['end']!=b['base']]
    need(gaps==report['linker_alignment_gaps'],'all original linker gap bytes')
    bound_metadata={}
    for name,data in metadata.items():
        need(bytes(data)==sections[name]['data'],'complete ordered metadata concatenation')
        bound_metadata[name]=identity(bytes(data))
    need(bound_metadata==report['bound_metadata_sections'],'all linked metadata identities')
    need(set(ROOTS)<=set(definitions) and len(ROOTS)==13,'thirteen requested fixed entry symbols')
    for role,label in NEW_LABELS.items():
        need(next(row for row in object_rows if row['label']==label)['identity']
             ==NEW_OBJECT_IDS[role],'fixed new original-e8f compiled object')
    need(next(row for row in object_rows if row['label']=='brk-mlock-admission')['identity']['git_blob']
         =='f26060c7d55175f8a62b058f0108c8ca0849ddf9','fixed new ordinary object')
    need(next(row for row in object_rows if row['label']=='linux-may-expand-vm')['identity']['git_blob']
         =='8045167630280be8937181c37ae669a9b28f1a77','fixed new may_expand_vm object')
    for label,profile,digest in ACCOUNTING_OBJECTS:
        need(next(row for row in object_rows if row['label']==label)['identity']['sha256']==digest,
             'fixed appended original accounting object')
    actual_files={p.relative_to(args.link_directory).as_posix() for p in args.link_directory.rglob('*') if p.is_file()}
    need(len(report['artifacts'])==158 and len(actual_files)==159
         and actual_files==set(report['artifacts'])|{'report.json'},
         'complete159 original analysis artifact inventory')
    artifact_modes={}
    for name,expected in report['artifacts'].items():
        artifact=read(args.link_directory/name,ledger)
        need(identity(artifact)=={k:expected[k] for k in ('bytes','sha256','git_blob')}
             and ((args.link_directory/name).stat().st_mode&0o777)==expected['mode'],
             'all original analysis artifacts reread with original modes')
        artifact_modes[str((args.link_directory/name).resolve())]=expected['mode']
    return image,dict(status='PASS',whole_image=identity(image_raw),whole_text=identity(whole_text),
        object_count=99,public_exports=111,import_record_count=96,actual_CALL_relocations=136,
        retained_prior_objects=97,replaced_prior_objects=1,appended_objects=1,retained_accounting_objects=2,
        graph_parent=identity(parent_raw),graph_parent_review=identity(parent_review_raw),
        original_e8f_compiler_receipts=compiler_receipts,independent_object_reviews=object_reviews,
        new_object_lineage=new_lineage,original_graph_files_reread=159,
        original_graph_artifact_modes=artifact_modes,
        independent_link_review=identity(review_raw),
        bound_object_texts=spans,bound_CALL_relocations=rewrites,bound_metadata_sections=bound_metadata,
        linker_gaps=gaps,original_objects=object_rows,entry_addresses={name:definitions[name]['value'] for name in ROOTS},
        link_adapter_source_review='One fixed historical ld process; this checker did not import or run its adapter.',
        historical_static_linker_calls=1,new_static_linker_calls=0)


def load_original_model(args, ledger):
    raw=read(args.views_helper,ledger,sha=HELPER_SHA,blob=HELPER_BLOB)
    module_name='_shared_frame_verified_views_stack_helper'
    need(module_name not in sys.modules,'fixed helper module namespace unused')
    module=types.ModuleType(module_name);module.__file__=str(args.views_helper.resolve())
    sys.modules[module_name]=module
    try:
        # The exact already-reviewed helper imports standard-library tooling only.
        # Its main and subprocess-using functions are never called here.
        exec(compile(raw,str(args.views_helper), 'exec',dont_inherit=True,optimize=0),module.__dict__)
        need(module.ANALYZER_BLOB==ANALYZER_BLOB and module.POLICY_BLOB==POLICY_BLOB,
             'original Analyzer and policy pins')
        model,provenance=module.load_analyzer(args.analyzer,ledger)
    finally:
        del sys.modules[module_name]
    need(read(args.views_helper,ledger)==raw,'same executed helper Python source bytes')
    policy_raw=read(args.policy,ledger,blob=POLICY_BLOB);policy=json.loads(policy_raw)
    need(policy['schema']=='heptakernel.disk-init-boot-stack-abi.v1'
         and policy['minimum_capacity_multiple']==3 and policy['additional_reserve_bytes']==4096
         and policy['separate_stack_bytes']==dict(fault=16384,irq=262144,syscall=262144)
         and policy['synchronous_only'] is True and policy['full_linux_acceptance']=='HOLD',
         'unchanged original synchronous policy')
    provenance.update(helper_source=ledger[str(args.views_helper.resolve())],
        helper_loaded_from_same_verified_raw_bytes=True,helper_main_invoked=False,
        helper_decode_function_invoked=False,helper_analysis_AST_compilations=1,
        instruction_allowlist_changed=False,analyzer_source_changed=False,
        policy_source=ledger[str(args.policy.resolve())])
    return model,provenance,policy


def read_disassembly(args,image,model,ledger,output):
    raw=read(args.inspection_directory/'report.json',ledger,sha=INSPECTION_REPORT_SHA);receipt=json.loads(raw)
    need(receipt['schema']==INSPECTION_SCHEMA and receipt['status']=='PASS'
         and receipt['readonly_objdump_process_starts']==1 and receipt['complete_observation_readback'] is True,
         'one complete immutable objdump observation')
    image_raw=read(args.inspection_directory/'inputs/analysis.elf',ledger,sha=IMAGE_SHA)
    tool_raw=read(args.inspection_directory/'inputs/objdump',ledger,sha=OBJDUMP_SHA)
    observer=read(args.inspection_directory/'inputs/observer.py',ledger,blob=INSPECTOR_BLOB)
    graph_raw=read(args.inspection_directory/'inputs/graph-report.json',ledger,sha=LINK_REPORT_SHA)
    review_raw=read(args.inspection_directory/'inputs/graph-independent-review.json',ledger,sha=LINK_REVIEW_SHA)
    need(receipt['graph']==receipt['snapshots']['graph']==identity(graph_raw)
         and receipt['independent_graph_review']==receipt['snapshots']['graph_review']==identity(review_raw)
         and receipt[INSPECTION_OBJECTS_FIELD]==NEW_OBJECT_IDS,
         'observation bound to the same reviewed new99 graph and two new actual objects')
    need(receipt['image']==receipt['snapshots']['image']==identity(image_raw)
         and receipt['objdump']==receipt['snapshots']['tool']==identity(tool_raw)
         and receipt['observer']==receipt['snapshots']['observer']==identity(observer),
         'complete observed input identities')
    need(receipt['command']['argv']==[
        '/usr/bin/x86_64-linux-gnu-objdump','-d','-z','-w','-M','intel','--insn-width=16',
        '--section=.text',str((args.inspection_directory/'inputs/analysis.elf').resolve())]
         and receipt['command']['environment']==dict(PATH='',LC_ALL='C')
         and receipt['command']['exit_code']==0,'fixed read-only command record')
    for key in ('compiler_invocations','linker_invocations','subject_entries','native_libraries_loaded',
                'source_interpreter_entries','provider_entries','prelink_entries','guest_executions'):
        need(receipt[key]==0,'observation no-entry boundary')
    stdout=read(args.inspection_directory/'objdump.stdout',ledger)
    stderr=read(args.inspection_directory/'objdump.stderr',ledger)
    need(identity(stdout)==receipt['stdout'] and identity(stderr)==receipt['stderr'] and not stderr,
         'full original disassembly streams')
    section=image['sections']['.text'];text,base=section['data'],section['address']
    need(parse_elf(image_raw)['sections']['.text']['data']==text,'observed complete text is bound image text')
    cursor=base;decoded={};mnemonics=Counter();record_hash=hashlib.sha256()
    destination=output/'decoded-instructions.jsonl'
    with destination.open('xb') as out:
        for line in stdout.decode('ascii').splitlines():
            match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
            if not match:
                continue
            address,octets=int(match[1],16),bytes.fromhex(match[2])
            rendered=match[3].split('#',1)[0].strip();parts=rendered.split(None,1)
            need(address==cursor and 0<len(octets)<=15 and parts
                 and text[address-base:address-base+len(octets)]==octets,
                 'complete instruction boundary/byte coverage')
            operation,operands=parts[0],parts[1] if len(parts)==2 else ''
            decoded[address]=model['Instruction'](address,octets,operation,operands)
            mnemonics[operation]+=1;cursor+=len(octets)
            row=json.dumps(dict(address=address,raw_hex=octets.hex(),operation=operation,operands=operands),
                           sort_keys=True,separators=(',',':')).encode()+b'\n'
            out.write(row);record_hash.update(row)
    destination.chmod(0o600)
    need(cursor==base+len(text),'complete original image text decoded')
    serialized=read(destination,ledger)
    need(hashlib.sha256(serialized).hexdigest()==record_hash.hexdigest(), 'full decoded transcript readback')
    return decoded,dict(observation_receipt=identity(raw),historical_readonly_objdump_processes=1,
        new_tool_processes_in_this_analysis=0,complete_text_bytes=len(text),text_base=base,
        decoded_instruction_count=len(decoded),decoded_mnemonics=dict(sorted(mnemonics.items())),
        complete_original_image_text_covered=True,decoded_transcript=ledger[str(destination.resolve())],
        ordinary_mnemonics_and_operands_trust_recorded_objdump=True,
        independent_full_machine_value_semantics_proved=False)


def analyze_roots(decoded,binding,model,policy):
    object_spans=binding['bound_object_texts'];spans=[(r['base'],r['end']) for r in object_spans]
    starts=[r['base'] for r in object_spans]
    def object_at(address):
        index=bisect_right(starts,address)-1
        return object_spans[index] if index>=0 and address<object_spans[index]['end'] else None
    direct_calls={};branches=[];padding=[];outside_controls=[]
    for address,instruction in sorted(decoded.items()):
        owner=object_at(address)
        if owner is None:
            padding.append(address)
            need(instruction.operation in ('nop','cs','xchg','data16'), 'non-padding decoded linker gap')
            continue
        need(instruction.following<=owner['end'],'instruction crosses original object text end')
        if instruction.operation in ('call','jmp',*model['CONDITIONAL']):
            try:
                target=model['direct_target'](instruction)
            except model['ProofError'] as error:
                # The complete retained graph contains the independent syscall
                # capture/architectural route. It is decoded and byte-bound, but
                # not one of these three requested entry closures. Do not model
                # its indirect transfer: the unchanged Analyzer will refuse if
                # any requested root reaches it; the postcheck also enforces
                # that every such recorded address is outside those closures.
                outside_controls.append(dict(address=address,operation=instruction.operation,
                    operands=instruction.operands,raw_hex=instruction.raw.hex(),
                    object=owner['label'],unmodified_model_refusal=str(error)))
                continue
            need(target in decoded and object_at(target) is not None,'direct target in bound text at instruction boundary')
            row=dict(address=address,target=target,object=owner['label'],operation=instruction.operation,
                     raw_hex=instruction.raw.hex())
            if instruction.operation=='call':
                direct_calls[address]=row
            else:
                need(object_at(target)['label']==owner['label'],'branch leaves original object')
                branches.append(row)
        elif instruction.operation.startswith('j') or instruction.operation in ('loop','loope','loopne','callq'):
            outside_controls.append(dict(address=address,operation=instruction.operation,object=owner['label']))
    relocations=binding['bound_CALL_relocations']
    for row in relocations:
        actual=direct_calls.get(row['operand_address']-1)
        need(actual is not None and actual['target']==row['target'] and actual['object']==row['caller'],
             'all 130 linked external CALL encodings independently decoded')
    analyzer=model['Analyzer'](decoded,spans,{},None,262144)
    roots={}
    for name,address in binding['entry_addresses'].items():
        roots[name]=analyzer.function(address)
    need(not analyzer.handoff_sites and not analyzer.active,'no handoff or active recursion after all roots')
    functions={key[0]:row for key,row in analyzer.functions.items()}
    need(all(mode=='native' for _,mode in analyzer.functions),'only native conditional entry mode')
    # Reconstruct instruction ownership from direct CFG edges, without changing
    # or substituting any original Analyzer stack-state rule.
    footprints={};ownership={}
    for start,row in functions.items():
        todo=[start];seen=set();calls=[];return_sites=0;traps=[]
        while todo:
            address=todo.pop()
            if address in seen:
                continue
            need(address in decoded and object_at(address)==object_at(start),'function CFG remains in its original object')
            instruction=decoded[address];seen.add(address)
            need(address not in ownership or ownership[address]==start,'reachable function instruction overlap')
            ownership[address]=start
            op=instruction.operation
            if op=='ret':
                need(instruction.raw==b'\xc3','plain return opcode');return_sites+=1;continue
            if op=='ud2':
                need(instruction.raw==b'\x0f\x0b','trap opcode');traps.append(address);continue
            if op in ('call','jmp',*model['CONDITIONAL']):
                target=model['direct_target'](instruction)
                if op=='call':
                    need(target in functions,'original Analyzer analyzed every reached call target')
                    calls.append((address,target))
                else:
                    todo.append(target)
                    if op=='jmp':
                        continue
            todo.append(instruction.following)
        need(len(seen)==row['instructions'] and return_sites==row['return_sites'], 'full original function CFG count')
        need(sorted(calls)==sorted((c['address'],c['target']) for c in row['calls']), 'all reached callsites accounted')
        for call in row['calls']:
            child=functions[call['target']]
            need(call['bound']==call['caller_debt']+8+child['bytes'],'caller debt + CALL8 + original child bound')
        footprints[start]=seen
    need(set(ownership)==analyzer.decoded_reachable,'independent reachable CFG union equals original Analyzer')
    for row in outside_controls:
        need(row['address'] not in ownership,'unsupported reachable branch cannot be qualified')
    def label(address):
        exported=[name for name,at in binding['entry_addresses'].items() if at==address]
        owner=object_at(address)
        return dict(address=address,object=owner['label'],object_offset=address-owner['base'],
                    requested_export_names=exported)
    root_reports=[]
    for name,root in roots.items():
        todo=[root['start']];closure=set()
        while todo:
            start=todo.pop()
            if start in closure:
                continue
            closure.add(start);todo.extend(c['target'] for c in functions[start]['calls'])
        reached=set().union(*(footprints[start] for start in closure))
        inclusive=root['bytes']+8
        required=inclusive*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        root_reports.append(dict(export=name,entry_address=root['start'],component_bound_bytes=root['bytes'],
            incoming_call_return_address_bytes=8,incoming_call_inclusive_bytes=inclusive,
            required_standalone_capacity_bytes=required,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
            reachable_functions=len(closure),reachable_instructions=len(reached),
            direct_call_sites=sum(len(functions[start]['calls']) for start in closure),
            trap_boundaries=sorted(reached & analyzer.trap_sites),function_entries=sorted(closure),
            longest_chain=[label(address) for address in root['chain']],
            capacities=[dict(name=kind,bytes=capacity,component_only_policy_fits=required<=capacity,
                             component_only_margin_bytes=capacity-required,full_runtime_qualified=False)
                        for kind,capacity in [('boot',65536),('syscall',262144)]],
            actual_external_caller_debt_included=False,exceptions_and_interrupts_included=False))
    annotated=[]
    for start,row in sorted(functions.items()):
        annotated.append(dict(**row,**{k:v for k,v in label(start).items() if k!='address'},
            cfg_addresses=sorted(footprints[start]),
            instruction_bytes=sum(len(decoded[a].raw) for a in footprints[start])))
    return dict(roots=root_reports,functions=annotated,
        decoded_instruction_count=len(decoded),analyzed_reachable_instructions=len(ownership),
        analyzed_reachable_functions=len(functions),analyzed_direct_call_sites=sum(len(f['calls']) for f in functions.values()),
        decoded_all_text_direct_call_sites=len(direct_calls),decoded_all_text_direct_branches=len(branches),
        linked_external_CALL_operands_bound=130,decoded_linker_padding_instructions=len(padding),
        decoded_but_unanalyzed_instructions=len(decoded)-len(ownership),
        decoded_other_control_operations_outside_analyzed_closure=outside_controls,
        trap_boundaries=[dict(address=a,raw_hex=decoded[a].raw.hex(),function=ownership[a],executed=False,
                             boundary='UD2 terminates synchronous analysis before exception entry')
                         for a in sorted(analyzer.trap_sites)],
        handoff_sites=[],analyzer_symbols={},analyzer_terminal=None,analyzer_limit=262144,
        original_instruction_subset_changed=False,original_stack_merge_rules_changed=False,
        component_stack_analysis_only=True,all_96_objects_byte_bound=True,
        all_image_instructions_decoded=True,all_image_instructions_stack_analyzed=(len(ownership)==len(decoded)),
        recursive_calls=0,unknown_reachable_stack_effects=0,inconsistent_stack_merges=0,
        assembly_caller_included=False,interrupt_nesting_included=False,
        broad_architectural_safety_qualified=False,whole_runtime_stack_qualified=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('link-directory','link-review','views-helper','analyzer','policy','inspection-directory','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve()
    pending=[item for group in (NEW_COMPILER_REPORT_IDS,NEW_OBJECT_REVIEW_IDS,
             NEW_OBJECT_IDS,NEW_CONFIG_IDS,NEW_WORKFLOW_IDS) for item in group.values()]
    need(all(set(group)==set(NEW_LABELS) for group in
             (NEW_COMPILER_REPORT_IDS,NEW_OBJECT_REVIEW_IDS,NEW_OBJECT_IDS,
              NEW_CONFIG_IDS,NEW_WORKFLOW_IDS,NEW_CI_RUNS))
         and all(isinstance(value,str) and re.fullmatch(r'[0-9a-f]{64}',value) and value!='0'*64
                 for value in (LINK_REPORT_SHA,LINK_REVIEW_SHA,IMAGE_SHA,INSPECTION_REPORT_SHA))
         and all(isinstance(value,str) and re.fullmatch(r'[0-9a-f]{40}',value) and value!='0'*40
                 for value in (LINK_DRIVER_BLOB,INSPECTOR_BLOB))
         and all(isinstance(value,str) and value.startswith('heptakernel.')
                 for value in (LINK_REVIEW_SCHEMA,INSPECTION_SCHEMA,NEW_OBJECT_REVIEW_SCHEMA))
         and isinstance(INSPECTION_OBJECTS_FIELD,str)
         and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*',INSPECTION_OBJECTS_FIELD)
         and all(isinstance(item,dict) and set(item)=={'bytes','sha256','git_blob'}
                 and type(item['bytes']) is int and item['bytes']>0
                 and isinstance(item['sha256'],str) and re.fullmatch(r'[0-9a-f]{64}',item['sha256'])
                 and item['sha256']!='0'*64
                 and isinstance(item['git_blob'],str) and re.fullmatch(r'[0-9a-f]{40}',item['git_blob'])
                 and item['git_blob']!='0'*40 for item in pending)
         and all(isinstance(item,dict) and set(item)=={'source_commit','run_id','run_attempt'}
                 and isinstance(item['source_commit'],str)
                 and re.fullmatch(r'[0-9a-f]{40}',item['source_commit'])
                 and item['source_commit']!='0'*40
                 and all(isinstance(item[key],str) and re.fullmatch(r'[1-9][0-9]*',item[key])
                         for key in ('run_id','run_attempt')) for item in NEW_CI_RUNS.values()),
         'PENDING: both actual original-e8f objects/reviews/runs and new99 graph/image/objdump identities')
    need(not output.exists(),'fresh output only')
    inputs=[args.link_directory.resolve(),args.link_review.resolve(),args.inspection_directory.resolve(),
            args.views_helper.resolve(),args.analyzer.resolve(),args.policy.resolve()]
    need(all(not output.is_relative_to(p) and not p.is_relative_to(output) for p in inputs),'output separate from inputs')
    output.mkdir(parents=True);ledger={}
    report=dict(schema='heptakernel.vm-stat-account-thirteen-component-stack.v1',status='STARTED',**NO_EXECUTION)
    receipt=output/'report.json';receipt_identity=None
    try:
        read(Path(__file__),ledger)
        image,binding=verify_link(args,ledger);report['independent_link_readback']=binding
        model,provenance,policy=load_original_model(args,ledger);report['original_analyzer']=provenance
        decoded,observation=read_disassembly(args,image,model,ledger,output);report['disassembly']=observation
        report['stack']=analyze_roots(decoded,binding,model,policy)
        need(len(report['stack']['roots'])==13 and set(binding['entry_addresses'])==set(ROOTS)
             and {r['export'] for r in report['stack']['roots']}==set(ROOTS),
             'exact thirteen requested component roots')
        need(binding['actual_CALL_relocations']==136
             and binding['object_count']==99 and binding['public_exports']==111
             and binding['import_record_count']==96,
             'exact new graph before correcting historical report labels')
        need(report['stack']['linked_external_CALL_operands_bound']==130
             and report['stack']['all_96_objects_byte_bound'] is True,
             'unchanged original analyze_roots historical reporting literals')
        report['stack']['linked_external_CALL_operands_bound']=binding['actual_CALL_relocations']
        report['stack'].pop('all_96_objects_byte_bound')
        report['stack']['all_99_objects_byte_bound']=True
        report['stack']['historical_report_literal_corrections']={
            'linked_external_CALL_operands_bound': {'from':130,'to':136},
            'all_96_objects_byte_bound': {'removed':True,'replacement':'all_99_objects_byte_bound'}}
        acceptance=[]
        for root in report['stack']['roots']:
            need(root['incoming_call_return_address_bytes']==8
                 and root['minimum_capacity_multiple']==3
                 and root['additional_reserve_bytes']==4096
                 and root['required_standalone_capacity_bytes']==
                     root['incoming_call_inclusive_bytes']*3+4096,
                 'original policy arithmetic for every root')
            boot=[c for c in root['capacities'] if c['name']=='boot']
            need(len(boot)==1 and boot[0]['bytes']==65536
                 and boot[0]['component_only_margin_bytes']==
                     65536-root['required_standalone_capacity_bytes']
                 and boot[0]['component_only_policy_fits'] is
                     (root['required_standalone_capacity_bytes']<=65536),
                 'exact original boot capacity and truthful margin')
            acceptance.append(dict(export=root['export'],
                incoming=root['incoming_call_inclusive_bytes'],
                required=root['required_standalone_capacity_bytes'],
                boot_bytes=65536,margin=boot[0]['component_only_margin_bytes'],
                fits=boot[0]['component_only_policy_fits']))
        report['thirteen_root_boot_policy_acceptance']=acceptance
        need(all(row['fits'] for row in acceptance),
             'every requested root must fit original 65536-byte boot policy')
        report['stack'].update(all_97_retained_original_objects_byte_bound=True,
            new_VM_replacement_object_byte_bound=True,new_transaction_object_byte_bound=True,
            both_existing_accounting_objects_byte_bound=True,current_first_98_roles_byte_bound=True,
            original_parent98_not_relinked=True,old_retired_object_bytes_counted_as_retained=False,
            requested_entry_count=13,original_analyze_roots_function_unchanged=True,
            old_image_addresses_or_source_stack_predictions_used=False,
            actual_runtime_shadow_stack_config_selected=False,
            live_MM_counter_capture_or_publication_qualified=False)
        report['new_readonly_tool_processes']=0;report['retained_readonly_objdump_processes']=1
        report['input_and_saved_output_identities']=dict(ledger)
        for path,row in list(ledger.items()):
            need(dict(path=path,**identity(Path(path).read_bytes()))==row,'final complete file readback: '+path)
        for path,mode in binding['original_graph_artifact_modes'].items():
            need((Path(path).stat().st_mode&0o777)==mode,'final original graph artifact mode: '+path)
        report['all_files_reread']=True;report['files_reread']=len(ledger)
        report['status']='PASS';raw=json_bytes(report)
        save(receipt,raw,{})
        need(receipt.read_bytes()==raw,'full final receipt readback')
        receipt_identity=identity(raw)
    except BaseException as error:
        report['status']='FAIL';report['error']=dict(type=type(error).__name__,message=str(error))
        cleanup=[]
        try:
            receipt.unlink(missing_ok=True)
        except BaseException as failure:
            cleanup.append('unverified receipt cleanup: '+repr(failure))
        report['input_and_saved_output_identities']=dict(ledger)
        report['secondary_failure_errors']=cleanup
        try:
            raw=json_bytes(report);save(receipt,raw,{})
            receipt_identity=identity(raw)
        except BaseException as failure:
            cleanup.append('failed receipt write/readback: '+repr(failure))
            try:
                receipt.unlink(missing_ok=True)
            except BaseException as failure:
                cleanup.append('failed receipt cleanup: '+repr(failure))
    summary=dict(status=report['status'],report=receipt_identity,subject_entries=0,
                 compiler_invocations=0,linker_invocations=0,new_tool_processes=0)
    if report['status']=='PASS':
        summary['roots']=[{k:r[k] for k in ('export','incoming_call_inclusive_bytes','required_standalone_capacity_bytes')}
                          for r in report['stack']['roots']]
    else:
        summary['error']=report['error'];summary['secondary_failure_errors']=report['secondary_failure_errors']
    print(json.dumps(summary,sort_keys=True))
    return 0 if report['status']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())

