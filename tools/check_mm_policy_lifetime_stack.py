#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only conditional stack analysis of the original three-entry lifecycle.

Uses one exact retained original object, both local and CI compile receipts,
and the unchanged original Analyzer AST. No compiler, linker, subject, native
loader, prelink entry, privileged instruction or guest executes here.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import struct
import sys
import types
import zipfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Static stack analysis requires enabled assertions')
ROOT = Path(__file__).resolve().parents[1]
LEGACY_IDENTITY = {'bytes': 43635, 'sha256': 'f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07', 'git_blob': '6e9e75f1a4e3293e481e36c28636c350fd8a39bc'}
OBJDUMP_IDENTITY = {'bytes': 396336, 'sha256': '96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f', 'git_blob': 'adf9d6cfa9d6d590a505ed5f842327a0b0a90209'}
PROFILE = json.loads(r'''{
  "abi_path": "compatibility/task-mm-policy-lifetime-abi.json",
  "abi_schema": "heptakernel.task-mm-policy-lifetime-abi.v1",
  "analysis_elf_identity": {
    "bytes": 51160,
    "git_blob": "8a31e50d82e712d1945772b0f3953e3fb6135b43",
    "sha256": "3387a384f5b864c35bfb9eb05b2d7e9f5d8b1a774ddf6a075cbebe6553800fac"
  },
  "branches": 180,
  "ci_archive": {
    "build_prefix": "build/task-mm-policy-lifetime-native/",
    "build_report_identity": {
      "bytes": 99932,
      "git_blob": "c21a6530b8f4c4266442fbfc619d8ae713398087",
      "sha256": "de188f465e8eba8718682353a22620b77c71d70f62aff36da4792695353b4a76"
    },
    "bytes": 14981361,
    "receipt_identity": {
      "bytes": 7183,
      "git_blob": "cdcbeeb7d862f8611a8b3b1a008a74f7fcabefbb",
      "sha256": "e1b3f3f7e3672cfb1da8580a3c6247ea39c887627041542d7b65950d704eee24"
    },
    "receipt_path": "build/task-mm-policy-lifetime-ci/report.json",
    "sha256": "710e61b0c9fe4310e421e37a68d67471294c6d9b6910ec13721234e1ee72cdb8",
    "source_commit": "8771a7a47eb671643df4e5fc942f5c2f2db99771"
  },
  "compile_schema": "heptakernel.task-mm-policy-lifetime-compile.v1",
  "function_starts": [
    0,
    2020,
    4937,
    6568,
    8026,
    8761,
    9772,
    10838,
    17371,
    18200,
    18400,
    18628,
    25271,
    26265,
    27149,
    28000,
    29855,
    33715,
    35567,
    35767,
    36651,
    36732,
    36833
  ],
  "instructions": 5770,
  "local_report_identity": {
    "bytes": 103170,
    "git_blob": "0e5a44137e26635d7c9a90079496e2717bfdb961",
    "sha256": "9c7a28f7c6c5e74d93bb955be06c10d67a27cfa1630f6ea5ce9fce3bc2a62044"
  },
  "local_source_call_sites": 145,
  "metadata": {
    "complete_canonical_object_layout_checked": true,
    "complete_metadata_compared": true,
    "contiguous_ordered_export_wrappers_end_text": true,
    "exports": [
      {
        "contract": 1,
        "effects": 14,
        "export_bytes": 81,
        "export_offset": 36651,
        "kind": 2,
        "metadata_call_sites": 0,
        "metadata_offset": 32,
        "name": "native_task_mm_policy_init",
        "parameters": [
          6,
          7
        ],
        "register_words": 4,
        "result": 3,
        "string_table_offset": 1,
        "symbol_index": 2
      },
      {
        "contract": 1,
        "effects": 14,
        "export_bytes": 101,
        "export_offset": 36732,
        "kind": 2,
        "metadata_call_sites": 0,
        "metadata_offset": 352,
        "name": "native_task_mm_policy_replace",
        "parameters": [
          6,
          6,
          7
        ],
        "register_words": 6,
        "result": 3,
        "string_table_offset": 28,
        "symbol_index": 3
      },
      {
        "contract": 1,
        "effects": 14,
        "export_bytes": 81,
        "export_offset": 36833,
        "kind": 2,
        "metadata_call_sites": 0,
        "metadata_offset": 672,
        "name": "native_task_mm_policy_invalidate",
        "parameters": [
          6,
          7
        ],
        "register_words": 4,
        "result": 3,
        "string_table_offset": 58,
        "symbol_index": 4
      }
    ],
    "external_relocations": 0,
    "imports": 0,
    "local_source_call_sites": 145,
    "magic": "HIALVW01",
    "metadata_bytes": 992,
    "metadata_call_sites": 0,
    "metadata_sha256": "c7ba18cba98b630cf1dadb35e3ef3ac5c27157e55fd72a262310f435d570185c",
    "records": 3,
    "symbol_count": 5,
    "text_bytes": 36914,
    "text_sha256": "bcdfa57f9ae14b6633fbb7394a87cf00b6156527b9ff7a24ccb2988c254f3687",
    "version": 1
  },
  "object_identity": {
    "bytes": 38768,
    "git_blob": "66e2192afc30fad2654c0bc33c2a52b66ecdcb78",
    "sha256": "1b9e57355b8c27de086a94d6b796aca5a32fd0957c0884896acafd79020ddc55"
  },
  "proof_path": "compatibility/task-mm-policy-lifetime-static-proof.json",
  "source_bytes": 45999,
  "source_counts": {
    "blocks": 118,
    "buffer_load_sites": 9,
    "buffer_store_sites": 2,
    "functions": 20,
    "local_call_sites": 145,
    "terminators": 118,
    "total_instructions": 828,
    "typed_cfg_edges": 116,
    "value_instructions": 710
  },
  "source_exports": [
    {
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "effects_mask": 14,
      "machine_argument_words": 4,
      "name": "native_task_mm_policy_init",
      "parameters": [
        "readbuf",
        "mutbuf"
      ],
      "parameters_type_ids": [
        6,
        7
      ],
      "result": "u32",
      "result_type_id": 3,
      "root_bytes": [
        320,
        352
      ],
      "view_contract": 1
    },
    {
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "effects_mask": 14,
      "machine_argument_words": 6,
      "name": "native_task_mm_policy_replace",
      "parameters": [
        "readbuf",
        "readbuf",
        "mutbuf"
      ],
      "parameters_type_ids": [
        6,
        6,
        7
      ],
      "result": "u32",
      "result_type_id": 3,
      "root_bytes": [
        320,
        352,
        352
      ],
      "view_contract": 1
    },
    {
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "effects_mask": 14,
      "machine_argument_words": 4,
      "name": "native_task_mm_policy_invalidate",
      "parameters": [
        "readbuf",
        "mutbuf"
      ],
      "parameters_type_ids": [
        6,
        7
      ],
      "result": "u32",
      "result_type_id": 3,
      "root_bytes": [
        352,
        352
      ],
      "view_contract": 1
    }
  ],
  "source_function_names": [
    "native_task_mm_policy_init",
    "native_task_mm_policy_replace",
    "native_task_mm_policy_invalidate",
    "mpl_live_record_valid",
    "mpl_target_zero",
    "mpl_expected_matches_current",
    "mpl_proposed_ledger_matches",
    "mpl_payload_continuity",
    "mpl_copy_proposed",
    "mpl_ledger_word",
    "mpl_ledger_zero",
    "mpl_ledger_valid",
    "tw_zero",
    "tw_read",
    "tw_write",
    "mm_policy_payload_format_validate",
    "mm_policy_observations_validate",
    "mm_policy_brk_valid_state",
    "mm_policy_read_word",
    "brk_read_word"
  ],
  "source_path": "src/task_mm_policy_lifetime.hepta",
  "source_pins": {
    ".github/workflows/native-hia-task-mm-policy-lifetime.yml": {
      "bytes": 23017,
      "git_blob": "fe92e6c42b6891080db286166730cc4284f8bd83",
      "sha256": "13b011a07f8a8c5bbcfb12c41e8c9c04d8cdb19902224321a2177caf09a96099"
    },
    "compatibility/disk-init-brk-plan-abi.json": {
      "bytes": 8553,
      "git_blob": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e",
      "sha256": "22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1"
    },
    "compatibility/disk-init-elf-accounting-abi.json": {
      "bytes": 10136,
      "git_blob": "a99484286d24d7c8a8a65c470ea187e4677856f3",
      "sha256": "91693f06872285b0a6fa23bbe5aba4e1f64914ef94d120c62c0603ee9963cd07"
    },
    "compatibility/disk-init-exit-publish-abi.json": {
      "bytes": 2040,
      "git_blob": "53846bd15d75648c3eaea9d0e3de4e8abd656353",
      "sha256": "478f19f11d7f58839c66dae26e2e47c1c95928b0ea20fc17ae1ea8b7faf71121"
    },
    "compatibility/disk-init-mm-policy-payload-abi.json": {
      "bytes": 18569,
      "git_blob": "c00260d0697caa0fe2ad576f0b0d31c4e53c1169",
      "sha256": "e0dda8e18f5153f7c40e40bb37113964b24be8fb8ac05e936b63418ed56bb303"
    },
    "compatibility/disk-init-shared-vm-coordinator-contract.json": {
      "bytes": 10785,
      "git_blob": "80652761c06583c9b2c590777d1b789b06f7a1c4",
      "sha256": "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c"
    },
    "compatibility/disk-init-shared-vm-v2.json": {
      "bytes": 3484,
      "git_blob": "c105b91ba8ba7ee3dadf2f460b0ae74981a3969a",
      "sha256": "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a"
    },
    "compatibility/disk-init-user-context-abi.json": {
      "bytes": 3203,
      "git_blob": "2c000c03318e167ca5d43b0ce44298250f16b912",
      "sha256": "6a7f7b7f97bbec20efa2851737ac8c3f6646f075966c66566a9cfa9afc6820b5"
    },
    "compatibility/hia-link-views-toolchain-lock.json": {
      "bytes": 2823,
      "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
      "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
    },
    "compatibility/linux-source-lock.json": {
      "bytes": 2595,
      "git_blob": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
      "sha256": "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27"
    },
    "compatibility/task-mm-policy-lifetime-abi.json": {
      "bytes": 17596,
      "git_blob": "82720d408b94dd9a54ac50dc775bc2f4310383af",
      "sha256": "f55ca51533002c14be1c6b7ad06be632a959af4e0b845824e48455da5b2fb8b8"
    },
    "compatibility/task-mm-policy-lifetime-static-proof.json": {
      "bytes": 22834,
      "git_blob": "add9e164b94d2764163e53ebad4476ce8dd2199b",
      "sha256": "c71a6ff2efda2ccbd97d88ba4ea3238a194ecc908029069f5827f7ca3c988921"
    },
    "compatibility/task-terminal-wait-abi.json": {
      "bytes": 7285,
      "git_blob": "8f58387d296d8013efe3cdc8336e96a2c5e209c8",
      "sha256": "5adde66fd226165e619d8390e669c90e7f9b3f2a5e4dd84107c8d9418509b0fd"
    },
    "docs/task-mm-policy-lifetime.md": {
      "bytes": 11252,
      "git_blob": "dd58d674054060a586e5003ddfee9177e72c5b8a",
      "sha256": "1c8995ce8de9fc8b56c11937dbbfe546f9891d2475b1f310a13c3a86aa3ffa16"
    },
    "src/disk_init_brk_plan.hepta": {
      "bytes": 23253,
      "git_blob": "8e21f07008993d3a0522e86b69d9a23bc49e0f21",
      "sha256": "009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29"
    },
    "src/disk_init_mm_policy_payload.hepta": {
      "bytes": 48007,
      "git_blob": "1bac77bc92323f375e7e7fe0fe8924078b16ceb1",
      "sha256": "4ec25ede8ea0310e5cdea856f8c0c10ec143d4f9d0d908721990bb4b92f7acbb"
    },
    "src/task_mm_policy_lifetime.hepta": {
      "bytes": 45999,
      "git_blob": "3dbe4f55c5d70bc014ba256d9266e6fd17defb9b",
      "sha256": "9d28b7565d246945355a14868d102bd81ca817feb31fd1511843ad0be40a0739"
    },
    "src/task_terminal_wait.hepta": {
      "bytes": 37192,
      "git_blob": "4e3b888353dc359f717af19304c7177f189d80a3",
      "sha256": "04ad76ec065938789e4a57807cb30103e8e941d71ba31ab42022610dae3c6669"
    },
    "tools/author_task_mm_policy_lifetime.py": {
      "bytes": 67864,
      "git_blob": "f1ee74b268d4e0252c5ae0fc27791501f2ddf5e1",
      "sha256": "17b2e4146e06836d8c2ca223668d9fc9159788940bb55d06f9910566c9103e50"
    },
    "tools/bootstrap_hia_link_views.py": {
      "bytes": 8292,
      "git_blob": "d1ff192c44aea76f14f6cd563109c5f4d3919457",
      "sha256": "9d32791c14e4a71ef4751d66968099939823c44974e871ebc705194d1454434e"
    },
    "tools/check_task_mm_policy_lifetime_compile.py": {
      "bytes": 34092,
      "git_blob": "e1320072b51667dbbee48cbcbb632533986a2cfb",
      "sha256": "f2c4f0a3c3a6eba48b1d3c6f3e91463558cfc1acc6c5abb9c966e4fb66d3aa0b"
    },
    "tools/hia_link_scalar_overlay.py": {
      "bytes": 17992,
      "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275",
      "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872"
    },
    "tools/hia_link_views_overlay.py": {
      "bytes": 13305,
      "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db",
      "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b"
    },
    "tools/hia_linux_scalar_compile.py": {
      "bytes": 29153,
      "git_blob": "038dbfc4f29edbac9016a25a4f3d798b3ed589d7",
      "sha256": "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd"
    },
    "tools/hia_linux_views_compile.py": {
      "bytes": 24561,
      "git_blob": "42d654f749dea80cf8b0516838dc45495df65a36",
      "sha256": "bd4329d077b697c24a4575c74563e0458dbc79b73fedbfdad20b581101f367ad"
    }
  },
  "source_sha256": "9d28b7565d246945355a14868d102bd81ca817feb31fd1511843ad0be40a0739",
  "text_bytes": 36914,
  "text_sha256": "bcdfa57f9ae14b6633fbb7394a87cf00b6156527b9ff7a24ccb2988c254f3687",
  "trap_sites": 14
}''')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity_bytes(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def content_identity(row):
    return {key: row[key] for key in ('bytes', 'sha256', 'git_blob')}


def safe_relative(name):
    path = PurePosixPath(name)
    require(isinstance(name, str) and name == path.as_posix()
            and not path.is_absolute() and '..' not in path.parts
            and '.' not in path.parts and bool(path.parts), 'unsafe retained relative path')
    return path


def load_utilities(path):
    require(path.is_file() and not path.is_symlink(), 'regular frozen analysis source required')
    raw = path.read_bytes()
    require(identity_bytes(raw) == LEGACY_IDENTITY, 'exact previous component analyzer source')
    name = '_verified_lifetime_stack_utilities_6e9e75f1'
    require(name not in sys.modules, 'analysis namespace already present')
    module = types.ModuleType(name)
    module.__file__ = str(path.resolve())
    sys.modules[name] = module
    # Only the same verified Python analysis bytes enter compile/exec. Neither
    # original HIA nor object bytes enter a Python or native execution API.
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    require(path.read_bytes() == raw, 'analysis source changed during loading')
    return module, raw


def source_graph(raw, abi, proof):
    text = raw.decode('ascii')
    require(len(raw) == PROFILE['source_bytes']
            and hashlib.sha256(raw).hexdigest() == PROFILE['source_sha256'],
            'exact unsplit lifecycle source')
    require('\r' not in text and '\n\n' not in text and text.endswith('\n'),
            'canonical released source lines')
    names, calls, graph = [], [], {}
    current = None
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\(', line)
        if match:
            require(current is None and match[1] not in graph, 'unique complete source function')
            current = match[1]
            names.append(current)
            graph[current] = []
        elif line == 'end':
            require(current is not None, 'source function end')
            current = None
        match = re.search(r' = call\([^\n]*\) (\{[^\n]*\})$', line)
        if match:
            require(current is not None, 'source call outside function')
            attribute = json.loads(match[1])
            require(set(attribute) == {'function'} and isinstance(attribute['function'], str),
                    'exact source local-call attribute')
            callee = attribute['function']
            graph[current].append(callee)
            calls.append(dict(caller=current, callee=callee, source_line=number,
                              source_statement=line))
    require(current is None and names == PROFILE['source_function_names']
            and all(row['callee'] in graph for row in calls)
            and len(calls) == PROFILE['local_source_call_sites'] == 145,
            'complete closed original source call graph')
    inventory = proof['static_inventory']
    require(inventory['function_order'] == names and inventory['call_graph'] == graph
            and inventory['counts'] == PROFILE['source_counts']
            and inventory['exports'] == PROFILE['source_exports'], 'pinned source graph proof')
    exports = [row['name'] for row in PROFILE['source_exports']]
    require(text.splitlines()[1] == 'exports('+','.join(exports)+')', 'source export declaration order')
    require(abi['schema'] == PROFILE['abi_schema'] and abi['exports'] == PROFILE['source_exports']
            and abi['source_sha256'] == PROFILE['source_sha256'] and abi['source_bytes'] == 45999
            and abi['imports'] == [] and abi['source_structure'] == PROFILE['source_counts'],
            'three-entry frozen borrowed-view source ABI')
    require(proof['source_sha256'] == PROFILE['source_sha256']
            and proof['source_bytes'] == 45999
            and proof['machine_or_compiler_correctness_proved'] is False,
            'source proof identity and qualification boundary')
    return dict(function_names=names, exports=exports, local_call_sites=len(calls),
                external_imports=0, calls=calls, ordered_call_graph=graph,
                source_graph_executed=False)


def verify_build_report(raw, reader, names, label):
    """Recheck a retained receipt and all its snapshots using a read-only reader."""
    report = json.loads(raw)
    require(report['schema'] == PROFILE['compile_schema'] and report['status'] == 'PASS',
            'retained compile receipt schema/status')
    for key in ('subject_entries_executed', 'native_libraries_loaded', 'native_prelink_entries_executed',
                'guest_executions', 'privileged_executions'):
        require(report[key] == 0, 'retained nonexecution boundary: '+key)
    require(report['native_compilations'] == report['identical_empty_PATH_compiles']
            == report['compiler_invocation_attempts'] == 2, 'two original retained compiles')
    for key in ('complete_input_readback', 'complete_source_inventory_rechecked',
                'complete_compiler_inventory_rechecked', 'complete_artifact_inventory_rechecked',
                'command_streams_reread_unchanged', 'project_dependency_modules_loaded_from_verified_bytes'):
        require(report[key] is True, 'retained closure field: '+key)
    for key in ('runtime_activation', 'full_runtime_stack_qualified', 'full_hia_rewrite_complete',
                'execution_semantics_qualified', 'task_or_mm_authority_established',
                'kernel_lifetime_or_synchronization_implemented', 'live_snapshot_coherence_established'):
        require(report[key] is False, 'retained qualification boundary: '+key)
    require(report['full_linux_acceptance'] == 'HOLD', 'retained full-Linux boundary')
    inventory = report['artifact_inventory']
    require(len(inventory) == 79 and report['artifact_inventory_excludes'] == ['report.json']
            and set(names) == set(inventory) | {'report.json'}, 'complete retained artifact directory')
    contents = {}
    for name, expected in sorted(inventory.items()):
        safe_relative(name)
        data = reader(name)
        require(identity_bytes(data) == content_identity(expected), 'retained artifact '+name)
        contents[name] = data
    require(set(report['source_inputs']) == set(report['source_snapshots'])
            == set(PROFILE['source_pins']) and len(PROFILE['source_pins']) == 25
            and report['source_input_paths'] == sorted(PROFILE['source_pins']), 'complete source input names')
    require({name.removeprefix('inputs/source/') for name in inventory
             if name.startswith('inputs/source/')} == set(PROFILE['source_pins']),
            'no extra or missing source snapshot')
    for name, pin in PROFILE['source_pins'].items():
        data = contents['inputs/source/'+name]
        require(identity_bytes(data) == pin == content_identity(report['source_inputs'][name])
                == content_identity(report['source_snapshots'][name]), 'frozen source closure '+name)
    require(set(report['compiler_inputs']) == set(report['compiler_snapshots'])
            and len(report['compiler_inputs']) == 43
            and {name.removeprefix('inputs/views-compiler/') for name in inventory
                 if name.startswith('inputs/views-compiler/')} == set(report['compiler_inputs']),
            'complete compiler snapshot directory')
    for name, expected in report['compiler_inputs'].items():
        data = contents['inputs/views-compiler/'+name]
        require(identity_bytes(data) == content_identity(expected)
                == content_identity(report['compiler_snapshots'][name]), 'compiler snapshot '+name)
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        data = contents['inputs/views-compiler/'+name]
        require(len(data) == 810457 and hashlib.sha256(data).hexdigest()
                == '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4',
                'unchanged original compiler generation')
    require(set(report['tools']) == set(report['tool_snapshots'])
            == {'linker', 'python', 'views_compiler'}, 'complete recorded tool set')
    for name, expected in report['tools'].items():
        require(identity_bytes(contents['inputs/tools/'+name]) == content_identity(expected)
                == content_identity(report['tool_snapshots'][name]), 'recorded tool snapshot '+name)
    obj = contents['original.o']
    require(identity_bytes(obj) == PROFILE['object_identity'] == content_identity(report['original_object']),
            'exact original lifecycle object')
    require(identity_bytes(contents['analysis.elf']) == PROFILE['analysis_elf_identity']
            == content_identity(report['analysis_elf']), 'retained static link complete identity')
    require(report['metadata'] == PROFILE['metadata']
            and report['unsplit_original_source_bytes'] == 45999
            and report['original_source_export_order'] == [r['name'] for r in PROFILE['source_exports']],
            'complete three-record metadata observation')
    text_binding = report['text_binding']
    require(text_binding['original_complete_text_bytes'] == PROFILE['text_bytes']
            and text_binding['original_complete_text_sha256'] == text_binding['linked_complete_text_sha256']
                == PROFILE['text_sha256']
            and text_binding['complete_abi_bytes'] == 992
            and text_binding['complete_abi_sha256'] == PROFILE['metadata']['metadata_sha256']
            and text_binding['complete_text_identical'] is True
            and text_binding['complete_abi_identical'] is True
            and text_binding['complete_three_export_binding'] is True
            and text_binding['permitted_text_relocation_changes'] == 0
            and text_binding['subject_image_loaded'] is False, 'original complete text and ABI receipt')
    commands = report['commands']
    require(len(commands) == 3 and report['compile_runs'] == commands[:2]
            and report['link_command'] == commands[2], 'exact retained command sequence')
    for index, run in enumerate(commands):
        label_name = 'compile-'+str(index+1) if index < 2 else 'link'
        require(run['label'] == label_name and run['exit_code'] == 0 and run['started'] is True,
                'original completed command')
        for kind in ('stdout', 'stderr'):
            data = contents[label_name+'.'+kind]
            require(identity_bytes(data) == content_identity(run[kind]), 'original recorded command stream')
            require(data == (obj if index < 2 and kind == 'stdout' else b''),
                    'expected original compiler or static-link output')
        if index < 2:
            require(run['environment'] == {'PATH': ''} and run['stdin_bytes'] == 45999
                    and run['stdin_sha256'] == PROFILE['source_sha256']
                    and len(run['argv']) == 1 and run['argv'][0].endswith('/compiler-rebuilt-2'),
                    'original empty-PATH source compilation')
        else:
            require(run['environment'] == {'LC_ALL': 'C', 'PATH': ''}
                    and run['stdin_bytes'] == 0 and run['stdin_sha256'] is None
                    and run['argv'][1:9] == ['-shared', '--no-undefined', '-Bsymbolic', '-z',
                                             'noexecstack', '-e', '0', '-o'], 'retained static link command')
    prefix = 'inputs/source/'
    graph = source_graph(contents[prefix+PROFILE['source_path']],
                         json.loads(contents[prefix+PROFILE['abi_path']]),
                         json.loads(contents[prefix+PROFILE['proof_path']]))
    return obj, graph, dict(label=label, report=identity_bytes(raw), artifact_inventory_files=79,
        source_inputs=25, compiler_inputs=43, recorded_tools=3,
        original_compiler_invocations=2, original_static_links=1,
        new_compiler_invocations=0, new_linker_invocations=0,
        complete_retained_artifact_set_checked=True,
        all_source_compiler_tool_snapshots_and_command_streams_checked=True)


def verify_local(path, helpers, ledger):
    path = path.resolve()
    root = path.parent
    raw = helpers.read_bound(path, ledger)
    require(identity_bytes(raw) == PROFILE['local_report_identity'], 'exact retained local report')
    require(not any(p.is_symlink() for p in root.rglob('*')), 'retained build contains symlink')
    names = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}

    def reader(name):
        relative = safe_relative(name)
        target = root / relative
        require(target.resolve().is_relative_to(root) and not target.is_symlink(),
                'retained artifact escape')
        return helpers.read_bound(target, ledger)

    obj, graph, receipt = verify_build_report(raw, reader, names, 'retained-local-compile-only')
    receipt['report'] = ledger[str(path)]
    return obj, graph, receipt, names


def verify_ci_archive(path, local_object, local_graph, helpers, ledger):
    path = path.resolve()
    raw = helpers.read_bound(path, ledger)
    pin = PROFILE['ci_archive']
    require(len(raw) == pin['bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256'],
            'exact retained CI archive digest')
    members = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        listing = archive.infolist()
        require(len({item.filename for item in listing}) == len(listing), 'duplicate ZIP member')
        for item in listing:
            safe_relative(item.filename.rstrip('/'))
        prefix = pin['build_prefix']
        member_names = {item.filename for item in listing if not item.is_dir()}
        names = {name.removeprefix(prefix) for name in member_names if name.startswith(prefix)}

        def member(name):
            require(name in member_names, 'missing retained ZIP member')
            item = archive.getinfo(name)
            require(not item.flag_bits & 1 and ((item.external_attr >> 16) & 0o170000) != 0o120000,
                    'encrypted or symbolic-link ZIP member')
            data = archive.read(item)
            row = dict(member=name, **identity_bytes(data))
            require(name not in members or members[name] == row, 'ZIP member identity changed')
            members[name] = row
            return data

        report_raw = member(prefix+'report.json')
        require(identity_bytes(report_raw) == pin['build_report_identity'], 'exact original CI build report')
        ci_object, graph, build = verify_build_report(
            report_raw, lambda name: member(prefix+str(safe_relative(name))), names, 'retained-CI-compile-only')
        require(ci_object == local_object and graph == local_graph, 'local/CI original object and source graph equality')
        receipt_raw = member(pin['receipt_path'])
        require(identity_bytes(receipt_raw) == pin['receipt_identity'], 'exact original CI receipt')
        receipt = json.loads(receipt_raw)
        require(receipt['schema'] == 'heptakernel.task-mm-policy-lifetime-compile-ci.v1'
                and receipt['status'] == 'PASS' and receipt['source_commit'] == pin['source_commit']
                and content_identity(receipt['build_report']) == pin['build_report_identity']
                and content_identity(receipt['original_object']) == PROFILE['object_identity']
                and content_identity(receipt['analysis_elf']) == PROFILE['analysis_elf_identity']
                and receipt['metadata'] == PROFILE['metadata'], 'complete retained CI receipt identity')
        require(receipt['source_inputs'] == 25 and receipt['compiler_inputs'] == 43
                and receipt['tools'] == 3 and receipt['saved_artifacts'] == 79
                and receipt['native_compilations'] == 2 and receipt['strict_clean_git_tree'] is True
                and receipt['complete_inventory_reread'] is True
                and receipt['command_streams_reread_unchanged'] is True,
                'retained CI source/artifact closure')
        for key in ('subject_entries_executed', 'native_libraries_loaded', 'native_prelink_entries_executed',
                    'guest_executions', 'privileged_executions'):
            require(receipt[key] == 0, 'retained CI nonexecution boundary')
        for key in ('runtime_activation', 'runtime_qualified', 'task_or_mm_authority_established',
                    'kernel_lifetime_or_synchronization_implemented', 'actual_MM_identity_implemented',
                    'full_hia_rewrite_complete'):
            require(receipt[key] is False, 'retained CI qualification boundary')
        require(receipt['full_linux_acceptance'] == 'HOLD' and receipt['live_child_ledger_only'] is True,
                'retained live-child-only scope')
        require(len(members) == 81, 'all 79 build artifacts, build receipt and CI receipt inspected')
    return dict(archive=ledger[str(path)], archive_complete_digest_checked=True,
        archive_members_total=len(listing), selected_members_checked=len(members),
        selected_members=[members[name] for name in sorted(members)], build_receipt=build,
        ci_receipt=pin['receipt_identity'], source_commit=pin['source_commit'],
        local_and_CI_original_object_bytes_equal=True,
        local_and_CI_source_graphs_equal=True, selected_member_bytes_reread_with_ZIP_CRC=True,
        other_archive_members_semantically_qualified=False,
        GitHub_service_API_requeried=False,
        provenance='Supplied retained CI archive and pinned original receipts; no new CI run or service query')


def parse_original(raw):
    """Independently reconstruct the complete pinned producer's three-export ELF."""
    require(identity_bytes(raw) == PROFILE['object_identity'], 'original object identity before ELF parse')
    header = struct.Struct('<16sHHIQQQIHHHHHH')
    section = struct.Struct('<IIQQQQIIQQ')
    symbol = struct.Struct('<IBBHQQ')
    text = raw[64:64+PROFILE['text_bytes']]
    require(len(text) == PROFILE['text_bytes'] and hashlib.sha256(text).hexdigest() == PROFILE['text_sha256'],
            'complete original text')
    exports = PROFILE['metadata']['exports']
    names = b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0'
    strings = b'\0'+b''.join(row['name'].encode('ascii')+b'\0' for row in exports)
    symbols_at = (64+len(text)+7) & ~7
    strings_at = symbols_at+120
    names_at = strings_at+len(strings)
    abi_at = (names_at+len(names)+7) & ~7
    headers_at = abi_at+992
    require(len(raw) == headers_at+8*64, 'complete ELF section-header tail')
    require(raw[:64] == header.pack(b'\x7fELF\x02\x01\x01'+b'\0'*9,
        1,62,1,0,0,headers_at,0,64,0,0,64,8,4), 'entire canonical original ELF header')
    rows = [(0,)*10,
        (1,1,6,0,64,len(text),0,0,16,0),
        (7,2,0,0,symbols_at,120,3,2,8,24),
        (15,3,0,0,strings_at,len(strings),0,0,1,0),
        (23,3,0,0,names_at,len(names),0,0,1,0),
        (33,1,0,0,names_at+len(names),0,0,0,1,0),
        (49,4,0,0,abi_at,0,2,1,8,24),
        (60,1,0,0,abi_at,992,0,0,8,0)]
    require(raw[headers_at:] == b''.join(section.pack(*row) for row in rows),
            'all eight canonical section headers')
    require(raw[64+len(text):symbols_at] == b'\0'*(symbols_at-64-len(text))
            and raw[names_at+len(names):abi_at] == b'\0'*(abi_at-names_at-len(names)),
            'complete original padding')
    require(raw[strings_at:names_at] == strings and raw[names_at:names_at+len(names)] == names,
            'complete original symbol and section strings')
    expected_symbols = b'\0'*24 + symbol.pack(0,3,0,1,0,0)
    metadata = b'HIALVW01'+struct.pack('<3Q',1,3,320)
    previous_end = None
    for index, row in enumerate(exports):
        require(row['symbol_index'] == index+2 and row['metadata_offset'] == 32+index*320,
                'pinned declaration order')
        expected_symbols += symbol.pack(row['string_table_offset'],18,0,1,
                                        row['export_offset'],row['export_bytes'])
        encoded = row['name'].encode('ascii')
        params = row['parameters']
        record = struct.pack('<5Q',2,len(encoded),len(params),3,14)
        record += struct.pack('<16Q',*(params+[0]*(16-len(params))))
        record += encoded.ljust(128,b'\0')+struct.pack('<3Q',index+2,0,1)
        require(len(record) == 320, 'complete HIALVW01 record')
        metadata += record
        if previous_end is not None:
            require(previous_end == row['export_offset'], 'contiguous original wrapper spans')
        previous_end = row['export_offset']+row['export_bytes']
    require(previous_end == len(text) and len(expected_symbols) == 120
            and raw[symbols_at:strings_at] == expected_symbols, 'all five complete original symbols')
    require(len(metadata) == 992 and raw[abi_at:headers_at] == metadata
            and hashlib.sha256(metadata).hexdigest() == PROFILE['metadata']['metadata_sha256'],
            'complete 992-byte HIALVW01 metadata and reserved bytes')
    return text, dict(original_object=PROFILE['object_identity'], original_text=identity_bytes(text),
        original_metadata=identity_bytes(metadata), exports=exports, sections=rows,
        complete_object_layout_reconstructed=True, complete_symbols_and_metadata_reconstructed=True,
        source_function_count=20, appended_public_wrapper_count=3,
        external_relocations=0, external_imports=0, raw_object_mutated=False)


def analyze_scopes(decoded, text, graph, model, policy, helpers):
    starts = PROFILE['function_starts']
    require(starts == sorted(set(starts)) and starts[0] == 0 and len(starts) == 23,
            'complete fixed original function starts')
    private_starts, wrapper_starts = starts[:20], starts[20:]
    exports = PROFILE['metadata']['exports']
    require(wrapper_starts == [row['export_offset'] for row in exports],
            'all three symbol-bound wrapper starts')
    spans = list(zip(starts, starts[1:]+[len(text)]))
    ends = dict(spans)
    names = dict(zip(private_starts, graph['function_names']))
    for row in exports:
        names[row['export_offset']] = row['name']+'[SysV wrapper]'

    def owner(address):
        matches = [lo for lo, hi in spans if lo <= address < hi]
        require(len(matches) == 1, 'instruction outside fixed original function spans')
        return matches[0]

    calls, branches = [], []
    for address, insn in sorted(decoded.items()):
        current = owner(address)
        require(insn.following <= ends[current], 'instruction crosses a fixed function boundary')
        if insn.operation in ('call', 'jmp', *model['CONDITIONAL']):
            target = model['direct_target'](insn)
            require(target in decoded, 'control target is not an original instruction boundary')
            if insn.operation == 'call':
                require(target in private_starts, 'nonlocal or wrapper call target')
                calls.append(dict(address=address, target=target, caller=current,
                    caller_name=names[current], target_name=names[target], raw_hex=insn.raw.hex()))
            else:
                require(owner(target) == current, 'cross-function branch')
                branches.append(dict(address=address, target=target,
                                     operation=insn.operation, function=current))
    require(len(calls) == 148 and len(branches) == PROFILE['branches'] == 180,
            'complete direct calls and branch counts')
    correspondence = []
    for start in private_starts:
        actual = [c for c in calls if c['caller'] == start]
        expected = [c for c in graph['calls'] if c['caller'] == names[start]]
        require([c['target_name'] for c in actual] == [c['callee'] for c in expected],
                'per-function ordered source/object call sequence: '+names[start])
        for machine, source in zip(actual, expected):
            correspondence.append(dict(**machine, source_line=source['source_line'],
                source_statement=source['source_statement'], original_source=PROFILE['source_path']))
    require(len(correspondence) == 145
            and Counter((c['caller_name'],c['target_name']) for c in correspondence)
                == Counter((c['caller'],c['callee']) for c in graph['calls']),
            'complete source/object call multiplicity and sequence binding')
    wrappers = []
    for row in exports:
        wrapper_calls = [c for c in calls if c['caller'] == row['export_offset']]
        target = private_starts[graph['function_names'].index(row['name'])]
        require(len(wrapper_calls) == 1 and wrapper_calls[0]['target'] == target,
                'each original SysV wrapper calls its own source export')
        wrappers.append(wrapper_calls[0])

    def closure(initial, edges):
        visited, pending = set(), [initial]
        while pending:
            node = pending.pop()
            if node in visited:
                continue
            visited.add(node)
            pending.extend(edges.get(node, ()))
        return visited

    machine_edges = {start: [c['target'] for c in calls if c['caller'] == start] for start in starts}
    scopes, collected, covered, traps, function_owners = [], {}, set(), set(), {s: [] for s in starts}
    for export in exports:
        root = export['export_offset']
        reachable = closure(root, machine_edges)
        source_reachable = closure(export['name'], graph['ordered_call_graph'])
        require(reachable & set(wrapper_starts) == {root}
                and source_reachable == {names[s] for s in reachable if s != root},
                'source and object per-export transitive closures agree')
        # Each entry gets a fresh original Analyzer instance. No previous entry
        # can provide reachability credit, a memoized scope, or a stack budget.
        analyzer = model['Analyzer'](decoded, spans, {}, None, 262144)
        result = analyzer.function(root)
        expected_decoded = {a for a in decoded if owner(a) in reachable}
        require(set(analyzer.functions) == {(s, 'native') for s in reachable}
                and analyzer.decoded_reachable == expected_decoded,
                'complete separate per-entry function and local-CFG instruction coverage')
        require(not analyzer.handoff_sites, 'unexpected architectural handoff')
        actual_calls = {c['address'] for row in analyzer.functions.values() for c in row['calls']}
        expected_calls = {c['address'] for c in calls if c['caller'] in reachable}
        require(actual_calls == expected_calls, 'complete per-entry direct-call accounting')
        for (start, mode), row in analyzer.functions.items():
            require(mode == 'native' and (start not in collected or collected[start] == row),
                    'shared original function receives the same independent analysis')
            collected[start] = row
            function_owners[start].append(export['name'])
        covered.update(analyzer.decoded_reachable)
        traps.update(analyzer.trap_sites)
        inclusive = result['bytes']+8
        required = inclusive*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        scopes.append(dict(export=export['name'], symbol_index=export['symbol_index'],
            wrapper_start=root, wrapper_bytes=export['export_bytes'],
            component_bound_bytes=result['bytes'], incoming_call_bytes=8,
            incoming_call_inclusive_bytes=inclusive, required_standalone_capacity_bytes=required,
            minimum_capacity_multiple=3, additional_reserve_bytes=4096,
            reachable_functions=len(reachable), reachable_source_functions=len(source_reachable),
            reachable_function_starts=sorted(reachable), reachable_source_function_names=sorted(source_reachable),
            reachable_instructions=len(expected_decoded),
            reachable_text_bytes=sum(decoded[a].following-a for a in expected_decoded),
            direct_call_sites=len(expected_calls), source_call_sites=len(expected_calls)-1,
            trap_sites=sorted(analyzer.trap_sites),
            longest_chain=[dict(address=s,name=names[s]) for s in result['chain']],
            capacities=[dict(name=name,bytes=capacity,margin_bytes=capacity-required,
                component_only_policy_fits=required <= capacity, full_runtime_qualified=False)
                for name,capacity in (('boot-reference',65536),('syscall-reference',262144))],
            source_and_object_reachability_equal=True, independent_Analyzer_instance=True,
            actual_external_caller_debt_included=False, exception_entry_stack_included=False))
    require(set(collected) == set(starts) and covered == set(decoded),
            'union of three real export closures covers every function and every instruction')
    require(traps == {a for a, insn in decoded.items() if insn.raw == b'\x0f\x0b'}
            and len(traps) == PROFILE['trap_sites'] == 14, 'complete explicit UD2 boundary set')
    functions, equations = [], []
    for lo, hi in spans:
        row = collected[lo]
        frame = helpers.local_frame(lo, hi, decoded, model)
        require(row['instructions'] == sum(lo <= a < hi for a in decoded),
                'complete local function instruction count')
        bound = frame['own_frame_bytes']
        for call in row['calls']:
            child = collected[call['target']]
            require(call['caller_debt'] == frame['own_frame_bytes']
                    and call['bound'] == call['caller_debt']+8+child['bytes'],
                    'caller live frame plus return-address plus callee stack composition')
            bound = max(bound,call['bound'])
            equations.append(dict(**call,caller=lo,caller_name=names[lo],
                target_name=names[call['target']],return_address_bytes=8,
                child_bound_bytes=child['bytes'],reachable_from=function_owners[lo]))
        require(row['bytes'] == bound, 'complete per-function maximum stack equation')
        functions.append(dict(**row,name=names[lo],text_start=lo,text_end=hi,
            text_bytes=hi-lo,text_sha256=helpers.sha(text[lo:hi]),
            reachable_from=function_owners[lo],**frame))
    require(len(equations) == 148 and {c['address'] for c in equations} == {c['address'] for c in calls},
            'all original direct CALL equations accounted exactly once')
    return dict(entries=scopes,all_functions_analyzed=len(starts),
        all_source_functions_analyzed=20,all_public_wrappers_analyzed=3,
        all_instructions_analyzed=len(decoded),all_original_text_bytes=len(text),
        complete_original_direct_call_sites=148,original_source_call_sites=145,wrapper_call_sites=3,
        whole_text_is_union_of_export_closures=True,unreferenced_functions=[],
        functions=functions,calls=sorted(equations,key=lambda c:c['address']),direct_branches=branches,
        ordered_source_object_call_correspondence=correspondence,wrapper_calls=wrappers,
        trap_boundaries=[dict(address=a,function=owner(a),function_name=names[owner(a)],
            reachable_from=function_owners[owner(a)],raw_hex='0f0b',executed=False,
            boundary='Analysis stops before exception-entry stack') for a in sorted(traps)],
        maximum_entry_required_capacity_bytes=max(row['required_standalone_capacity_bytes'] for row in scopes),
        source_object_call_pairs_equal=True,source_object_call_order_equal=True,
        memory_value_semantics_proved=False,loop_termination_proved=False,
        concrete_path_feasibility_proved=False,exception_entry_stack_included=False,
        per_entry_budgets_must_not_be_summed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compile-report', type=Path, required=True)
    parser.add_argument('--ci-archive', type=Path, required=True)
    parser.add_argument('--legacy-stack-checker', type=Path,
                        default=ROOT/'tools/check_disk_init_views_component_stack.py')
    parser.add_argument('--analyzer', type=Path, default=ROOT/'tools/check_disk_init_boot_stack.py')
    parser.add_argument('--policy', type=Path, default=ROOT/'compatibility/disk-init-boot-stack-abi.json')
    parser.add_argument('--objdump', type=Path, default=Path('/usr/bin/objdump'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    created = False
    try:
        require(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode,
                'use isolated Python -I -S -B')
        require(not output.exists(), 'fresh output required')
        protected = [args.compile_report.resolve().parent, args.ci_archive.resolve(),
                     Path(__file__).resolve(),args.legacy_stack_checker.resolve(),
                     args.analyzer.resolve(),args.policy.resolve(),args.objdump.resolve()]
        require(all(not p.is_relative_to(output) and not output.is_relative_to(p) for p in protected),
                'output must not overlap retained sources or evidence')
        helpers, utilities_raw = load_utilities(args.legacy_stack_checker)
        ledger = {}
        for path in (Path(__file__).resolve(),args.legacy_stack_checker.resolve(),Path(sys.executable).resolve()):
            helpers.read_bound(path,ledger)
        obj, graph, compile_receipt, local_names = verify_local(args.compile_report,helpers,ledger)
        ci = verify_ci_archive(args.ci_archive,obj,graph,helpers,ledger)
        text, binding = parse_original(obj)
        model, loading = helpers.load_analyzer(args.analyzer.resolve(),ledger)
        policy_raw = helpers.read_bound(args.policy.resolve(),ledger)
        require(helpers.git_blob(policy_raw) == helpers.POLICY_BLOB, 'unchanged original stack policy')
        policy = json.loads(policy_raw)
        require(policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096
                and policy['separate_stack_bytes'] == {'fault':16384,'syscall':262144,'irq':262144}
                and policy['synchronous_only'] is True, 'original capacity and concurrency scope')
        objdump_raw = helpers.read_bound(args.objdump.resolve(),ledger)
        require(identity_bytes(objdump_raw) == OBJDUMP_IDENTITY, 'fixed recorded read-only objdump binary')
        output.mkdir(parents=True)
        created = True
        decoded, disassembly = helpers.decode_original(args.compile_report.resolve().parent/'original.o',
            text,PROFILE,model,args.objdump,output,ledger)
        stack = analyze_scopes(decoded,text,graph,model,policy,helpers)
        require(all(cap['component_only_policy_fits'] for row in stack['entries'] for cap in row['capacities']),
                'an entry exceeds the original standalone reference capacities')
        require(args.legacy_stack_checker.read_bytes() == utilities_raw, 'executed helper source changed')
        for name,row in sorted(ledger.items()):
            require(helpers.identity(name,Path(name).read_bytes()) == row, 'complete final byte readback: '+name)
        retained_root = args.compile_report.resolve().parent
        require(not any(p.is_symlink() for p in retained_root.rglob('*'))
                and {p.relative_to(retained_root).as_posix() for p in retained_root.rglob('*') if p.is_file()}
                    == local_names, 'retained complete directory changed during analysis')
        require({p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file()}
                == {'objdump-version.stdout','objdump-version.stderr','objdump-text.stdout',
                    'objdump-text.stderr','decoded-instructions.json'}, 'complete saved analysis output set')
        report = dict(schema='heptakernel.task-mm-policy-lifetime-component-stack.v1',status='PASS',
            scope='Separate conditional stack-allocation bounds for three exports of one exact original object',
            checker=ledger[str(Path(__file__).resolve())],
            verified_previous_component_analyzer=ledger[str(args.legacy_stack_checker.resolve())],
            analyzer_loading=loading,original_policy=ledger[str(args.policy.resolve())],
            compile_receipt=compile_receipt,retained_CI=ci,object_binding=binding,
            source_graph=graph,original_complete_text_hex=text.hex(),disassembly=disassembly,stack=stack,
            input_tool_output_inventory=list(ledger.values()),
            all_inputs_and_saved_outputs_reread_unchanged=True,
            complete_retained_directory_and_saved_output_sets_rechecked=True,
            preconditions=[
                'Exact immutable x86-64 long-mode text and a supported SysV entry with incoming RSP 8 modulo 16 and a valid return address.',
                'Sufficient canonical nonwrapping exclusively owned stack; complete stable roots obey the frozen HIA view and mutable-disjointness contract.',
                'The trusted caller stabilizes the complete live-child ledger and payload; this component does not authenticate a task, MM owner or capability.',
                'Each bound ends at ordinary RET or explicit UD2; exception, IRQ, signal and concurrent-mutation stack are outside the analysis.',
                'The real enclosing caller must add its own live frame and all architectural entry/return frames.'],
            limitations=[
                'The unchanged narrow Analyzer AST, Python, standard libraries and recorded objdump instruction rendering remain trusted.',
                'This is a conservative syntactic-CFG allocation bound, not proof of concrete path feasibility, loop termination, source-to-machine values or formal CPU semantics.',
                'Every original instruction and direct call belongs to the union of the three export closures; overlapping closures are not additional execution or coverage.',
                'The three standalone budgets are separate entry conditions and must not be summed or substituted for a whole-runtime stack proof.',
                'The retained ZIP digest and 81 selected original members are checked; other ZIP members are not semantically qualified, and no GitHub service API is requeried.',
                'The live-child metadata record does not admit default PID 1 / PPID 0, establish current MM identity, or implement lifecycle synchronization.'],
            subject_entries_executed=0,native_prelink_entries_executed=0,native_libraries_loaded=0,
            compiler_invocations=0,linker_invocations=0,guest_executions=0,privileged_executions=0,
            read_only_objdump_invocations=2,python_analysis_source_loads=1,
            python_analysis_AST_compilations=1,subject_object_mutations=0,
            live_child_ledger_only=True,task_or_mm_authority_established=False,
            kernel_lifetime_or_synchronization_implemented=False,default_PID1_owner_binding=False,
            runtime_activation=False,full_runtime_stack_qualified=False,
            full_linux_acceptance='HOLD',full_hia_rewrite_complete=False)
        raw = (json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
        receipt = output/'report.json'
        receipt.write_bytes(raw)
        require(receipt.read_bytes() == raw, 'complete final report byte readback')
        print(json.dumps(dict(status='PASS',output=str(output),report=identity_bytes(raw),
            entries=[{key:row[key] for key in ('export','component_bound_bytes',
                'incoming_call_inclusive_bytes','required_standalone_capacity_bytes',
                'reachable_functions','reachable_instructions','direct_call_sites')} for row in stack['entries']],
            all_functions=23,all_instructions=5770,all_calls=148,files_reread=len(ledger),
            CI_members_checked=ci['selected_members_checked'],subject_entries=0)))
        return 0
    except Exception as exc:
        cleanup_error = None
        if created:
            try:
                (output/'report.json').unlink(missing_ok=True)
            except Exception as cleanup:
                cleanup_error = type(cleanup).__name__+': '+str(cleanup)
        print(json.dumps(dict(status='FAILED',error=type(exc).__name__+': '+str(exc),
            unverified_report_cleanup_error=cleanup_error,subject_entries=0)))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
