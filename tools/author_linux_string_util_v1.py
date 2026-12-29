#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded Linux skip_spaces, strim, sysfs_streq and strreplace HIA source."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_string_util_v1.hepta"
ABI=ROOT/"compatibility/native-linux-string-util-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-string-util-v1-linux-source-lock.json"
LOCKED='tests/linux_reference/string_util_v1_locked'
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT='66461c4f5ff9af19bb0da7b19ce9cb6be23348e6'
BASE_TREE='c1a4fb287e2d5074062ee2323e60e34531062733'
MASK64=(1<<64)-1
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
MAX_VIEW=4096
MAX_NON_NUL=4095
PINS=json.loads('[\n  {\n    "upstream_path": "include/linux/ctype.h",\n    "bytes": 1912,\n    "sha256": "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50",\n    "git_blob": "bc95aef2219cf43437acca25f190bdf50ee54c4c"\n  },\n  {\n    "upstream_path": "include/linux/string.h",\n    "bytes": 19201,\n    "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5",\n    "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542"\n  },\n  {\n    "upstream_path": "lib/ctype.c",\n    "bytes": 1426,\n    "sha256": "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59",\n    "git_blob": "c819fe269eb2b6b60f9b70acf966307b50d45dc0"\n  },\n  {\n    "upstream_path": "lib/string.c",\n    "bytes": 18566,\n    "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497",\n    "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c"\n  },\n  {\n    "upstream_path": "lib/string_helpers.c",\n    "bytes": 25180,\n    "sha256": "674e41d0f69f197783bc6970fd887a52e2cd92ff7956ac6b2d0bb700c2969535",\n    "git_blob": "98d6ed0eaab7e9f3d54e420c404629a28b925bf4"\n  }\n]')
PARENTS=json.loads('[\n  {\n    "repository": "TrillionniumFoundation/HeptaKernel",\n    "commit": "66461c4f5ff9af19bb0da7b19ce9cb6be23348e6",\n    "upstream_path": "tools/author_linux_cmdline_helpers_v1.py",\n    "local_path": "tests/fixtures/linux_string_util_v1/typed-author-parent.py.txt",\n    "bytes": 52950,\n    "sha256": "9f2e480a6ffe14fdce25fd9e6946f0e4b763eceb177bdd43bf3986a565b07c01",\n    "git_blob": "4b6f5c713ed6141c0f923a0151d5834ff81d23e9"\n  },\n  {\n    "repository": "TrillionniumFoundation/HeptaKernel",\n    "commit": "66461c4f5ff9af19bb0da7b19ce9cb6be23348e6",\n    "upstream_path": "tests/linux_cmdline_helpers_v1_source_eval.py",\n    "local_path": "tests/fixtures/linux_string_util_v1/source-evaluator-parent.py.txt",\n    "bytes": 31760,\n    "sha256": "f54dafd647b6a4c85efc46bf24e1dada416790b198756971b07f38fe970c3bd6",\n    "git_blob": "4cbe725cdf3dbc8ba0760eed13808230eae1af90"\n  },\n  {\n    "repository": "TrillionniumFoundation/HeptaKernel",\n    "commit": "66461c4f5ff9af19bb0da7b19ce9cb6be23348e6",\n    "upstream_path": "src/linux_cmdline_helpers_v1.hepta",\n    "local_path": "tests/fixtures/linux_string_util_v1/hia-parent.hepta.txt",\n    "bytes": 19338,\n    "sha256": "9ac0bcb2e484164bc3229511c7eaf9cf06e0a1d97ddd2546edb61c1dd2f8c328",\n    "git_blob": "2310d646d162c0fbec3dbc177364542d5c36249f"\n  },\n  {\n    "repository": "TrillionniumFoundation/HeptaKernel",\n    "commit": "66461c4f5ff9af19bb0da7b19ce9cb6be23348e6",\n    "upstream_path": "tests/linux_cmdline_helpers_v1_cases.py",\n    "local_path": "tests/fixtures/linux_string_util_v1/cases-parent.py.txt",\n    "bytes": 17612,\n    "sha256": "31e9369aa5ee4e1a50b89469e242f3ec0911c251cb4545e076ee896142d70301",\n    "git_blob": "5b7d5053a518cd3c52e9582c8d1fddadb9c7b02e"\n  }\n]')
REGIONS=json.loads('[\n  {\n    "function": "skip_spaces",\n    "upstream_path": "lib/string_helpers.c",\n    "byte_offset": 19743,\n    "bytes": 92,\n    "sha256": "94e2390e696ae87bc8ac198e06bbf3f7197cbc175f8e123612e4c4d9d6e10dad",\n    "git_blob": "9862e9982156939c15bfc15b3fb9d1adcc241c3b"\n  },\n  {\n    "function": "strim",\n    "upstream_path": "lib/string_helpers.c",\n    "byte_offset": 20140,\n    "bytes": 206,\n    "sha256": "ac27a05de7860451e1cc7de97f4e0b8c844098bca191cad49e522f8f1493dd45",\n    "git_blob": "8612212b4d94450f1329f7a54d1a2c863e7251fc"\n  },\n  {\n    "function": "sysfs_streq",\n    "upstream_path": "lib/string_helpers.c",\n    "byte_offset": 20773,\n    "bytes": 251,\n    "sha256": "1c866344a35492ada95f255b9209cbd9ee539212a12426727bcbcda1a08edfee",\n    "git_blob": "cbcef12c12db7e0b7d7f8fe346ee8c792e005452"\n  },\n  {\n    "function": "strreplace",\n    "upstream_path": "lib/string_helpers.c",\n    "byte_offset": 23370,\n    "bytes": 129,\n    "sha256": "0c1d1a35eeb7e321527603be37796dfeaef48012cbf0fe42ea8591dca11343d9",\n    "git_blob": "16e21ba04e2d073c835683534a2d522c9202c839"\n  },\n  {\n    "function": "strlen",\n    "upstream_path": "lib/string.c",\n    "byte_offset": 8748,\n    "bytes": 117,\n    "sha256": "dc6f15f56588bcd027a2e43a1437c9de975f53b195918f008c0cfe4e2db304c1",\n    "git_blob": "20159f688be8c92813e2597ecf2676895793f33b"\n  }\n]')
EXPORTS=json.loads('[\n  "native_linux_skip_spaces_v1",\n  "native_linux_strim_v1",\n  "native_linux_sysfs_streq_v1",\n  "native_linux_strreplace_v1"\n]')
SIGNATURES=json.loads('{\n  "native_linux_skip_spaces_v1": [\n    "readbuf"\n  ],\n  "native_linux_strim_v1": [\n    "mutbuf"\n  ],\n  "native_linux_sysfs_streq_v1": [\n    "readbuf",\n    "readbuf"\n  ],\n  "native_linux_strreplace_v1": [\n    "mutbuf",\n    "u64",\n    "u64"\n  ],\n  "string_util_v1_first_nul_ro": [\n    "readbuf"\n  ],\n  "string_util_v1_first_nul_rw": [\n    "mutbuf"\n  ],\n  "string_util_v1_is_space": [\n    "u8"\n  ],\n  "string_util_v1_skip_ro": [\n    "readbuf",\n    "u64",\n    "u64"\n  ],\n  "string_util_v1_skip_rw": [\n    "mutbuf",\n    "u64",\n    "u64"\n  ]\n}')
EFFECTS=json.loads('{\n  "native_linux_skip_spaces_v1": [\n    "read",\n    "trap"\n  ],\n  "native_linux_strim_v1": [\n    "read",\n    "write",\n    "trap"\n  ],\n  "native_linux_sysfs_streq_v1": [\n    "read",\n    "trap"\n  ],\n  "native_linux_strreplace_v1": [\n    "read",\n    "write",\n    "trap"\n  ],\n  "string_util_v1_first_nul_ro": [\n    "read",\n    "trap"\n  ],\n  "string_util_v1_first_nul_rw": [\n    "read",\n    "trap"\n  ],\n  "string_util_v1_is_space": [],\n  "string_util_v1_skip_ro": [\n    "read",\n    "trap"\n  ],\n  "string_util_v1_skip_rw": [\n    "read",\n    "trap"\n  ]\n}')
CHANGES=json.loads('{\n  "trim-store-at-old-nul": {\n    "function": "native_linux_strim_v1",\n    "before": "  v20:usize = int.cast(terminate_end) {\\"mode\\":\\"wrap\\"}",\n    "after": "  v20:usize = int.cast(terminate_nul) {\\"mode\\":\\"wrap\\"}"\n  },\n  "replace-uses-new-selector": {\n    "function": "native_linux_strreplace_v1",\n    "before": "  v9:u8 = int.cast(initialize_old) {\\"mode\\":\\"wrap\\"}",\n    "after": "  v9:u8 = int.cast(initialize_new) {\\"mode\\":\\"wrap\\"}"\n  },\n  "sysfs-accepts-non-newline": {\n    "function": "native_linux_sysfs_streq_v1",\n    "before": "  v38:bool = compare.eq(v36,v37)",\n    "after": "  v38:bool = compare.ge(v36,v37)"\n  }\n}')
CONTRACT_BASE=json.loads('{\n  "schema": "heptakernel.native-linux-string-util-abi.v1",\n  "profile": "hepta.hia.program.disjoint.v1",\n  "result": "u64",\n  "external_imports": 0,\n  "view_length_bits": 64,\n  "input_lengths": [\n    1,\n    4096\n  ],\n  "first_NUL_required": true,\n  "strict_two_view_admission_for_sysfs": true,\n  "exports": {\n    "native_linux_skip_spaces_v1": {\n      "parameters": [\n        6\n      ],\n      "effects": 10\n    },\n    "native_linux_strim_v1": {\n      "parameters": [\n        7\n      ],\n      "effects": 14\n    },\n    "native_linux_sysfs_streq_v1": {\n      "parameters": [\n        6,\n        6\n      ],\n      "effects": 10\n    },\n    "native_linux_strreplace_v1": {\n      "parameters": [\n        7,\n        1,\n        1\n      ],\n      "effects": 14\n    }\n  },\n  "arguments": {\n    "native_linux_skip_spaces_v1": [\n      "source:readbuf"\n    ],\n    "native_linux_strim_v1": [\n      "source:mutbuf"\n    ],\n    "native_linux_sysfs_streq_v1": [\n      "left:readbuf",\n      "right:readbuf"\n    ],\n    "native_linux_strreplace_v1": [\n      "source:mutbuf",\n      "old:u64",\n      "new:u64"\n    ]\n  },\n  "register_words": {\n    "native_linux_skip_spaces_v1": 2,\n    "native_linux_strim_v1": 2,\n    "native_linux_sysfs_streq_v1": 4,\n    "native_linux_strreplace_v1": 4\n  },\n  "skip_spaces": {\n    "normal_return": "Offset of first non-whitespace byte or original first NUL.",\n    "whitespace_bytes": [\n      9,\n      10,\n      11,\n      12,\n      13,\n      32,\n      160\n    ],\n    "full_root_unchanged": true\n  },\n  "strim": {\n    "normal_return": "Offset of first non-whitespace byte in the mutated root; empty or all-whitespace input returns0.",\n    "empty_input_stores": 0,\n    "nonempty_input_stores": 1,\n    "write": "Write one zero at one past the last original non-whitespace byte, or at0 if all whitespace. With no trailing whitespace, this is a same-byte store at the original NUL.",\n    "write_order": "Complete admission, reverse suffix classification, one zero store, leading-whitespace scan of the resulting root.",\n    "preserves_leading_whitespace_bytes": true,\n    "does_not_move_bytes": true,\n    "suffix": "Every other byte retains its caller value, including bytes following the newly written NUL and the original NUL.",\n    "C_reference_requirement": "The original C all-whitespace path forms s-1. Any future original-C reference must place the argument after at least one byte of the same actual C array object and retain that prefix; -fwrapv alone does not establish this pointer-domain condition."\n  },\n  "sysfs_streq": {\n    "normal_returns": [\n      0,\n      1\n    ],\n    "case_sensitive": true,\n    "equivalence": "A==B, A==B+LF, or B==A+LF for bytes before first NUL; exactly one extra final LF byte10 is permitted.",\n    "transitive": false,\n    "CR_not_ignored": true,\n    "multiple_extra_LF_not_ignored": true,\n    "interior_LF_not_ignored": true,\n    "complete_roots_unchanged": true\n  },\n  "strreplace": {\n    "normal_return": 0,\n    "result_represents": "The original root pointer as relative offset0.",\n    "old_projection": "Low8 bits of the complete raw u64 argument.",\n    "new_projection": "Low8 bits of the complete raw u64 argument.",\n    "matching": "Only original bytes strictly before the first original NUL are eligible; old0 never matches.",\n    "stores": "One byte store per eligible match in increasing address order, including same-byte stores when old equals new.",\n    "zero_replacement": "Continue over the remaining original input after writing new0; an inserted zero does not stop processing later original bytes.",\n    "suffix": "Original first NUL and all following bytes remain unchanged."\n  },\n  "preconditions": [\n    "Every admitted view is resident for its complete declared length.",\n    "Distinct views are physically disjoint. Mutable roots are exclusive and readonly roots remain stable.",\n    "No raw-pointer overlap, concurrent mutation, fault recovery, ownership transfer or privileged operation is modeled."\n  ],\n  "admission_order": [\n    "Check every complete u64 declared view length before data access.",\n    "Scan first NUL, left before right for sysfs_streq, without writes.",\n    "Run the selected operation only after every required NUL scan succeeds."\n  ],\n  "source_bounds": {\n    "maximum_call_depth": 3,\n    "recursive_calls": 0,\n    "instruction_bounds": {\n      "native_linux_skip_spaces_v1": "45*V+512=184832",\n      "native_linux_strim_v1": "80*V+1024=328704",\n      "native_linux_sysfs_streq_v1": "40*V+512=164352",\n      "native_linux_strreplace_v1": "32*V+512=131584"\n    },\n    "V": 4096,\n    "termination": "Forward cursors strictly increase toward the original first NUL; strim\'s reverse end strictly decreases and is checked before subtraction.",\n    "shape_refusal_loads": 0,\n    "shape_refusal_stores": 0,\n    "NUL_refusal_stores": 0,\n    "all_data_access_offsets_at_or_before_original_first_NUL": true,\n    "maximum_access_offset": 4095,\n    "old_component_budgets_unchanged": true\n  },\n  "source_binding": {\n    "complete_correct_template": true,\n    "complete_three_declared_variants": true,\n    "all_instructions_and_CFG_edges_bound": true,\n    "typed_CFG_and_call_checks": true,\n    "general_unrestricted_HIA_verifier": false\n  },\n  "qualification_stage": "source_only",\n  "compiler_calls": 0,\n  "native_calls": 0,\n  "original_C_calls": 0,\n  "guest_calls": 0,\n  "subject_library_loads": 0,\n  "machine_stack_measured": false,\n  "unchanged_native_stack_budget": 65536,\n  "default_runtime_adopted": false,\n  "full_linux_acceptance": "HOLD"\n}')
CONTROL_SPECS=json.loads('[\n  {\n    "label": "shape-bypass",\n    "function": "native_linux_skip_spaces_v1",\n    "before": "  branch v5 bad_shape() admitted(source)",\n    "after": "  jump admitted(source)",\n    "typed": false\n  },\n  {\n    "label": "NUL-bypass",\n    "function": "native_linux_skip_spaces_v1",\n    "before": "  branch v8 bad_shape() scan(admitted_source,v6)",\n    "after": "  jump scan(admitted_source,v6)",\n    "typed": false\n  },\n  {\n    "label": "max-view-changed",\n    "function": "native_linux_skip_spaces_v1",\n    "before": "  v2:usize = const() {\\"value\\":4096}",\n    "after": "  v2:usize = const() {\\"value\\":4097}",\n    "typed": false\n  },\n  {\n    "label": "strim-reverse-guard-bypass",\n    "function": "native_linux_strim_v1",\n    "before": "  branch v12 last(reverse_source,reverse_nul,reverse_end) terminate(reverse_source,reverse_nul,reverse_end)",\n    "after": "  jump last(reverse_source,reverse_nul,reverse_end)",\n    "typed": false\n  },\n  {\n    "label": "replace-loop-guard-bypass",\n    "function": "native_linux_strreplace_v1",\n    "before": "  branch v12 load(check_source,check_old,check_new,check_nul,check_index) finish()",\n    "after": "  jump load(check_source,check_old,check_new,check_nul,check_index)",\n    "typed": false\n  },\n  {\n    "label": "sysfs-length-guard-bypass",\n    "function": "native_linux_sysfs_streq_v1",\n    "before": "  branch v31 newline(right_tail_right,right_tail_index) false()",\n    "after": "  jump newline(right_tail_right,right_tail_index)",\n    "typed": false\n  },\n  {\n    "label": "duplicate-block-parameter",\n    "function": "string_util_v1_first_nul_ro",\n    "before": "block check(check_captured:readbuf,check_length:usize,check_index:usize)",\n    "after": "block check(check_captured:readbuf,check_length:usize,check_index:usize,check_index:usize)",\n    "typed": true\n  },\n  {\n    "label": "SSA-collision",\n    "function": "native_linux_skip_spaces_v1",\n    "before": "  v0:usize = buffer.len(source)",\n    "after": "  source:usize = buffer.len(source)",\n    "typed": true\n  },\n  {\n    "label": "comparison-result-type",\n    "function": "native_linux_skip_spaces_v1",\n    "before": "  v3:bool = compare.lt(v0,v1)",\n    "after": "  v3:u64 = compare.lt(v0,v1)",\n    "typed": true\n  },\n  {\n    "label": "edge-arity",\n    "function": "string_util_v1_first_nul_ro",\n    "before": "  jump check(captured,v0,v1)",\n    "after": "  jump check(captured,v0)",\n    "typed": true\n  },\n  {\n    "label": "undefined-edge-operand",\n    "function": "string_util_v1_first_nul_ro",\n    "before": "  jump check(captured,v0,v1)",\n    "after": "  jump check(unknown,v0,v1)",\n    "typed": true\n  },\n  {\n    "label": "unknown-edge",\n    "function": "string_util_v1_first_nul_ro",\n    "before": "  jump check(captured,v0,v1)",\n    "after": "  jump nowhere(captured,v0,v1)",\n    "typed": true\n  },\n  {\n    "label": "unknown-callee",\n    "function": "native_linux_skip_spaces_v1",\n    "before": "\\"function\\":\\"string_util_v1_skip_ro\\"",\n    "after": "\\"function\\":\\"unknown_provider\\"",\n    "typed": true\n  },\n  {\n    "label": "readonly-effect-removed",\n    "function": "string_util_v1_first_nul_ro",\n    "before": "effects(read,trap)",\n    "after": "effects(trap)",\n    "typed": true\n  },\n  {\n    "label": "mutable-load-read-effect-removed",\n    "function": "string_util_v1_first_nul_rw",\n    "before": "effects(read,trap)",\n    "after": "effects(trap)",\n    "typed": true\n  },\n  {\n    "label": "write-effect-removed",\n    "function": "native_linux_strreplace_v1",\n    "before": "effects(read,write,trap)",\n    "after": "effects(read,trap)",\n    "typed": true\n  },\n  {\n    "label": "byte-store-width",\n    "function": "native_linux_strim_v1",\n    "before": "  v21:u8 = const()",\n    "after": "  v21:u64 = const()",\n    "typed": true\n  },\n  {\n    "label": "undefined-return",\n    "function": "string_util_v1_is_space",\n    "before": "  ret(v13)",\n    "after": "  ret(unknown)",\n    "typed": true\n  },\n  {\n    "label": "duplicate-attribute",\n    "function": "string_util_v1_is_space",\n    "before": "  v12:u64 = const() {\\"value\\":1}",\n    "after": "  v12:u64 = const() {\\"value\\":1,\\"value\\":1}",\n    "typed": true\n  },\n  {\n    "label": "out-of-range-constant",\n    "function": "string_util_v1_is_space",\n    "before": "  v12:u64 = const() {\\"value\\":1}",\n    "after": "  v12:u64 = const() {\\"value\\":18446744073709551616}",\n    "typed": true\n  },\n  {\n    "label": "select-condition-type",\n    "function": "string_util_v1_is_space",\n    "before": "  v13:u64 = select(v10,v12,v11)",\n    "after": "  v13:u64 = select(v12,v12,v11)",\n    "typed": true\n  },\n  {\n    "label": "recursive-call",\n    "function": "string_util_v1_is_space",\n    "before": "  v13:u64 = select(v10,v12,v11)",\n    "after": "  v13:u64 = call(character) {\\"function\\":\\"string_util_v1_is_space\\"}",\n    "typed": true\n  },\n  {\n    "label": "unreachable-block",\n    "function": "string_util_v1_is_space",\n    "before": "  ret(v13)\\nend\\n",\n    "after": "  ret(v13)\\nblock unused()\\n  v14:u64 = const() {\\"value\\":0}\\n  ret(v14)\\nend\\n",\n    "typed": true\n  }\n]')
EXPORT=EXPORTS[0]
VARIANTS=("correct",)+tuple(CHANGES)
SOURCE_BUDGETS={EXPORTS[0]:dict(instructions=200000,loads=8192,stores=0),EXPORTS[1]:dict(instructions=350000,loads=12288,stores=1),EXPORTS[2]:dict(instructions=200000,loads=16384,stores=0),EXPORTS[3]:dict(instructions=150000,loads=8192,stores=4095)}
CORRECT=r'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_skip_spaces_v1,native_linux_strim_v1,native_linux_sysfs_streq_v1,native_linux_strreplace_v1)
fn native_linux_skip_spaces_v1(source:readbuf) -> (u64) effects(read,trap) entry(start)
block start(source:readbuf)
  v0:usize = buffer.len(source)
  v1:usize = const() {"value":1}
  v2:usize = const() {"value":4096}
  v3:bool = compare.lt(v0,v1)
  v4:bool = compare.gt(v0,v2)
  v5:bool = bool.or(v3,v4)
  branch v5 bad_shape() admitted(source)
block admitted(admitted_source:readbuf)
  v6:u64 = call(admitted_source) {"function":"string_util_v1_first_nul_ro"}
  v7:u64 = const() {"value":18446744073709551615}
  v8:bool = compare.eq(v6,v7)
  branch v8 bad_shape() scan(admitted_source,v6)
block scan(scan_source:readbuf,scan_nul:u64)
  v9:u64 = const() {"value":0}
  v10:u64 = call(scan_source,v9,scan_nul) {"function":"string_util_v1_skip_ro"}
  ret(v10)
block bad_shape()
  v11:u64 = const() {"value":18446744073709551360}
  ret(v11)
end
fn native_linux_strim_v1(source:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(source:mutbuf)
  v0:usize = buffer.len(source)
  v1:usize = const() {"value":1}
  v2:usize = const() {"value":4096}
  v3:bool = compare.lt(v0,v1)
  v4:bool = compare.gt(v0,v2)
  v5:bool = bool.or(v3,v4)
  branch v5 bad_shape() admitted(source)
block admitted(admitted_source:mutbuf)
  v6:u64 = call(admitted_source) {"function":"string_util_v1_first_nul_rw"}
  v7:u64 = const() {"value":18446744073709551615}
  v8:bool = compare.eq(v6,v7)
  branch v8 bad_shape() nonempty(admitted_source,v6)
block nonempty(nonempty_source:mutbuf,nonempty_nul:u64)
  v9:u64 = const() {"value":0}
  v10:bool = compare.eq(nonempty_nul,v9)
  branch v10 empty() reverse(nonempty_source,nonempty_nul,nonempty_nul)
block reverse(reverse_source:mutbuf,reverse_nul:u64,reverse_end:u64)
  v11:u64 = const() {"value":0}
  v12:bool = compare.gt(reverse_end,v11)
  branch v12 last(reverse_source,reverse_nul,reverse_end) terminate(reverse_source,reverse_nul,reverse_end)
block last(last_source:mutbuf,last_nul:u64,last_end:u64)
  v13:u64 = const() {"value":1}
  v14:u64 = int.sub.wrap(last_end,v13)
  v15:usize = int.cast(v14) {"mode":"wrap"}
  v16:u8 = buffer.load(last_source,v15)
  v17:u64 = call(v16) {"function":"string_util_v1_is_space"}
  v18:u64 = const() {"value":0}
  v19:bool = compare.ne(v17,v18)
  branch v19 reverse(last_source,last_nul,v14) terminate(last_source,last_nul,last_end)
block terminate(terminate_source:mutbuf,terminate_nul:u64,terminate_end:u64)
  v20:usize = int.cast(terminate_end) {"mode":"wrap"}
  v21:u8 = const() {"value":0}
  _ = buffer.store(terminate_source,v20,v21)
  v22:u64 = const() {"value":0}
  v23:u64 = call(terminate_source,v22,terminate_end) {"function":"string_util_v1_skip_rw"}
  ret(v23)
block empty()
  v24:u64 = const() {"value":0}
  ret(v24)
block bad_shape()
  v25:u64 = const() {"value":18446744073709551360}
  ret(v25)
end
fn native_linux_sysfs_streq_v1(left:readbuf,right:readbuf) -> (u64) effects(read,trap) entry(start)
block start(left:readbuf,right:readbuf)
  v0:usize = buffer.len(left)
  v1:usize = buffer.len(right)
  v2:usize = const() {"value":1}
  v3:usize = const() {"value":4096}
  v4:bool = compare.lt(v0,v2)
  v5:bool = compare.gt(v0,v3)
  v6:bool = compare.lt(v1,v2)
  v7:bool = compare.gt(v1,v3)
  v8:bool = bool.or(v4,v5)
  v9:bool = bool.or(v6,v7)
  v10:bool = bool.or(v8,v9)
  branch v10 bad_shape() left_nul(left,right)
block left_nul(left_nul_left:readbuf,left_nul_right:readbuf)
  v11:u64 = call(left_nul_left) {"function":"string_util_v1_first_nul_ro"}
  v12:u64 = const() {"value":18446744073709551615}
  v13:bool = compare.eq(v11,v12)
  branch v13 bad_shape() right_nul(left_nul_left,left_nul_right,v11)
block right_nul(right_nul_left:readbuf,right_nul_right:readbuf,right_nul_left_length:u64)
  v14:u64 = call(right_nul_right) {"function":"string_util_v1_first_nul_ro"}
  v15:u64 = const() {"value":18446744073709551615}
  v16:bool = compare.eq(v14,v15)
  branch v16 bad_shape() initialize(right_nul_left,right_nul_right,right_nul_left_length,v14)
block initialize(initialize_left:readbuf,initialize_right:readbuf,initialize_left_length:u64,initialize_right_length:u64)
  v17:u64 = const() {"value":0}
  jump check(initialize_left,initialize_right,initialize_left_length,initialize_right_length,v17)
block check(check_left:readbuf,check_right:readbuf,check_left_length:u64,check_right_length:u64,check_index:u64)
  v18:bool = compare.lt(check_index,check_left_length)
  v19:bool = compare.lt(check_index,check_right_length)
  v20:bool = bool.and(v18,v19)
  branch v20 compare(check_left,check_right,check_left_length,check_right_length,check_index) lengths(check_left,check_right,check_left_length,check_right_length,check_index)
block compare(compare_left:readbuf,compare_right:readbuf,compare_left_length:u64,compare_right_length:u64,compare_index:u64)
  v21:usize = int.cast(compare_index) {"mode":"wrap"}
  v22:u8 = buffer.load(compare_left,v21)
  v23:u8 = buffer.load(compare_right,v21)
  v24:bool = compare.eq(v22,v23)
  v25:u64 = const() {"value":1}
  v26:u64 = int.add.wrap(compare_index,v25)
  branch v24 check(compare_left,compare_right,compare_left_length,compare_right_length,v26) false()
block lengths(lengths_left:readbuf,lengths_right:readbuf,lengths_left_length:u64,lengths_right_length:u64,lengths_index:u64)
  v27:bool = compare.eq(lengths_left_length,lengths_right_length)
  branch v27 true() shorter(lengths_left,lengths_right,lengths_left_length,lengths_right_length,lengths_index)
block shorter(shorter_left:readbuf,shorter_right:readbuf,shorter_left_length:u64,shorter_right_length:u64,shorter_index:u64)
  v28:bool = compare.lt(shorter_left_length,shorter_right_length)
  branch v28 right_tail(shorter_right,shorter_right_length,shorter_index) left_tail(shorter_left,shorter_left_length,shorter_index)
block right_tail(right_tail_right:readbuf,right_tail_length:u64,right_tail_index:u64)
  v29:u64 = const() {"value":1}
  v30:u64 = int.add.wrap(right_tail_index,v29)
  v31:bool = compare.eq(v30,right_tail_length)
  branch v31 newline(right_tail_right,right_tail_index) false()
block left_tail(left_tail_left:readbuf,left_tail_length:u64,left_tail_index:u64)
  v32:u64 = const() {"value":1}
  v33:u64 = int.add.wrap(left_tail_index,v32)
  v34:bool = compare.eq(v33,left_tail_length)
  branch v34 left_newline(left_tail_left,left_tail_index) false()
block newline(newline_source:readbuf,newline_index:u64)
  v35:usize = int.cast(newline_index) {"mode":"wrap"}
  v36:u8 = buffer.load(newline_source,v35)
  v37:u8 = const() {"value":10}
  v38:bool = compare.eq(v36,v37)
  branch v38 true() false()
block left_newline(left_newline_source:readbuf,left_newline_index:u64)
  v42:usize = int.cast(left_newline_index) {"mode":"wrap"}
  v43:u8 = buffer.load(left_newline_source,v42)
  v44:u8 = const() {"value":10}
  v45:bool = compare.eq(v43,v44)
  branch v45 true() false()
block true()
  v39:u64 = const() {"value":1}
  ret(v39)
block false()
  v40:u64 = const() {"value":0}
  ret(v40)
block bad_shape()
  v41:u64 = const() {"value":18446744073709551360}
  ret(v41)
end
fn native_linux_strreplace_v1(source:mutbuf,old:u64,new:u64) -> (u64) effects(read,write,trap) entry(start)
block start(source:mutbuf,old:u64,new:u64)
  v0:usize = buffer.len(source)
  v1:usize = const() {"value":1}
  v2:usize = const() {"value":4096}
  v3:bool = compare.lt(v0,v1)
  v4:bool = compare.gt(v0,v2)
  v5:bool = bool.or(v3,v4)
  branch v5 bad_shape() admitted(source,old,new)
block admitted(admitted_source:mutbuf,admitted_old:u64,admitted_new:u64)
  v6:u64 = call(admitted_source) {"function":"string_util_v1_first_nul_rw"}
  v7:u64 = const() {"value":18446744073709551615}
  v8:bool = compare.eq(v6,v7)
  branch v8 bad_shape() initialize(admitted_source,admitted_old,admitted_new,v6)
block initialize(initialize_source:mutbuf,initialize_old:u64,initialize_new:u64,initialize_nul:u64)
  v9:u8 = int.cast(initialize_old) {"mode":"wrap"}
  v10:u8 = int.cast(initialize_new) {"mode":"wrap"}
  v11:u64 = const() {"value":0}
  jump check(initialize_source,v9,v10,initialize_nul,v11)
block check(check_source:mutbuf,check_old:u8,check_new:u8,check_nul:u64,check_index:u64)
  v12:bool = compare.lt(check_index,check_nul)
  branch v12 load(check_source,check_old,check_new,check_nul,check_index) finish()
block load(load_source:mutbuf,load_old:u8,load_new:u8,load_nul:u64,load_index:u64)
  v13:usize = int.cast(load_index) {"mode":"wrap"}
  v14:u8 = buffer.load(load_source,v13)
  v15:bool = compare.eq(v14,load_old)
  branch v15 replace(load_source,load_old,load_new,load_nul,load_index,v13) advance(load_source,load_old,load_new,load_nul,load_index)
block replace(replace_source:mutbuf,replace_old:u8,replace_new:u8,replace_nul:u64,replace_index:u64,replace_offset:usize)
  _ = buffer.store(replace_source,replace_offset,replace_new)
  jump advance(replace_source,replace_old,replace_new,replace_nul,replace_index)
block advance(advance_source:mutbuf,advance_old:u8,advance_new:u8,advance_nul:u64,advance_index:u64)
  v16:u64 = const() {"value":1}
  v17:u64 = int.add.wrap(advance_index,v16)
  jump check(advance_source,advance_old,advance_new,advance_nul,v17)
block finish()
  v18:u64 = const() {"value":0}
  ret(v18)
block bad_shape()
  v19:u64 = const() {"value":18446744073709551360}
  ret(v19)
end
fn string_util_v1_first_nul_ro(captured:readbuf) -> (u64) effects(read,trap) entry(start)
block start(captured:readbuf)
  v0:usize = buffer.len(captured)
  v1:usize = const() {"value":0}
  jump check(captured,v0,v1)
block check(check_captured:readbuf,check_length:usize,check_index:usize)
  v2:bool = compare.lt(check_index,check_length)
  branch v2 load(check_captured,check_length,check_index) absent()
block load(load_captured:readbuf,load_length:usize,load_index:usize)
  v3:u8 = buffer.load(load_captured,load_index)
  v4:u8 = const() {"value":0}
  v5:bool = compare.eq(v3,v4)
  branch v5 found(load_index) advance(load_captured,load_length,load_index)
block advance(advance_captured:readbuf,advance_length:usize,advance_index:usize)
  v6:usize = const() {"value":1}
  v7:usize = int.add.wrap(advance_index,v6)
  jump check(advance_captured,advance_length,v7)
block found(found_index:usize)
  v8:u64 = int.cast(found_index) {"mode":"wrap"}
  ret(v8)
block absent()
  v9:u64 = const() {"value":18446744073709551615}
  ret(v9)
end
fn string_util_v1_first_nul_rw(captured:mutbuf) -> (u64) effects(read,trap) entry(start)
block start(captured:mutbuf)
  v0:usize = buffer.len(captured)
  v1:usize = const() {"value":0}
  jump check(captured,v0,v1)
block check(check_captured:mutbuf,check_length:usize,check_index:usize)
  v2:bool = compare.lt(check_index,check_length)
  branch v2 load(check_captured,check_length,check_index) absent()
block load(load_captured:mutbuf,load_length:usize,load_index:usize)
  v3:u8 = buffer.load(load_captured,load_index)
  v4:u8 = const() {"value":0}
  v5:bool = compare.eq(v3,v4)
  branch v5 found(load_index) advance(load_captured,load_length,load_index)
block advance(advance_captured:mutbuf,advance_length:usize,advance_index:usize)
  v6:usize = const() {"value":1}
  v7:usize = int.add.wrap(advance_index,v6)
  jump check(advance_captured,advance_length,v7)
block found(found_index:usize)
  v8:u64 = int.cast(found_index) {"mode":"wrap"}
  ret(v8)
block absent()
  v9:u64 = const() {"value":18446744073709551615}
  ret(v9)
end
fn string_util_v1_is_space(character:u8) -> (u64) effects() entry(start)
block start(character:u8)
  v0:u8 = const() {"value":9}
  v1:u8 = const() {"value":13}
  v2:bool = compare.ge(character,v0)
  v3:bool = compare.le(character,v1)
  v4:bool = bool.and(v2,v3)
  v5:u8 = const() {"value":32}
  v6:bool = compare.eq(character,v5)
  v7:u8 = const() {"value":160}
  v8:bool = compare.eq(character,v7)
  v9:bool = bool.or(v4,v6)
  v10:bool = bool.or(v9,v8)
  v11:u64 = const() {"value":0}
  v12:u64 = const() {"value":1}
  v13:u64 = select(v10,v12,v11)
  ret(v13)
end
fn string_util_v1_skip_ro(arguments:readbuf,begin:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(arguments:readbuf,begin:u64,nul:u64)
  jump check(arguments,begin,nul)
block check(check_arguments:readbuf,check_index:u64,check_nul:u64)
  v0:bool = compare.lt(check_index,check_nul)
  branch v0 load(check_arguments,check_index,check_nul) finish(check_index)
block load(load_arguments:readbuf,load_index:u64,load_nul:u64)
  v1:usize = int.cast(load_index) {"mode":"wrap"}
  v2:u8 = buffer.load(load_arguments,v1)
  v3:u64 = call(v2) {"function":"string_util_v1_is_space"}
  v4:u64 = const() {"value":0}
  v5:bool = compare.ne(v3,v4)
  branch v5 advance(load_arguments,load_index,load_nul) finish(load_index)
block advance(advance_arguments:readbuf,advance_index:u64,advance_nul:u64)
  v6:u64 = const() {"value":1}
  v7:u64 = int.add.wrap(advance_index,v6)
  jump check(advance_arguments,v7,advance_nul)
block finish(finish_index:u64)
  ret(finish_index)
end
fn string_util_v1_skip_rw(arguments:mutbuf,begin:u64,nul:u64) -> (u64) effects(read,trap) entry(start)
block start(arguments:mutbuf,begin:u64,nul:u64)
  jump check(arguments,begin,nul)
block check(check_arguments:mutbuf,check_index:u64,check_nul:u64)
  v0:bool = compare.lt(check_index,check_nul)
  branch v0 load(check_arguments,check_index,check_nul) finish(check_index)
block load(load_arguments:mutbuf,load_index:u64,load_nul:u64)
  v1:usize = int.cast(load_index) {"mode":"wrap"}
  v2:u8 = buffer.load(load_arguments,v1)
  v3:u64 = call(v2) {"function":"string_util_v1_is_space"}
  v4:u64 = const() {"value":0}
  v5:bool = compare.ne(v3,v4)
  branch v5 advance(load_arguments,load_index,load_nul) finish(load_index)
block advance(advance_arguments:mutbuf,advance_index:u64,advance_nul:u64)
  v6:u64 = const() {"value":1}
  v7:u64 = int.add.wrap(advance_index,v6)
  jump check(advance_arguments,v7,advance_nul)
block finish(finish_index:u64)
  ret(finish_index)
end
'''
def require(condition,message):
 if not condition:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate attribute")
  result[key]=value
 return result
def fixed_inputs():
 result=[]
 for row in PINS:
  path=ROOT/LOCKED/row["upstream_path"];raw=path.read_bytes()
  require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],"Complete Linux original changed: "+row["upstream_path"])
  result.append(dict(upstream_path=row["upstream_path"],**identity(path)))
 for row in PARENTS:
  path=ROOT/row["local_path"];raw=path.read_bytes()
  require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],"Frozen donor changed: "+row["local_path"])
 for row in REGIONS:
  raw=(ROOT/LOCKED/row["upstream_path"]).read_bytes()[row["byte_offset"]:row["byte_offset"]+row["bytes"]]
  require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_blob(raw)==row["git_blob"],"Fixed complete function region changed")
 return result
def replace_function(text,name,before,after):
 start=text.index("fn "+name+"(");end=text.index("\nend\n",start)+5
 body=text[start:end]
 require(body.count(before)==1,"Function-scoped edit is not unique: "+name)
 return text[:start]+body.replace(before,after,1)+text[end:]
def template(variant="correct"):
 require(variant in VARIANTS,"Unknown variant")
 text=CORRECT
 if variant!="correct":
  change=CHANGES[variant]
  text=replace_function(text,change["function"],change["before"],change["after"])
 return text.encode("ascii")
def operands(text):
 if not text:return []
 values=text.split(",")
 require(all(re.fullmatch(IDENTIFIER,value) for value in values),"Invalid operand list")
 return values
def parameters(text):
 if not text:return []
 values=[]
 for item in text.split(","):
  match=re.fullmatch("("+IDENTIFIER+r"):(u64|usize|u8|bool|readbuf|mutbuf)",item)
  require(match is not None,"Invalid parameter")
  values.append(match.groups())
 require(len({name for name,_ in values})==len(values),"Duplicate parameter")
 return values
def verify_view_origins(fn):
 """Require one fixed entry-view origin at each block view parameter."""
 views={"readbuf","mutbuf"}
 origins={"start":{name:name for name,kind in fn["parameters"] if kind in views}}
 pending=["start"]
 while pending:
  source=pending.pop();block=fn["blocks"][source];available=origins[source]
  for statement in block["statements"]:
   require(statement["kind"] not in views,"View-valued expressions need an explicit origin rule")
  term=block["terminator"]
  if term[0]=="ret":targets=[]
  elif term[0]=="jump":targets=[(term[1],term[2])]
  else:
   require(term[0]=="branch","Unknown origin-transfer terminator")
   targets=[(term[2],term[3]),(term[4],term[5])]
  for target,args in targets:
   mapped={}
   for (formal,kind),actual in zip(fn["blocks"][target]["parameters"],args,strict=True):
    if kind in views:
     require(actual in available,"Undefined view origin: "+fn["name"]+"/"+source+"/"+actual)
     mapped[formal]=available[actual]
   if target in origins:
    require(set(mapped)==set(origins[target]),"Incomplete block view-origin binding")
    for formal,origin in mapped.items():
     require(origins[target][formal]==origin,
             "View origin conflict: "+fn["name"]+"/"+target+"/"+formal)
   else:
    origins[target]=mapped;pending.append(target)
 require(set(origins)==set(fn["blocks"]),"Unreachable origin-transfer block")
 return origins

def parse_structure(raw):
 text=raw.decode("ascii");lines=text.splitlines()
 require(raw.endswith(b"\n") and all(lines),"Empty line or missing final LF")
 require(lines[:2]==["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                    "exports("+",".join(EXPORTS)+")"],"Profile or exports changed")
 functions=[];names=set();current=None;block=None
 numeric={"u64","usize","u8"}
 binary={"bit.and","bit.or","int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked"}
 compares={"compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"}
 for line in lines[2:]:
  match=re.fullmatch("fn ("+IDENTIFIER+r")\(([^()]*)\) -> \(u64\) effects\(([^()]*)\) entry\(start\)",line)
  if match:
   require(current is None,"Nested function")
   name,params,effects=match.groups();require(name not in names,"Duplicate function")
   effect_list=effects.split(",") if effects else []
   require(effect_list==[x for x in ("read","write","trap") if x in effect_list],"Invalid or repeated effects")
   names.add(name);current=dict(name=name,parameters=parameters(params),effects=effect_list,
    blocks={},definitions=set(),assignments=0,stores=0,terminators=0,edges=[],calls=[],loads=0)
   block=None;continue
  require(current is not None,"Line outside function")
  if line=="end":
   require(block is not None and block["terminator"] is not None,"Incomplete final block")
   require("start" in current["blocks"],"Missing entry")
   require(current["blocks"]["start"]["parameters"]==current["parameters"],"Entry parameters differ")
   functions.append(current);current=None;block=None;continue
  match=re.fullmatch("block ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   require(block is None or block["terminator"] is not None,"Missing block terminator")
   name,params=match.groups();require(name not in current["blocks"],"Duplicate block")
   pairs=parameters(params)
   for value,kind in pairs:
    require(value not in current["definitions"],"Duplicate function-wide definition")
    current["definitions"].add(value)
   block=dict(name=name,parameters=pairs,locals=dict(pairs),statements=[],terminator=None)
   current["blocks"][name]=block;continue
  require(block is not None and block["terminator"] is None,"Statement outside open block")
  match=re.fullmatch(r"  ("+IDENTIFIER+r"):(u64|usize|u8|bool) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{.*\}))?",line)
  if match:
   name,kind,op,args,attrs=match.groups();args=operands(args)
   require(name not in current["definitions"],"Duplicate function-wide definition")
   require(all(value in block["locals"] for value in args),"Undefined block-local operand")
   types=[block["locals"][value] for value in args];attributes=json.loads(attrs,object_pairs_hook=unique_object) if attrs else {}
   if op=="const":
    limit={"u64":MASK64,"usize":MASK64,"u8":255}.get(kind)
    require(limit is not None and not args and set(attributes)=={"value"} and
            type(attributes["value"]) is int and 0<=attributes["value"]<=limit,"Invalid integer constant")
   elif op in binary:
    require(kind in numeric and types==[kind,kind] and not attributes,"Invalid integer operation")
   elif op in ("bool.and","bool.or"):
    require(kind=="bool" and types==["bool","bool"] and not attributes,"Invalid boolean operation")
   elif op=="select":
    require(kind in numeric|{"bool"} and types==["bool",kind,kind] and not attributes,"Invalid typed select")
   elif op in compares:
    require(kind=="bool" and len(types)==2 and types[0] in numeric and types[0]==types[1] and not attributes,"Invalid comparison")
   elif op=="int.cast":
    require(kind in numeric and len(types)==1 and types[0] in numeric and attributes=={"mode":"wrap"},"Invalid numeric cast")
   elif op=="buffer.len":
    require(kind=="usize" and len(types)==1 and types[0] in ("readbuf","mutbuf") and not attributes,"Invalid view length")
   elif op=="buffer.load":
    require(kind=="u8" and types in (["readbuf","usize"],["mutbuf","usize"]) and not attributes and "read" in current["effects"] and "trap" in current["effects"],"Invalid resident-view load")
    current["loads"]+=1
   elif op=="call":
    require(kind=="u64" and set(attributes)=={"function"} and type(attributes["function"]) is str,"Invalid internal call")
    current["calls"].append(dict(callee=attributes["function"],types=types,block=block["name"]))
   else:raise ValueError("Unsupported operation: "+op)
   block["statements"].append(dict(name=name,kind=kind,op=op,args=args,attrs=attributes))
   block["locals"][name]=kind;current["definitions"].add(name);current["assignments"]+=1
   continue
  match=re.fullmatch(r"  _ = buffer.store\(([^()]*)\)",line)
  if match:
   args=operands(match.group(1));require(all(value in block["locals"] for value in args),"Undefined store operand")
   require([block["locals"][value] for value in args]==["mutbuf","usize","u8"] and "write" in current["effects"] and "trap" in current["effects"],"Invalid mutable byte store")
   block["statements"].append(dict(name=None,kind=None,op="buffer.store",args=args,attrs={}))
   current["stores"]+=1;continue
  match=re.fullmatch(r"  ret\(("+IDENTIFIER+r")\)",line)
  if match:
   require(block["locals"].get(match.group(1))=="u64","Invalid return")
   block["terminator"]=("ret",match.group(1));current["terminators"]+=1;continue
  match=re.fullmatch(r"  jump ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   target,args=match.groups();targets=[(target,operands(args))]
   terminator=("jump",target,operands(args))
  else:
   match=re.fullmatch(r"  branch ("+IDENTIFIER+r") ("+IDENTIFIER+r")\(([^()]*)\) ("+IDENTIFIER+r")\(([^()]*)\)",line)
   require(match is not None,"Malformed terminator")
   condition,left,la,right,ra=match.groups()
   require(block["locals"].get(condition)=="bool","Branch condition is not local bool")
   targets=[(left,operands(la)),(right,operands(ra))]
   terminator=("branch",condition,left,operands(la),right,operands(ra))
  for target,args in targets:
   require(all(value in block["locals"] for value in args),"Undefined edge operand")
   current["edges"].append(dict(source=block["name"],target=target,types=[block["locals"][value] for value in args]))
  block["terminator"]=terminator;current["terminators"]+=1
 require(current is None and functions,"Unclosed or missing function")
 by_name={fn["name"]:fn for fn in functions}
 require(set(by_name)==set(SIGNATURES),"Wrong complete function set")
 expected=SIGNATURES
 expected_effects=EFFECTS
 for fn in functions:
  require([kind for _,kind in fn["parameters"]]==expected[fn["name"]],"Wrong signature")
  require(fn["effects"]==expected_effects[fn["name"]],"Wrong function effects")
  for b in fn["blocks"].values():
   require(len(b["statements"])+1<=16,"More than16 operations including terminator")
   require(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"])<=16,"Block parameter word bound")
  for edge in fn["edges"]:
   require(edge["target"] in fn["blocks"],"Unknown block target")
   require(edge["types"]==[kind for _,kind in fn["blocks"][edge["target"]]["parameters"]],"Wrong edge arity or type")
  for call in fn["calls"]:
   require(call["callee"] in by_name,"External or unknown call")
   callee=by_name[call["callee"]]
   require(call["types"]==[kind for _,kind in callee["parameters"]],"Wrong call arity or type")
   require(set(callee["effects"])<=set(fn["effects"]),"Undeclared call effect")
  reached={"start"};pending=["start"]
  while pending:
   here=pending.pop()
   for edge in fn["edges"]:
    if edge["source"]==here and edge["target"] not in reached:
     reached.add(edge["target"]);pending.append(edge["target"])
  require(reached==set(fn["blocks"]),"Unreachable block")
  verify_view_origins(fn)
 active=set();depths={}
 def depth(name):
  require(name not in active,"Recursive call")
  if name in depths:return depths[name]
  active.add(name);value=1+max((depth(row["callee"]) for row in by_name[name]["calls"]),default=0)
  active.remove(name);depths[name]=value;return value
 require(max(depth(name) for name in by_name)==3,"Changed maximum call depth")
 return by_name

def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(name):name for name in VARIANTS}
 require(len(choices)==4,"Declared complete templates must be distinct")
 require(raw in choices,"Source differs from all four complete declared templates")
 tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            stores=fn["stores"],loads=fn["loads"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            definitions=len(fn["definitions"]),typed_edges=len(fn["edges"]),typed_internal_calls=len(fn["calls"]),
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1
               for _,kind in b["parameters"]) for b in fn["blocks"].values()),
            callees=sorted({call["callee"] for call in fn["calls"]}),
            function_wide_definitions_unique=True,block_local_operands_typed=True)
       for fn in tree.values()]
 return dict(variant=choices[raw],functions=rows,complete_template_binding=True,
             all_CFG_instructions_and_edges_bound=True,general_unrestricted_HIA_verifier=False,
             external_imports=0,maximum_call_depth=3)
def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw
def source_lock():
 fixed_inputs()
 return dict(schema="heptakernel.linux-string-util-source-lock.v1",repository="gregkh/linux",commit=LINUX_COMMIT,
  files=[dict(**r,local_path=LOCKED+"/"+r["upstream_path"]) for r in PINS],
  inspected_function_regions=[dict(**r,local_path=LOCKED+"/"+r["upstream_path"]) for r in REGIONS],
  compiled_originals=[],compiled_regions=[],original_C_calls=0,frozen_framework_donors=PARENTS,
  published_baseline=dict(repository="TrillionniumFoundation/HeptaKernel",commit=BASE_COMMIT,tree=BASE_TREE),
  parser_derivation="The frozen donor operands, parameters, validate and generate implementations are retained. parse_structure adds one mandatory verify_view_origins(fn) call after its existing reachability check. The new finite worklist gives each entry view a distinct origin and rejects any block view formal receiving different origins, including loop backedges; this matches the qualified disjoint frontend loan_transfer origin-equality rule. The original R1 shared-newline program is an exact-hash regression and must fail specifically with a view-origin conflict, not an unreachable-block error.",
  HIA_helper_derivations=[
   dict(function="string_util_v1_first_nul_ro",parent="cmdline_helpers_v1_first_nul_ro",change="Namespace only."),
   dict(function="string_util_v1_first_nul_rw",parent="cmdline_helpers_v1_first_nul_rw",change="Namespace only."),
   dict(function="string_util_v1_is_space",parent="cmdline_helpers_v1_is_space",change="Namespace only."),
   dict(function="string_util_v1_skip_rw",parent="cmdline_helpers_v1_skip_spaces",change="Namespace and function name only."),
   dict(function="string_util_v1_skip_ro",parent="cmdline_helpers_v1_skip_spaces",change="Namespace, function name and readbuf parameter types only.")],
  prospective_reference="Later source review must bind exact four target regions, generic strlen and complete fixed ctype. Original strim requires the argument after a retained prefix in the same C array object so its s-1 remains within that object.",
  source_only=True,default_runtime_adopted=False,full_linux_acceptance="HOLD")
def contract(raw):
 fixed_inputs();checked=validate(raw);require(checked["variant"]=="correct","Correct source required")
 counts={name:sum(row[name] for row in checked["functions"]) for name in ("blocks","assignment_operations","stores","loads","terminators","instructions")}
 counts["functions"]=len(checked["functions"])
 result=json.loads(json.dumps(CONTRACT_BASE))
 result.update(source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
               shape_refusal=HIA_BAD_SHAPE,qualification_variants=list(VARIANTS[1:]),
               reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,lock=str(LOCK.relative_to(ROOT))))
 result["source_bounds"]["budgets"]=SOURCE_BUDGETS
 return result
def origin_conflict_counterexample():
 """Reproduce the complete frozen R1 source, including its reachable root join."""
 text=replace_function(CORRECT,"native_linux_sysfs_streq_v1","  branch v34 left_newline(left_tail_left,left_tail_index) false()","  branch v34 newline(left_tail_left,left_tail_index) false()")
 text=replace_function(text,"native_linux_sysfs_streq_v1","block left_newline(left_newline_source:readbuf,left_newline_index:u64)\n  v42:usize = int.cast(left_newline_index) {\"mode\":\"wrap\"}\n  v43:u8 = buffer.load(left_newline_source,v42)\n  v44:u8 = const() {\"value\":10}\n  v45:bool = compare.eq(v43,v44)\n  branch v45 true() false()\n","")
 raw=text.encode("ascii")
 require(sha(raw)=="62e2aac3729b2431419ee47d8816935e88ea0c25da5266c19f067d2d4a3a2f7d","Origin counterexample no longer reproduces complete R1 bytes")
 return raw

def structural_controls():
 raw=template();bad=[]
 for item in CONTROL_SPECS:
  changed=replace_function(raw.decode("ascii"),item["function"],item["before"],item["after"]).encode("ascii")
  require(changed!=raw and changed not in {template(v) for v in VARIANTS},"Malformed control unchanged or declared")
  bad.append((item["label"],changed,item["typed"]))
 bad.append(("original-r1-mixed-view-origin-join",origin_conflict_counterexample(),True))
 bad.extend([("missing-final-LF",raw[:-1],True),("extra-empty-line",raw+b"\n",True),("empty-source",b"",True)])
 result=[]
 for label,changed,typed in bad:
  try:validate(changed)
  except (ValueError,UnicodeError) as error:binding_error=str(error)
  else:raise ValueError("Changed source admitted: "+label)
  typed_error=None
  if typed:
   try:parse_structure(changed)
   except (ValueError,UnicodeError) as error:typed_error=str(error)
   else:raise ValueError("Typed malformed source admitted: "+label)
  if label=="original-r1-mixed-view-origin-join":
   require(typed_error=="View origin conflict: native_linux_sysfs_streq_v1/newline/newline_source",
           "Origin regression was rejected for a different reason")
  result.append(dict(label=label,rejected=True,complete_binding_error=binding_error,
   independent_typed_parser_rejection_required=typed,typed_parser_error=typed_error,
   changed_sha256=sha(changed),changed_bytes=len(changed)))
 return result
def canonical(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode("utf-8")
def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Source differs from complete correct template")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI bytes differ")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock bytes differ")
 variants={name:dict(sha256=sha(template(name)),bytes=len(template(name)),structural=validate(template(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.string-util-author-source-check.v1",status="PASS_SOURCE_ONLY",
  source=identity(SOURCE),author=identity(Path(__file__).resolve()),abi=identity(ABI),source_lock=identity(LOCK),
  framework_donors=[identity(ROOT/r["local_path"]) for r in PARENTS],originals=fixed_inputs(),variants=variants,
  malformed_source_rejections=len(controls),typed_parser_rejections=sum(r["independent_typed_parser_rejection_required"] for r in controls),
  controls=controls,view_origin_conflict_rejections=sum(r["label"]=="original-r1-mixed-view-origin-join" for r in controls),
  source_budgets=SOURCE_BUDGETS,compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,
  guest_calls=0,HIA_interpretation=False,machine_stack_not_yet_measured=True)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group(required=True)
 mode.add_argument("--write",action="store_true");mode.add_argument("--check",action="store_true")
 parser.add_argument("--report",type=Path)
 args=parser.parse_args()
 if args.write:
  raw=generate();outputs={SOURCE:raw,ABI:canonical(contract(raw)),LOCK:canonical(source_lock())}
  for path,value in outputs.items():
   path.parent.mkdir(parents=True,exist_ok=True)
   with path.open("xb") as stream:stream.write(value)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps(dict(status=report["status"],source=report["source"],abi=report["abi"],source_lock=report["source_lock"],
  source_counts=contract(SOURCE.read_bytes())["source_counts"],variants=len(VARIANTS),malformed_source_rejections=report["malformed_source_rejections"],
  typed_parser_rejections=report["typed_parser_rejections"],compiler_calls=0,native_calls=0,original_C_calls=0),sort_keys=True))
if __name__=="__main__":main()
