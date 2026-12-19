#!/usr/bin/env python3
"""Fixed saved-object byte relations only. No project imports or object execution.

Instruction lengths and operand annotations come from five complete, pinned
previous decoder reports. This new program checks their raw bytes against the
reference object, independently derives the bounded relative-control fields,
and requires exact whole-slice byte correspondence in nine saved objects.
It is not another decoder, CPU model, source interpreter, or runtime test.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import struct
import sys
import time
import traceback
from decimal import Decimal

ROOT = Path("/tmp/heptakernel-8180-f10-callee-family-bytes-l-01")
SOURCE = ROOT / "check-saved-object-relations.py"
MANIFEST = ROOT / "input-manifest.json"
OUTPUT = ROOT / "data-01"
REPORT = OUTPUT / "object-byte-relations.json"
BEGIN = OUTPUT / "begin.json"
FAILURE = OUTPUT / "first-failure.json"
SCHEMA = "heptakernel.f10-family-fixed-saved-object-byte-relations.v1"
MANIFEST_SCHEMA = "heptakernel.f10-family-fixed-saved-object-inputs.v1"
LIMITS = {
    "cpu_seconds": 50, "alarm_seconds": 60, "address_space_bytes": 536870912,
    "file_size_bytes": 16777216, "open_files": 64,
    "max_input_file_bytes": 16777216, "max_all_input_bytes": 33554432,
    "max_report_bytes": 8388608, "max_candidate_anchor_hits": 128,
    "full_nine_module_passes": 1, "local_refusal_predicates": 4,
}
REFERENCE = "stack_bounded_dispatch"
SOURCE_COMMIT = "101623746bbf761b6a68803fb0393f48c6c2bb0d"
INVENTORY_ADOPTION_COMMIT = "7d3024ef379b56e3dacfb38cee9bec66c68615c8"
HEADER = "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"
FUNCTIONS = {
    "f10": {"start": 25073, "end": 27612, "rows": 400, "frame": 1808,
            "parameters": ["u64"] * 6, "result": ["u64"],
            "effects": ["privilege", "atomic", "read", "write", "trap"]},
    "f11": {"start": 18083, "end": 20002, "rows": 334, "frame": 1712,
            "parameters": ["u64"] * 5, "result": ["u64"],
            "effects": ["privilege", "atomic", "read", "write", "trap"]},
    "f12": {"start": 22013, "end": 25073, "rows": 505, "frame": 2224,
            "parameters": ["u64"] * 5, "result": ["u64"],
            "effects": ["privilege", "atomic", "read", "write", "trap"]},
    "f38": {"start": 70373, "end": 71924, "rows": 255, "frame": 1376,
            "parameters": ["u64"] * 3, "result": ["u64"], "effects": ["trap"]},
    "f39": {"start": 71924, "end": 72371, "rows": 73, "frame": 800,
            "parameters": ["u64"], "result": ["u32"], "effects": ["trap"]},
}
CALLS = {
    27047: ("f10", "f38", 27052),
    27404: ("f10", "f11", 27409),
    27530: ("f10", "f12", 27535),
    23659: ("f12", "f38", 23664),
    71764: ("f38", "f39", 71769),
}
ORDINARY_MNEMONICS = {
    "add", "and", "cmp", "cmpxchg", "lea", "leave", "mfence", "mov",
    "movabs", "movzbl", "or", "push", "setb", "setbe", "sete", "setne",
    "shl", "shr", "sub", "test", "xor",
}
DECODER_SCHEMAS = {
    "f10_decoder": ("heptakernel.ready-selector-f10-full-data-decode.v1",
                    "FIXED_F10_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"),
    "f11_decoder": ("heptakernel.ready-selector-f11-full-data-decode.v1",
                    "FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"),
    "prefix_decoder": ("heptakernel.ready-selector-three-caller-prefix-data-decode.v1",
                       "FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS"),
    "f12_suffix_decoder": ("heptakernel.ready-selector-f12-suffix-data-decode.v1",
                           "FIXED_F12_SUFFIX_RAW_DECODE_AND_SAVED_PREFIX_JOIN_PASS"),
    "helper_decoder": ("heptakernel.ready-helper-restricted-x86-data-decode.v1",
                       "FIXED_BYTE_DECODE_AND_LISTING_JOIN_PASS"),
}
FIXED_INPUTS = json.loads(r'''[
  {
    "role": "source_dispatch_compose",
    "relative_path": "inputs/source_dispatch_compose.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 76578,
      "sha256": "a80b8148b3333bc2e927b08acc596311a6ca0a2347116744280a8d3737eb1605",
      "git_blob": "7dfb73ff5862e8bb52743274820b8af36625cbf5"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_dispatch_compose.hepta"
    }
  },
  {
    "role": "object_dispatch_compose",
    "relative_path": "inputs/object_dispatch_compose.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 66248,
      "sha256": "9444c830e48e076a622bdcbd810b785971d7a57b2ed89ebf6f38d47cfbd13f98",
      "git_blob": "dbb8d075d7c962a9d92c776471139664b527429e"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/dispatch_compose/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_dispatch_failstop",
    "relative_path": "inputs/source_dispatch_failstop.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 80612,
      "sha256": "e5718cdfdb6df0fd2c9b73d6bf516552f09d34e8085e24f1d9e6c50dee8723a9",
      "git_blob": "ce006809b65d2b8f51b3abcfd1fb3cb95e7f38c6"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_dispatch_failstop.hepta"
    }
  },
  {
    "role": "object_dispatch_failstop",
    "relative_path": "inputs/object_dispatch_failstop.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 69192,
      "sha256": "954db350a8311ec76817345e75001649ba39be9c6b6ab7b8c4483c8982dbd1ff",
      "git_blob": "beeeb17d391aac24371acab15c516d00fd8d48aa"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/dispatch_failstop/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_frame_content",
    "relative_path": "inputs/source_frame_content.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 86275,
      "sha256": "0548ed394f6ba8f11cb9d56da783ac62ffd4fb9019768c791b85bbd573e7c7d6",
      "git_blob": "a8d56c45715cb26af2b03441f41029177bcaabbe"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_frame_content.hepta"
    }
  },
  {
    "role": "object_frame_content",
    "relative_path": "inputs/object_frame_content.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 73656,
      "sha256": "034b3bcb80f2033629b913987b9433f1a9bdb1d6b691b38bdd8485c58959f803",
      "git_blob": "341db744f5176e2455e7fc8ceb3647c8b29b0cc3"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/frame_content/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_idle_compensation",
    "relative_path": "inputs/source_idle_compensation.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 8458,
      "sha256": "8f289e0ce1631ccdff67a72a9ac2143d050bf95a2d27bbcc6bfe5eed7ddd976f",
      "git_blob": "8ddaf43736f244d94782661d044a41f78b887597"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_idle_compensation.hepta"
    }
  },
  {
    "role": "object_idle_compensation",
    "relative_path": "inputs/object_idle_compensation.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 7808,
      "sha256": "9e5bae313df24b7b297d37ce744582ce88cc57b5d44c4af5985200116a1fb627",
      "git_blob": "1a70f5f63ad45c9970f529eaf97f74bdb68cf0b6"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/idle_compensation/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_reserved_compensation",
    "relative_path": "inputs/source_reserved_compensation.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 13279,
      "sha256": "9f51708512ce86bfd181b732d005572f21a77426f929399e809c6dbd0f5c5d42",
      "git_blob": "574d30f973e47ae6a3259e565b92ab99b2b45c82"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_reserved_compensation.hepta"
    }
  },
  {
    "role": "object_reserved_compensation",
    "relative_path": "inputs/object_reserved_compensation.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 12280,
      "sha256": "2424b94b99c3b8d852e2c0793ba7dbcd92e6b2c53de0c64390094159d9942ce5",
      "git_blob": "05c67498e3e06cdad1e5ef929b7442f60e614c0b"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/reserved_compensation/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_restore_select",
    "relative_path": "inputs/source_restore_select.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 84120,
      "sha256": "2893a04b4368b7c45a1c5bd3b40f95924137d0b73f02d1c8816ea0536cf7418e",
      "git_blob": "c9e3482dabcacd92167bebcd34f6fc90fe4f256f"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_restore_select.hepta"
    }
  },
  {
    "role": "object_restore_select",
    "relative_path": "inputs/object_restore_select.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 72256,
      "sha256": "4c91ae4ebe35c2ee13db707411412c22de08460823e2caf24cd7dcb2a663d64b",
      "git_blob": "c782c962869f30f7ac215d8603dff5128c61bd2d"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/restore_select/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_rollback_compose",
    "relative_path": "inputs/source_rollback_compose.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 39522,
      "sha256": "5ee2529be5d3daad431f88ed281aa29a7c7c56dbb563eb80133365f0d47b95e5",
      "git_blob": "e014856779b4f36a557de5aa940eb79acdb76fba"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_rollback_compose.hepta"
    }
  },
  {
    "role": "object_rollback_compose",
    "relative_path": "inputs/object_rollback_compose.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 33224,
      "sha256": "8f96ace33518c072a76c9c5bb95f2b4a31fdc8198d8626ea156f7ec3538d299a",
      "git_blob": "d7c7e7c75b70e36e57d93a25c3463620d51559b7"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/rollback_compose/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_stack_bounded_dispatch",
    "relative_path": "inputs/source_stack_bounded_dispatch.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 85613,
      "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
      "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_stack_bounded_dispatch.hepta"
    }
  },
  {
    "role": "object_stack_bounded_dispatch",
    "relative_path": "inputs/object_stack_bounded_dispatch.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 73120,
      "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
      "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/stack_bounded_dispatch/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "source_terminal_dispatch",
    "relative_path": "inputs/source_terminal_dispatch.data",
    "kind": "ascii_source",
    "identity": {
      "bytes": 79715,
      "sha256": "c702fb9a7eefae604b333758ebaf354b396bfb2b7894c254edec19ee239f574a",
      "git_blob": "6b681b7140dccdf55313889c8a217e722f76010d"
    },
    "origin": {
      "commit": "101623746bbf761b6a68803fb0393f48c6c2bb0d",
      "path": "src/x86_native_terminal_dispatch.hepta"
    }
  },
  {
    "role": "object_terminal_dispatch",
    "relative_path": "inputs/object_terminal_dispatch.data",
    "kind": "elf_data",
    "identity": {
      "bytes": 68512,
      "sha256": "87a82c6a05d293be30f5d97e506042da8336a28cf2e9c614cdb75c523756e385",
      "git_blob": "ac91ad196c94de40d7d221d5d9171cfc056a1ff6"
    },
    "origin": {
      "archive_manifest": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e",
      "member": "pairs/terminal_dispatch/output-1",
      "content_identity_not_bare_blob_claim": true
    }
  },
  {
    "role": "inventory",
    "relative_path": "inputs/inventory.data",
    "kind": "json",
    "identity": {
      "bytes": 71822,
      "sha256": "770e50b59dd5fe308fc37e524f7a87f2dc1930f05e15da7157cac4bfaaa8b00f",
      "git_blob": "2d42c34b71ddc533a0977841dd1bdee266e5dad2"
    },
    "origin": {
      "immutable_git_blob": "2d42c34b71ddc533a0977841dd1bdee266e5dad2"
    }
  },
  {
    "role": "object_table",
    "relative_path": "inputs/object_table.data",
    "kind": "json",
    "identity": {
      "bytes": 21708,
      "sha256": "c00ca016fc1f6b075527bb4e79559b6ba5f0894c10e1076b4f8ca45f8503b6d9",
      "git_blob": "3048d8cf6c03fa19575f60bb1dedd97a39c1383e"
    },
    "origin": {
      "immutable_git_blob": "3048d8cf6c03fa19575f60bb1dedd97a39c1383e"
    }
  },
  {
    "role": "archive_manifest",
    "relative_path": "inputs/archive_manifest.data",
    "kind": "json",
    "identity": {
      "bytes": 46062,
      "sha256": "0d889dbda86471e72a8671a0be29424b4d3888c6ec5d22472e44fe3581eed595",
      "git_blob": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e"
    },
    "origin": {
      "immutable_git_blob": "aea4dd7cd24c15e39ddf8b2427b55eecf372271e"
    }
  },
  {
    "role": "f10_decoder",
    "relative_path": "inputs/f10_decoder.data",
    "kind": "json",
    "identity": {
      "bytes": 1528942,
      "sha256": "210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f",
      "git_blob": "9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"
    },
    "origin": {
      "immutable_git_blob": "9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"
    }
  },
  {
    "role": "f11_decoder",
    "relative_path": "inputs/f11_decoder.data",
    "kind": "json",
    "identity": {
      "bytes": 1119459,
      "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
      "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
    },
    "origin": {
      "immutable_git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
    }
  },
  {
    "role": "prefix_decoder",
    "relative_path": "inputs/prefix_decoder.data",
    "kind": "json",
    "identity": {
      "bytes": 2384272,
      "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
      "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
    },
    "origin": {
      "immutable_git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
    }
  },
  {
    "role": "f12_suffix_decoder",
    "relative_path": "inputs/f12_suffix_decoder.data",
    "kind": "json",
    "identity": {
      "bytes": 780468,
      "sha256": "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
      "git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
    },
    "origin": {
      "immutable_git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
    }
  },
  {
    "role": "helper_decoder",
    "relative_path": "inputs/helper_decoder.data",
    "kind": "json",
    "identity": {
      "bytes": 788972,
      "sha256": "4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",
      "git_blob": "fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"
    },
    "origin": {
      "immutable_git_blob": "fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"
    }
  },
  {
    "role": "composition",
    "relative_path": "inputs/composition.data",
    "kind": "json",
    "identity": {
      "bytes": 691689,
      "sha256": "56a808d63a21a46e5b5a827b35d2034849ee36d1d291bea167a3e97565b38ee3",
      "git_blob": "0163d582c8250b043c70cc1c7c9c393d8925147c"
    },
    "origin": {
      "immutable_git_blob": "0163d582c8250b043c70cc1c7c9c393d8925147c"
    }
  },
  {
    "role": "composition_original",
    "relative_path": "inputs/composition_original.data",
    "kind": "json",
    "identity": {
      "bytes": 7002,
      "sha256": "c654067cb566432c2295aa01608df16a1a5cfbac9d3aafbef1418dd9fd57eefd",
      "git_blob": "e8c18dac3eb332e6c0ebded496e69e8561aafe8b"
    },
    "origin": {
      "immutable_git_blob": "e8c18dac3eb332e6c0ebded496e69e8561aafe8b"
    }
  },
  {
    "role": "composition_observer",
    "relative_path": "inputs/composition_observer.data",
    "kind": "json",
    "identity": {
      "bytes": 79177,
      "sha256": "5943527bc41af100033eae501be290bede97b4c13afb196ca31c147de4707464",
      "git_blob": "9ec98782eb8ad7fe8a3b523337d7a7238a957e07"
    },
    "origin": {
      "immutable_git_blob": "9ec98782eb8ad7fe8a3b523337d7a7238a957e07"
    }
  },
  {
    "role": "composition_stdout",
    "relative_path": "inputs/composition_stdout.data",
    "kind": "json",
    "identity": {
      "bytes": 696,
      "sha256": "5e6ae46cdd4ebcde985e8b3bc8ff7a59d936aeba35ec0459c9483d3c359c3ac4",
      "git_blob": "e2ff8d9d1817758e5adef90ed2a2cf7fce8929f8"
    },
    "origin": {
      "immutable_git_blob": "e2ff8d9d1817758e5adef90ed2a2cf7fce8929f8"
    }
  },
  {
    "role": "empty_stderr",
    "relative_path": "inputs/empty_stderr.data",
    "kind": "empty",
    "identity": {
      "bytes": 0,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    },
    "origin": {
      "immutable_git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    }
  }
]''')
MODULES = json.loads(r'''[
  {
    "name": "dispatch_compose",
    "source_role": "source_dispatch_compose",
    "object_role": "object_dispatch_compose",
    "source_path": "src/x86_native_dispatch_compose.hepta",
    "roles": {
      "f10": "f10",
      "f11": "f11",
      "f12": "f12",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 65500
      }
    ],
    "text_identity": {
      "bytes": 65599,
      "sha256": "0a99dc40f52c08f239fec1a19458bf23af9f4acc51985cded25de383f54d394d",
      "git_blob": "ab300012225c9172a6fcb2ea1f1a792532ea6824"
    },
    "original_pair_report": {
      "bytes": 7141,
      "sha256": "03a8b43b3f058875fbe9bd5b1b9590f7a9325dcb8068a4f707293626b4179e22",
      "git_blob": "01b1a3fe58eae6dac31f918d454252fe2bc7c63f"
    }
  },
  {
    "name": "dispatch_failstop",
    "source_role": "source_dispatch_failstop",
    "object_role": "object_dispatch_failstop",
    "source_path": "src/x86_native_dispatch_failstop.hepta",
    "roles": {
      "f10": "f10",
      "f11": "f11",
      "f12": "f12",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 68442
      }
    ],
    "text_identity": {
      "bytes": 68541,
      "sha256": "95e1ea3fe6f99fd3b9103391480a7a7daae6b39372b33aae74d0ea441206e2a9",
      "git_blob": "a98a3e3ca1622b94337a1377c0bda514b407e9e6"
    },
    "original_pair_report": {
      "bytes": 7146,
      "sha256": "ae41d8f8e4e2b47e2bc42dd1b170ee647e66576be32e1425a7a15c9d80b39ac1",
      "git_blob": "450f8679f6135bb8ec80296ecaf67e629e6d5558"
    }
  },
  {
    "name": "frame_content",
    "source_role": "source_frame_content",
    "object_role": "object_frame_content",
    "source_path": "src/x86_native_frame_content.hepta",
    "roles": {
      "f10": "f10",
      "f11": "f11",
      "f12": "f12",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 72909
      }
    ],
    "text_identity": {
      "bytes": 73008,
      "sha256": "099af28f9ac7bc9d35262391c59963ada1520b6a85ab494b98c818bb3110e1f0",
      "git_blob": "b3e0ecf632ff0f2b6c98d830c8e030bbe686de61"
    },
    "original_pair_report": {
      "bytes": 7126,
      "sha256": "388a0488502ba02c087b3bbc7b3d046fd5f7c490b3007dcfb0f0dbad67046b1b",
      "git_blob": "c9afacf4d7c4c711473308bbd8ad020f31be419b"
    }
  },
  {
    "name": "idle_compensation",
    "source_role": "source_idle_compensation",
    "object_role": "object_idle_compensation",
    "source_path": "src/x86_native_idle_compensation.hepta",
    "roles": {
      "f12": "f0",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 89,
        "name": "f0",
        "offset": 7069
      }
    ],
    "text_identity": {
      "bytes": 7158,
      "sha256": "10e34c9f7600808ebeea48bdbace0d4f174ffc42b141292fb9c79ea3617d755f",
      "git_blob": "4a888c98b3a51dece71879e20ee7a0425b6e3588"
    },
    "original_pair_report": {
      "bytes": 7131,
      "sha256": "2bdba40e62de437fbf4d6372d591ebfeff6a8f2c433fcbeef66109cb83ec3419",
      "git_blob": "2a709d0f4086a68f022cf703596b13b2f808b3c5"
    }
  },
  {
    "name": "reserved_compensation",
    "source_role": "source_reserved_compensation",
    "object_role": "object_reserved_compensation",
    "source_path": "src/x86_native_reserved_compensation.hepta",
    "roles": {
      "f10": "f0",
      "f11": "f2",
      "f12": "f4",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 11527
      }
    ],
    "text_identity": {
      "bytes": 11626,
      "sha256": "50e93a7c6ace070b030205ff4d8aca04d020b6fa29f72d4afc7f5e7ebca968cb",
      "git_blob": "e1fcb27e30cc0563989110cdf9a22fd85bf6ee71"
    },
    "original_pair_report": {
      "bytes": 7166,
      "sha256": "ac4e329662715091b9105a7f96b4a31ded9fe6d1db182670e0909af71ef2c1b8",
      "git_blob": "b0d973175a5553f2a1d4f247279139e6a55ebf34"
    }
  },
  {
    "name": "restore_select",
    "source_role": "source_restore_select",
    "object_role": "object_restore_select",
    "source_path": "src/x86_native_restore_select.hepta",
    "roles": {
      "f10": "f10",
      "f11": "f11",
      "f12": "f12",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 71503
      }
    ],
    "text_identity": {
      "bytes": 71602,
      "sha256": "fcaf6c2512584fed2bc2f924e46ebde21eb53d676c6e428c4dc44008bee6d687",
      "git_blob": "0143b497e538e95b8f0e9822999b3c7715192b5e"
    },
    "original_pair_report": {
      "bytes": 7131,
      "sha256": "0b55fdd99e8084bdbe551ebb975c1aea877850278dcb54dca5a7d0860b18adc2",
      "git_blob": "7f63bcd2bc8db1067be75dc49b85f426a1934ec5"
    }
  },
  {
    "name": "rollback_compose",
    "source_role": "source_rollback_compose",
    "object_role": "object_rollback_compose",
    "source_path": "src/x86_native_rollback_compose.hepta",
    "roles": {
      "f10": "f10",
      "f11": "f11",
      "f12": "f12",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 32471
      }
    ],
    "text_identity": {
      "bytes": 32570,
      "sha256": "8a720305ef3a8d32c6bf942cb966a72f29e92b64573dd9b971c348b145e10541",
      "git_blob": "af2ac568d8aca919dbd4e615638acbde3774820f"
    },
    "original_pair_report": {
      "bytes": 7141,
      "sha256": "493fe00e42c6e34c6816eabb2110e602f92a06b013bc4fbfe8010ac7ff78c86f",
      "git_blob": "06e619baa21098671d34c4b002fb35ed4df65d1b"
    }
  },
  {
    "name": "stack_bounded_dispatch",
    "source_role": "source_stack_bounded_dispatch",
    "object_role": "object_stack_bounded_dispatch",
    "source_path": "src/x86_native_stack_bounded_dispatch.hepta",
    "roles": {
      "f10": "f10",
      "f11": "f11",
      "f12": "f12",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 72371
      }
    ],
    "text_identity": {
      "bytes": 72470,
      "sha256": "2bea995cee94411d7fb02a07daa43da954ec30b99412e752f554cc485d16875a",
      "git_blob": "3bf25e67735e57fbac127926dce096fd47d888be"
    },
    "original_pair_report": {
      "bytes": 7171,
      "sha256": "ce32d9c585403be0fee01b38c736b03f8f4f6d0c591c8dfb08a5aa2897d9a5e3",
      "git_blob": "716ecadd8315e217f181cd1843902a670c9fcb7e"
    }
  },
  {
    "name": "terminal_dispatch",
    "source_role": "source_terminal_dispatch",
    "object_role": "object_terminal_dispatch",
    "source_path": "src/x86_native_terminal_dispatch.hepta",
    "roles": {
      "f10": "f10",
      "f11": "f11",
      "f12": "f12",
      "f38": "f38",
      "f39": "f39"
    },
    "exports": [
      {
        "bytes": 99,
        "name": "f0",
        "offset": 67765
      }
    ],
    "text_identity": {
      "bytes": 67864,
      "sha256": "f3ce758b379995c10e1689d4c7606a7aa8edd2daecede616fe111211468de9ea",
      "git_blob": "461cd5120bd8820bdfd670d11f01ff363315fd34"
    },
    "original_pair_report": {
      "bytes": 7146,
      "sha256": "5eda81cc772fcda37ce533abc03ed878af0fc6c6cfd77c56931104c71e1c0f11",
      "git_blob": "a4f90bad4ec51dca7ff47ad02f46e76af63b8756"
    }
  }
]''')
HOSTS = json.loads(r'''[
  {
    "role": "host_python",
    "path": "/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12",
    "identity": {
      "bytes": 13363368,
      "sha256": "ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796",
      "git_blob": "fc1b02c448b9d7b4e425bb1b33437054a674e437"
    }
  },
  {
    "role": "host_bash",
    "path": "/bin/bash",
    "identity": {
      "bytes": 1298416,
      "sha256": "223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f",
      "git_blob": "f486ce392509734fbb14849290d2e397c380ff54"
    }
  },
  {
    "role": "host_env",
    "path": "/usr/bin/env",
    "identity": {
      "bytes": 56144,
      "sha256": "eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e",
      "git_blob": "d97167b4c29f88b4597b7963b341b71323c0c9df"
    }
  },
  {
    "role": "host_timeout",
    "path": "/usr/bin/timeout",
    "identity": {
      "bytes": 47984,
      "sha256": "6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1",
      "git_blob": "f64c5721a60b5061d44f90afadba5b554e6f5b56"
    }
  }
]''')

PIN_BY_ROLE = {item["role"]: item["identity"] for item in FIXED_INPUTS}
MODULE_BY_NAME = {item["name"]: item for item in MODULES}
STAT_KEYS = ("st_dev", "st_ino", "st_mode", "st_nlink",
             "st_size", "st_mtime_ns", "st_ctime_ns")
U64_MASK = (1 << 64) - 1


class Refusal(Exception):
    def __init__(self, code, detail=""):
        self.code = code
        self.detail = str(detail)[:600]
        super().__init__(code + (": " + self.detail if self.detail else ""))


def require(condition, code, detail=""):
    if not condition:
        raise Refusal(code, detail)


def integer(value, low, high, code):
    require(type(value) is int and low <= value <= high, code)
    return value


def identity(raw):
    return {
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(
            b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
        ).hexdigest(),
    }


def trio(value, code="identity envelope"):
    require(type(value) is dict, code)
    integer(value.get("bytes"), 0, 1 << 31, code)
    require(type(value.get("sha256")) is str and
            re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None, code)
    require(type(value.get("git_blob")) is str and
            re.fullmatch(r"[0-9a-f]{40}", value["git_blob"]) is not None, code)
    return {key: value[key] for key in ("bytes", "sha256", "git_blob")}


def bind_identity(value, expected, code):
    require(trio(value, code) == trio(expected, code), code)


def pairs(pairs_list):
    result = {}
    for key, value in pairs_list:
        require(type(key) is str and key not in result, "duplicate JSON key", key)
        result[key] = value
    return result


def reject_constant(value):
    raise Refusal("nonfinite JSON", value)


def parse_json(raw, role):
    require(type(raw) is bytes, "JSON bytes", role)
    text = raw.decode("ascii")
    return json.loads(text, object_pairs_hook=pairs, parse_int=int,
                      parse_float=Decimal, parse_constant=reject_constant)


def encode_json(value):
    # Decimal metadata is read exactly, but is deliberately never exported.
    # json.dumps raises on any unexpected Decimal instead of rounding to float.
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def stable_stat(st):
    return {key: str(getattr(st, key)) for key in STAT_KEYS}


def no_symlink_ancestors(path):
    require(path.is_absolute(), "absolute path", path)
    for parent in reversed(path.parents):
        st = os.lstat(parent)
        require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),
                "directory ancestor", parent)


def read_fixed(path, pin, private=True, bootstrap_sha256=None):
    requested_path = path
    if private:
        no_symlink_ancestors(path)
    else:
        # /bin is a platform symlink on some hosts. Resolve only these fixed
        # host paths, then bind the complete executable bytes and stable inode.
        path = path.resolve(strict=True)
        no_symlink_ancestors(path)
    before = os.lstat(path)
    require(stat.S_ISREG(before.st_mode) and not stat.S_ISLNK(before.st_mode),
            "ordinary input", path)
    if private:
        require(stat.S_IMODE(before.st_mode) == 0o600 and before.st_nlink == 1,
                "private input mode/link", path)
    if pin is None:
        require(requested_path in (SOURCE, MANIFEST) and
                type(bootstrap_sha256) is str and
                re.fullmatch(r"[0-9a-f]{64}", bootstrap_sha256) is not None,
                "bounded bootstrap pin")
        require(before.st_size <= 262144, "bootstrap file cap", path)
    else:
        require(before.st_size == pin["bytes"], "input size", path)
    require(before.st_size <= LIMITS["max_input_file_bytes"], "input cap", path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        require(stable_stat(opened) == stable_stat(before), "open stat", path)
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(1048576, remaining))
            require(bool(chunk), "short input", path)
            chunks.append(chunk)
            remaining -= len(chunk)
        require(os.read(fd, 1) == b"", "input grew", path)
        after_fd = os.fstat(fd)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    after_path = os.lstat(path)
    require(stable_stat(before) == stable_stat(after_fd) == stable_stat(after_path),
            "input stable stat", path)
    actual = identity(raw)
    if pin is None:
        require(actual["sha256"] == bootstrap_sha256, "bootstrap whole SHA256", path)
    else:
        bind_identity(actual, pin, "input whole identity " + str(path))
    return raw, {"path": str(requested_path), "opened_path": str(path),
                 **actual, "stat": stable_stat(after_path)}


def fresh_file(path):
    require(not os.path.lexists(path), "fresh path", path)


def write_exclusive_json(path, value):
    raw = encode_json(value)
    require(len(raw) <= LIMITS["max_report_bytes"], "output cap", path)
    fresh_file(path)
    temporary = path.with_name(path.name + ".partial")
    fresh_file(temporary)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        written = 0
        while written < len(raw):
            count = os.write(fd, raw[written:])
            require(count > 0, "short output", path)
            written += count
        os.fsync(fd)
    finally:
        os.close(fd)
    os.link(temporary, path, follow_symlinks=False)
    os.unlink(temporary)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    actual = identity(raw)
    readback, _ = read_fixed(path, actual)
    require(readback == raw, "output whole readback", path)
    return actual

def validate_manifest(manifest, source_identity):
    require(type(manifest) is dict and set(manifest) == {
        "schema", "status", "source", "execution_root", "source_commit",
        "inventory_adoption_commit", "inputs", "modules", "hosts", "limits",
        "expected", "method_calls_at_freeze", "scope",
    }, "manifest shape")
    require(manifest["schema"] == MANIFEST_SCHEMA and
            manifest["status"] == "FIXED_SOURCE_ONLY_NOT_OBSERVED",
            "manifest stage")
    bind_identity(manifest["source"], source_identity, "manifest source")
    require(manifest["execution_root"] == str(ROOT), "manifest root")
    require(manifest["source_commit"] == SOURCE_COMMIT and
            manifest["inventory_adoption_commit"] == INVENTORY_ADOPTION_COMMIT,
            "manifest source commits")
    require(manifest["inputs"] == FIXED_INPUTS and manifest["modules"] == MODULES,
            "manifest complete fixed inputs")
    require(manifest["hosts"] == HOSTS and manifest["limits"] == LIMITS,
            "manifest hosts/limits")
    require(manifest["expected"] == {
        "input_files": 31, "input_bytes": 8550737, "modules": 9,
        "full_triples": 8, "f12_only_modules": 1, "private_function_instances": 43,
        "reference_instructions": 1567, "mapped_instructions": 13369,
        "mapped_function_bytes": 81186, "mapped_direct_calls": 42,
        "complete_whole_afterreads": 37,
    }, "manifest bounded counts")
    require(manifest["method_calls_at_freeze"] == 0, "manifest source-only count")
    require(manifest["scope"] == {
        "saved_data_only": True, "wrapper_refinement": "PENDING",
        "new_decoder_calls": 0, "old_method_calls": 0, "target_calls": 0,
        "compiler_calls": 0, "guest_calls": 0, "refs_written": 0,
        "semantic_transfer_theorem_mechanically_proved": False,
    }, "manifest scope")


def bind_inventory(data):
    inv, table, archive = (data[k] for k in
                           ("inventory", "object_table", "archive_manifest"))
    require(inv["fixed_current_commit"] == SOURCE_COMMIT, "inventory commit")
    require(inv["counts"] == {
        "relevant_modules": 9, "modules_with_complete_triple": 8,
        "modules_with_only_f12": 1, "exact_triple_modules": 7,
        "source_function_instances": 25, "same_helper_pairs": 9,
        "existing_original_object_pairs": 9, "existing_one_set_object_bytes": 476296,
    }, "inventory counts")
    require(table["schema"] ==
            "heptakernel.next-nine-original-compiler-output-identities.v1" and
            table["status"] ==
            "ALL_NINE_ORIGINAL_PAIRS_AND_COMPLETE_ELF_BYTES_INDEPENDENTLY_REVIEWED",
            "original table")
    require(table["module_count"] == 9 and table["original_compiler_calls"] == 18 and
            table["target_object_executions"] == 0, "historical table counts")
    require(archive["schema"] == "heptakernel.next-nine-first-pairs-complete-data-custody.v1"
            and archive["status"] ==
            "ALL_FROZEN_ROOT_ORIGINALS_ARCHIVED_AND_WHOLE_BYTES_POSTCHECKED",
            "archive manifest")
    require(archive["all_original_bytes_and_modes_postread"] is True and
            archive["all_whole_members_roundtrip"] is True, "archive historical receipts")
    require(len(archive["files"]) == 138 and archive["original_file_bytes"] == 11948578,
            "archive counts")
    members = {}
    for item in archive["files"]:
        path = item["path"]
        require(type(path) is str and not path.startswith("/") and
                all(p not in ("", ".", "..") for p in path.split("/")),
                "archive member path")
        require(path not in members, "duplicate archive member", path)
        members[path] = item
    require([m["name"] for m in table["modules"]] == [m["name"] for m in MODULES],
            "ordered nine table")
    relevant = {m["name"]: m for m in inv["relevant_modules"]}
    require(len(relevant) == 9, "unique inventory modules")
    for spec, saved in zip(MODULES, table["modules"]):
        name = spec["name"]
        row = relevant[name]
        require(saved["module_path"] == spec["source_path"] and
                row["module"] == spec["source_path"], "source path", name)
        for value in (saved["source"], row["whole_source"]):
            bind_identity(value, PIN_BY_ROLE[spec["source_role"]], "source pin " + name)
        for value in (saved["output"], row["whole_original_object"]):
            bind_identity(value, PIN_BY_ROLE[spec["object_role"]], "object pin " + name)
        bind_identity(saved["text"], spec["text_identity"], "text pin " + name)
        bind_identity(row["whole_original_text"], spec["text_identity"], "inventory text")
        require(saved["exports"] == row["original_export_records"] == spec["exports"],
                "original exports", name)
        bind_identity(saved["report"], spec["original_pair_report"], "original pair report")
        require(saved["whole_pair_equal"] is True and len(saved["paired_outputs"]) == 2,
                "historical paired outputs", name)
        for item in saved["paired_outputs"]:
            bind_identity(item, PIN_BY_ROLE[spec["object_role"]], "paired object pin")
        expected_paths = ["pairs/" + name + "/output-1", "pairs/" + name + "/output-2"]
        require(saved["archive_object_member"] == expected_paths[0], "archive output path")
        require([x["path"] for x in row["archive_original_pair_members"]] == expected_paths,
                "inventory pair paths")
        for path in expected_paths:
            bind_identity(members[path], PIN_BY_ROLE[spec["object_role"]], "archive object")
        require(row["public_export_wrapper_refinement_proved_here"] is False and
                row["new_complete_caller_qualification"] is False,
                "inventory qualification boundary", name)
    return relevant


def parse_source(raw):
    text = raw.decode("ascii")
    require(text.startswith(HEADER), "complete source header")
    header_re = re.compile(
        r"fn (f[0-9]+)\(([^()\n]*)\) -> \(([^()\n]*)\) "
        r"effects\(([^()\n]*)\) entry\(([A-Za-z0-9_]+)\)\n")
    functions = {}
    position = len(HEADER)
    order = 0
    while position < len(text):
        require(order < 192, "source function cap")
        match = header_re.match(text, position)
        require(match is not None, "full source partition", position)
        name = match.group(1)
        require(name not in functions, "unique source function", name)
        end = text.find("\nend\n", match.end())
        require(end >= 0, "source end", name)
        end += len("\nend\n")
        body = text[position:end]
        require("\nfn " not in body, "nested source function", name)
        params = [] if not match.group(2) else match.group(2).split(",")
        require(all(re.fullmatch(r"[A-Za-z0-9_]+:[A-Za-z0-9_]+", p)
                    for p in params), "source parameter syntax", name)
        result = [] if not match.group(3) else match.group(3).split(",")
        effects = [] if not match.group(4) else match.group(4).split(",")
        calls = re.findall(r' = call\([^\n]*\) \{"function":"(f[0-9]+)"\}', body)
        require(body.count(" = call(") == len(calls), "complete call text", name)
        functions[name] = {
            "name": name, "source_offset": position, "order": order,
            "body": body, "body_identity": identity(body.encode("ascii")),
            "ABI": {"parameters": [p.split(":")[1] for p in params],
                    "results": result, "effects": effects},
            "calls": calls,
        }
        position = end
        order += 1
    require(position == len(text), "source EOF")
    require("f0" in functions, "source export")
    for definition in functions.values():
        require(all(target in functions for target in definition["calls"]),
                "declared source call closure", definition["name"])
    return functions


def normalize_definition(definition, canonical, role_map):
    actual = role_map[canonical]
    body = definition["body"]
    prefix = "fn " + actual + "("
    require(body.startswith(prefix), "source name prefix", canonical)
    normalized = "fn " + canonical + "(" + body[len(prefix):]
    inverse = {name: role for role, name in role_map.items()}
    require(len(inverse) == len(role_map), "injective source names")
    changes = []
    if actual != canonical:
        changes.append({"kind": "declaration", "from": actual, "to": canonical})
    def substitute(match):
        old = match.group(1)
        new = inverse.get(old, old)
        if old != new:
            changes.append({"kind": "call_target", "from": old, "to": new})
        return '{"function":"' + new + '"}'
    normalized = re.sub(r'\{"function":"(f[0-9]+)"\}', substitute, normalized)
    return normalized, changes


def source_relations(raws, inventory_rows):
    parsed = {spec["name"]: parse_source(raws[spec["source_role"]]) for spec in MODULES}
    reference = parsed[REFERENCE]
    receipts = {}
    for spec in MODULES:
        name, role_map = spec["name"], spec["roles"]
        functions = parsed[name]
        row = inventory_rows[name]
        bindings = {x["reference_function"]: x for x in row["source_function_bindings"]}
        require(set(bindings) == set(role_map) - {"f38", "f39"},
                "inventory primary roles", name)
        selected = {}
        for role, actual in role_map.items():
            require(actual in functions and role in reference, "selected function exists")
            definition = functions[actual]
            canonical = reference[role]
            normalized, changes = normalize_definition(definition, role, role_map)
            require(normalized == canonical["body"], "complete source body relation",
                    name + "/" + role)
            expected_abi = {
                "parameters": FUNCTIONS[role]["parameters"],
                "results": FUNCTIONS[role]["result"], "effects": FUNCTIONS[role]["effects"],
            }
            require(definition["ABI"] == canonical["ABI"] == expected_abi,
                    "unchanged complete function ABI", name + "/" + role)
            if role in bindings:
                saved = bindings[role]
                require(saved["name"] == actual and
                        saved["source_offset"] == definition["source_offset"] and
                        saved["ABI"] == definition["ABI"], "inventory function fields")
                bind_identity(saved["body"], definition["body_identity"], "inventory body")
                bind_identity(saved["reference_body"], canonical["body_identity"],
                              "reference source body")
                require(saved["complete_body_equal_after_listed_substitutions"] is True,
                        "inventory source relation")
            else:
                field = "selector_body" if role == "f38" else "provider_body"
                bind_identity(row["canonical_helper_pair"][field], definition["body_identity"],
                              "helper body")
            selected[role] = {
                "actual_source_name": actual, "reference_source_name": role,
                "source_offset": definition["source_offset"],
                "source_order": definition["order"],
                "body_identity": definition["body_identity"],
                "reference_body_identity": canonical["body_identity"],
                "complete_body_equal_after_only_name_replacements": True,
                "exact_replacements": changes, "ABI": expected_abi,
                "source_function_is_exported_f0": actual == "f0",
                "public_wrapper_refinement": "PENDING",
            }
        receipts[name] = selected
    return parsed, receipts


def align8(value):
    return (value + 7) & ~7


def inspect_elf(raw, spec):
    require(type(raw) is bytes and len(raw) <= 1048576, "bounded ELF")
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    require(raw[:16] == ident and len(raw) >= 512, "ELF identity")
    header = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    text_length = spec["text_identity"]["bytes"]
    integer(text_length, 1, 1048576, "text size")
    sym_offset = align8(64 + text_length)
    strings_offset = sym_offset + 72
    section_strings = (b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
                       b".note.GNU-stack\0.rela.text\0")
    section_strings_offset = strings_offset + 4
    shoff = align8(section_strings_offset + len(section_strings))
    expected_header = (1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 7, 4)
    require(header == expected_header and len(raw) == shoff + 7 * 64,
            "complete canonical ELF header/layout", spec["name"])
    require(len(spec["exports"]) == 1, "one saved export")
    export = spec["exports"][0]
    require(set(export) == {"name", "offset", "bytes"} and export["name"] == "f0",
            "saved f0 export")
    integer(export["offset"], 0, text_length - 1, "export offset")
    integer(export["bytes"], 1, text_length, "export bytes")
    require(export["offset"] + export["bytes"] == text_length, "wrapper suffix")
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 1, 6, 0, 64, text_length, 0, 0, 16, 0),
        (7, 2, 0, 0, sym_offset, 72, 3, 2, 8, 24),
        (15, 3, 0, 0, strings_offset, 4, 0, 0, 1, 0),
        (23, 3, 0, 0, section_strings_offset, len(section_strings), 0, 0, 1, 0),
        (33, 1, 0, 0, shoff, 0, 0, 0, 1, 0),
        (49, 4, 0, 0, shoff, 0, 2, 1, 8, 24),
    ]
    text = raw[64:64 + text_length]
    bind_identity(identity(text), spec["text_identity"], "complete ELF text")
    expected = bytearray(len(raw))
    expected[:16] = ident
    struct.pack_into("<HHIQQQIHHHHHH", expected, 16, *expected_header)
    expected[64:64 + text_length] = text
    symbols = [(0, 0, 0, 0, 0, 0), (0, 3, 0, 1, 0, 0),
               (1, 18, 0, 1, export["offset"], export["bytes"])]
    for index, symbol in enumerate(symbols):
        struct.pack_into("<IBBHQQ", expected, sym_offset + 24 * index, *symbol)
    expected[strings_offset:strings_offset + 4] = b"\0f0\0"
    expected[section_strings_offset:section_strings_offset + len(section_strings)] = section_strings
    for index, section in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", expected, shoff + 64 * index, *section)
    require(bytes(expected) == raw, "every nontext ELF byte reconstructed", spec["name"])
    return text, {
        "whole_object": identity(raw), "text": identity(text), "text_file_offset": 64,
        "section_count": 7, "symbol_count": 3, "undefined_symbols": 0,
        "relocation_records": 0, "section_offsets": {
            "symtab": sym_offset, "strtab": strings_offset,
            "shstrtab": section_strings_offset, "section_table": shoff,
        },
        "all_nontext_bytes_including_zero_padding_reconstructed": True,
        "GNU_stack_section_requests_no_executable_stack": True,
        "actual_process_stack_permissions_observed": False,
        "export": export,
        "public_wrapper": {
            "text_start": export["offset"], "text_end": text_length,
            "bytes": export["bytes"],
            "identity": identity(text[export["offset"]:]),
            "status": "PENDING_SOURCE_ABI_CONTROL_AND_CALLER_BINDING",
            "instructions_decoded_here": False, "semantic_refinement": False,
        },
    }

def bind_completed_composition(data):
    composition = data["composition"]
    original = data["composition_original"]
    observer = data["composition_observer"]
    terminal = data["composition_stdout"]
    require(composition["schema"] == "heptakernel.f10-full-callee-saved-composition.v1"
            and composition["status"] == "SAVED_CONDITIONAL_F10_CALLEE_COMPOSITION_JOIN_PASS",
            "completed composition")
    require(original["schema"] ==
            "heptakernel.f10-callee-corrected-composition-original-execution.v1"
            and original["status"] == "ONE_NEW_CONDITIONAL_SAVED_COMPOSITION_COMPLETE",
            "composition original")
    require(observer["schema"] == "heptakernel.f10-callee-composition-observer.v1"
            and observer["status"] == "ONE_NEW_SAVED_COMPOSITION_OBSERVATION_PASS",
            "composition observer")
    require(original["initial"]["chunk_id"] == "064bbd" and
            original["initial"]["session_id"] == 61439 and
            original["original_terminal"]["chunk_id"] == "94879c" and
            original["original_terminal"]["exit_code"] == 0,
            "unique original composition terminal")
    require(original["retries"] == 0 and original["target_compiler_guest_owner_calls"] == 0,
            "composition no replay/target")
    bind_identity(composition["whole_object"], PIN_BY_ROLE["object_" + REFERENCE],
                  "reference composition object")
    bind_identity(composition["whole_HIA_source"], PIN_BY_ROLE["source_" + REFERENCE],
                  "reference composition source")
    for value in (original["result"], observer["composition_result"],
                  terminal["composition_result"]):
        bind_identity(value, PIN_BY_ROLE["composition"], "original composition result")
    for value in (original["observer_report"], terminal["report"]):
        bind_identity(value, PIN_BY_ROLE["composition_observer"], "original observer report")
    bind_identity(original["complete_stdout"], PIN_BY_ROLE["composition_stdout"],
                  "original stdout")
    bind_identity(original["complete_stderr"], PIN_BY_ROLE["empty_stderr"],
                  "original stderr")
    require(original["complete_stdout"]["text"].encode("ascii") ==
            data["_raw_composition_stdout"] and
            original["complete_stderr"]["text"] == "", "original complete streams")
    require(original["independent_failure_marker_absent"] is True and
            original["first_failure"] is None and observer["first_failure"] is None,
            "composition failure absent")
    expected_calls = {
        "compilers": 0, "compose_saved_relations": 1, "finite_predicate_controls": 3,
        "guest": 0, "new_module_loads": 1, "old_decoders": 0, "old_producers": 0,
        "old_reviewers": 0, "refs_written": 0, "targets": 0,
    }
    require(original["calls"] == observer["calls"] == expected_calls, "original call counts")
    require(observer["all_51_whole_afterreads_equal"] is True and
            original["all_51_whole_afterreads_equal"] is True and
            original["whole_afterread_count"] == 51, "original whole afterreads")
    before, after = observer["complete_input_before"], observer["complete_input_after"]
    require(type(before) is dict and type(after) is dict and
            set(before) == set(after) and len(before) == 51, "original receipt roles")
    for role in before:
        require(after[role]["equal_to_before"] is True, "saved postread equal", role)
        bind_identity(after[role]["whole"], before[role], "saved postread identity " + role)
        require(after[role]["whole"]["stat"] == before[role]["stat"],
                "saved postread stable stat", role)
    require(terminal["schema"] == "heptakernel.f10-callee-observer-terminal.v1" and
            terminal["status"] == observer["status"] and
            terminal["complete_postreads_equal"] is True and
            terminal["whole_afterreads"] == 51 and terminal["module_calls"] == 1 and
            terminal["local_predicate_controls"] == 3 and
            terminal["old_producer_decoder_or_target_calls"] == 0 and
            terminal["unconditional_kernel_qualification"] is False,
            "saved stdout schema")
    active = composition["active_caller_environmental_premises"]
    history = composition["retained_original_caller_premises_as_historical_evidence"]
    require(len(history) == 13 and len(active) == 10 and
            [x["original_index"] for x in active] == [0, 1, 2, 3, 4, 5, 6, 7, 9, 10],
            "noncircular active premise classification")
    require(composition["discharged_behavioral_premise_used_as_antecedent"] is False and
            composition["indirect_original_scope_premise_used_as_antecedent"] is False and
            composition["original_caller_return_conclusion_used_as_antecedent"] is False,
            "derived behavior not assumed")
    require(composition["caller_paths"] == 7 and
            composition["unreduced_conjunctions"] == len(composition["cases"]) == 26 and
            composition["normal_result_set_under_all_stated_premises"] == [0, 65, 66] and
            composition["all_conjunctions_asserted_feasible"] is False and
            composition["whole_system_gates_closed"] == 0, "saved composition coverage")
    require({k: len(v) for k, v in composition["callee_preconditions"].items()} ==
            {"f11": 11, "f12": 11, "f38_f39": 9}, "complete callee premises")
    require(len(composition["explicit_normal_completion_scope"]) == 4 and
            all(value is False for value in composition["conditionality"].values()),
            "saved conditional scope")
    return {
        "result_identity": PIN_BY_ROLE["composition"],
        "original_identity": PIN_BY_ROLE["composition_original"],
        "observer_identity": PIN_BY_ROLE["composition_observer"],
        "unique_original_terminal": {"initial": "064bbd", "session": 61439,
                                     "terminal": "94879c", "exit_code": 0},
        "historical_51_receipts_checked": 51,
        "caller_paths": 7, "unreduced_conjunctions": 26,
        "all_13_original_caller_premises": history,
        "all_10_active_reference_environmental_premises": active,
        "all_reference_callee_premises": composition["callee_preconditions"],
        "explicit_reference_normal_completion_scope":
            composition["explicit_normal_completion_scope"],
        "reference_separate_normal_event_and_physical_requirements":
            composition["separate_normal_event_and_physical_requirements"],
        "reference_conditionality": composition["conditionality"],
        "reference_only": True,
        "premises_not_automatically_reasserted_for_a_different_object": True,
        "case_semantics_recomputed_by_this_byte_reader": False,
        "old_composition_or_observer_called": 0,
    }

def control_from_raw(raw, offset):
    """Only the finite relative-control encodings in the pinned profiles."""
    integer(offset, 0, 1048576, "instruction offset")
    relative = None
    kind, mnemonic, opcode = "fallthrough", None, None
    if len(raw) == 5 and raw[0] in (0xE8, 0xE9):
        kind = "direct_call" if raw[0] == 0xE8 else "direct_jump"
        mnemonic = "call" if raw[0] == 0xE8 else "jmp"
        opcode = raw[:1].hex()
        relative = raw[1:]
    elif len(raw) == 6 and raw[:2] == b"\x0f\x84":
        kind, mnemonic, opcode, relative = "conditional_branch", "je", "0f84", raw[2:]
    elif len(raw) == 2 and raw[0] in (0x72, 0x74):
        kind = "conditional_branch"
        mnemonic = "jb" if raw[0] == 0x72 else "je"
        opcode, relative = raw[:1].hex(), raw[1:]
    elif raw == b"\xc3":
        kind, mnemonic, opcode = "return", "ret", "c3"
    elif raw == b"\x0f\x0b":
        kind, mnemonic, opcode = "trap", "ud2", "0f0b"
    else:
        # This is not a general decoder. Its ordinary rows are byte-for-byte
        # supplied by the complete fixed report, not inferred from this branch.
        require(raw and raw[0] not in (0xE8, 0xE9, 0xEB, 0xC2, 0xC3, 0xCA, 0xCB)
                and not (0x70 <= raw[0] <= 0x7F)
                and raw[:2] != b"\x0f\x0b"
                and not (len(raw) >= 2 and raw[0] == 0x0F and 0x80 <= raw[1] <= 0x8F),
                "unsupported control encoding", raw.hex())
    following = offset + len(raw)
    displacement = None if relative is None else int.from_bytes(relative, "little", signed=True)
    target = None if relative is None else following + displacement
    fallthrough = following if kind in ("fallthrough", "conditional_branch", "direct_call") else None
    return {
        "kind": kind, "mnemonic": mnemonic, "opcode_hex": opcode,
        "target": target, "fallthrough": fallthrough,
        "trap": "#UD" if kind == "trap" else None,
        "call_fallthrough_requires_normal_return": kind == "direct_call",
        "relative_bytes": relative, "displacement": displacement,
    }


def bind_reference_row(row, reference_text):
    offset = integer(row["text_offset"], 0, len(reference_text) - 1, "reference row offset")
    size = integer(row["size"], 1, 15, "reference row size")
    require(type(row["raw_hex"]) is str and
            re.fullmatch(r"(?:[0-9a-f]{2})+", row["raw_hex"]) is not None,
            "reference raw hex")
    raw = bytes.fromhex(row["raw_hex"])
    require(len(raw) == size and row["next_offset"] == offset + size and
            reference_text[offset:offset + size] == raw, "raw row full bytes", offset)
    flow = control_from_raw(raw, offset)
    expected_control = {key: flow[key] for key in
                        ("kind", "fallthrough", "target", "trap",
                         "call_fallthrough_requires_normal_return")}
    require(row["control"] == expected_control, "raw control/report agreement", offset)
    if flow["mnemonic"] is None:
        require(row["mnemonic"] in ORDINARY_MNEMONICS, "ordinary mnemonic", offset)
        set_conditions = {
            "setb": ("0f92c0", ["CF"], "CF == 1"),
            "setbe": ("0f96c0", ["CF", "ZF"], "CF == 1 or ZF == 1"),
            "sete": ("0f94c0", ["ZF"], "ZF == 1"),
            "setne": ("0f95c0", ["ZF"], "ZF == 0"),
        }
        if row["mnemonic"] in set_conditions:
            expected_raw, flags_read, predicate = set_conditions[row["mnemonic"]]
            require(raw.hex() == expected_raw and row["condition"] ==
                    {"flags_read": flags_read, "predicate": predicate} and
                    row["flags"]["read"] == flags_read,
                    "exact saved SETcc condition", offset)
        else:
            require(row["condition"] is None, "ordinary condition", offset)
    else:
        require(row["mnemonic"] == flow["mnemonic"] and
                row["encoding"]["opcode_hex"] == flow["opcode_hex"] and
                row["encoding"]["legacy_prefixes"] == [] and
                row["encoding"]["rex"] is None, "raw control encoding metadata", offset)
    if flow["relative_bytes"] is not None:
        require(len(row["operands"]) == 1, "one relative operand", offset)
        operand = row["operands"][0]
        relative = flow["relative_bytes"]
        signed = flow["displacement"]
        require(operand["kind"] == "relative_target" and operand["access"] == "control"
                and operand["text_offset"] == flow["target"], "relative target metadata", offset)
        require(operand["encoding"] == {
            "access": "read", "effective_value": signed & U64_MASK,
            "encoded_width": len(relative) * 8, "interpretation": "sign_extend",
            "kind": "immediate", "operation_width": 64, "raw_hex": relative.hex(),
            "signed_value": signed, "unsigned_value": int.from_bytes(relative, "little"),
        }, "lossless signed relative encoding", offset)
    else:
        require(not any(x.get("kind") == "relative_target" for x in row["operands"]),
                "no hidden relative operand", offset)
    if flow["kind"] == "conditional_branch":
        flag = "CF" if row["mnemonic"] == "jb" else "ZF"
        require(row["condition"] == {"flags_read": [flag], "predicate": flag + " == 1"},
                "branch condition annotation", offset)
    elif flow["mnemonic"] is not None:
        require(row["condition"] is None, "nonbranch condition", offset)
    for operand in row["operands"]:
        if operand.get("kind") != "memory":
            continue
        require(operand["address_width"] == 64 and
                operand["base"] in ("rbp", "rsp", "rdi", "rdx") and
                operand["index"] is None and operand["scale"] == 1 and
                operand["rip_next_offset"] is None and
                operand["rip_relative_target"] is None,
                "no RIP data addressing or indexed address", offset)
        displacement = integer(operand["displacement"], -(1 << 31), (1 << 31) - 1,
                               "memory displacement")
        if operand["base"] == "rbp":
            require(displacement < 0, "no explicit parent BP/RET cell as data", offset)
        if operand["base"] == "rsp":
            require(row["mnemonic"] == "mov" and displacement == 0 and
                    operand["access"] == "read" and operand["width"] == 64,
                    "only recorded stack probe through RSP", offset)
    if flow["kind"] == "direct_call":
        require(row["stack_effect"]["rsp_change_at_transfer"] == -8 and
                row["stack_effect"]["memory"] == [
                    {"access": "write", "address": "old_rsp - 8",
                     "value": "next_offset", "width": 64}],
                "CALL return cell annotation", offset)
    if flow["kind"] == "return":
        require(row["stack_effect"]["rsp_change"] == 8 and
                row["stack_effect"]["rip_after"] == "qword[old_rsp]" and
                row["stack_effect"]["memory"] ==
                [{"access": "read", "address": "old_rsp", "width": 64}],
                "RET normal control cell annotation", offset)
    return flow


def edges_for(offset, flow):
    kind = flow["kind"]
    if kind == "fallthrough":
        return [(offset, "fallthrough", flow["fallthrough"])]
    if kind == "conditional_branch":
        return [(offset, "conditional_branch", flow["target"]),
                (offset, "fallthrough", flow["fallthrough"])]
    if kind == "direct_jump":
        return [(offset, "direct_jump", flow["target"])]
    if kind == "direct_call":
        return [(offset, "direct_call", flow["target"]),
                (offset, "normal_call_return_continuation", flow["fallthrough"])]
    if kind == "return":
        return [(offset, "return", "return_to_caller")]
    require(kind == "trap", "closed flow kind")
    return [(offset, "trap", "#UD")]


def normalize_saved_edges(edges, row_map, profile):
    projected = []
    for edge in edges:
        offset = edge["from"]
        require(offset in row_map, "saved edge source", offset)
        kind = edge["kind"]
        flow = row_map[offset]["flow"]
        if kind == "fallthrough" and flow["kind"] == "direct_call":
            require(profile == "f10" and
                    edge["requires_callee_returns_normally_to_exact_continuation"] is True,
                    "saved normal CALL continuation", offset)
            kind = "normal_call_return_continuation"
        elif kind == "normal_call_return_continuation":
            require(profile == "prefix" and
                    edge["requires_callee_normal_return"] is True,
                    "saved prefix CALL continuation", offset)
        elif kind == "trap_terminal":
            require(profile == "prefix" and edge["to"] == "#UD",
                    "saved prefix trap label", offset)
            kind = "trap"
        if kind == "return":
            require(edge["to"] == "return_to_caller" and
                    edge["return_address_and_CET_validity_proved"] is False,
                    "saved return boundary", offset)
        projected.append((offset, kind, edge["to"]))
    require(len(projected) == len(set(projected)), "unique saved edges")
    return projected


def require_branch_boundary(target, boundaries):
    require(target in boundaries, "BRANCH_TARGET_NOT_BOUNDARY", target)


def require_exact_callee(target, entry):
    require(target == entry, "CALL_TARGET_NOT_EXACT_CALLEE", (target, entry))


def build_templates(data, reference_text):
    refspec = MODULE_BY_NAME[REFERENCE]
    for role, (schema, status_value) in DECODER_SCHEMAS.items():
        report = data[role]
        require(report["schema"] == schema and report["status"] == status_value and
                report["complete_postreads_equal"] is True, "fixed decoder report " + role)
        bind_identity(report["inputs"]["object"], PIN_BY_ROLE[refspec["object_role"]],
                      "decoder reference object")
        bind_identity(report["inputs"]["source"], PIN_BY_ROLE[refspec["source_role"]],
                      "decoder reference source")
        bind_identity(report["text_section"], identity(reference_text), "decoder full text")
        require(report["text_section"]["file_offset"] == 64, "decoder text offset")
    f12_prefix = [row for row in data["prefix_decoder"]["instructions"] if row["prefix"] == "f12"]
    require(len(f12_prefix) == 274 and len(data["f12_suffix_decoder"]["instructions"]) == 231,
            "complete f12 two saved ranges")
    selected = {
        "f10": data["f10_decoder"]["instructions"],
        "f11": data["f11_decoder"]["instructions"],
        "f12": f12_prefix + data["f12_suffix_decoder"]["instructions"],
        "f38": [r for r in data["helper_decoder"]["instructions"]
                if 70373 <= r["text_offset"] < 71924],
        "f39": [r for r in data["helper_decoder"]["instructions"]
                if 71924 <= r["text_offset"] < 72371],
    }
    require(sum(len(rows) for rows in selected.values()) == 1567, "reference row count")
    templates = {}
    global_rows = {}
    all_calls = []
    for role, saved_rows in selected.items():
        spec = FUNCTIONS[role]
        require(len(saved_rows) == spec["rows"], "function complete row count", role)
        position = spec["start"]
        rows, edges = [], []
        for saved in saved_rows:
            require(saved["text_offset"] == position, "contiguous full function rows", role)
            flow = bind_reference_row(saved, reference_text)
            row = {"saved": saved, "flow": flow, "raw": bytes.fromhex(saved["raw_hex"])}
            rows.append(row)
            require(position not in global_rows, "disjoint reference rows")
            global_rows[position] = row
            edges.extend(edges_for(position, flow))
            if flow["kind"] == "direct_call":
                require(position in CALLS and CALLS[position][0] == role and
                        CALLS[position][2] == saved["next_offset"],
                        "closed reference CALL slots", position)
                require_exact_callee(flow["target"], FUNCTIONS[CALLS[position][1]]["start"])
                all_calls.append(position)
            position = saved["next_offset"]
        require(position == spec["end"], "full function endpoint", role)
        raw = reference_text[spec["start"]:spec["end"]]
        prologue = b"\x55\x48\x89\xe5\x48\x81\xec" + struct.pack("<I", spec["frame"]) + b"\x48\x8b\x04\x24"
        require(raw.startswith(prologue), "complete frame/probe prologue", role)
        boundaries = {row["saved"]["text_offset"] for row in rows}
        for index, row in enumerate(rows):
            offset = row["saved"]["text_offset"]
            flow = row["flow"]
            if flow["kind"] in ("conditional_branch", "direct_jump"):
                require_branch_boundary(flow["target"], boundaries)
            if flow["fallthrough"] is not None:
                require_branch_boundary(flow["fallthrough"], boundaries)
            if flow["kind"] == "return":
                require(index > 0 and rows[index - 1]["raw"] == b"\xc9" and
                        rows[index - 1]["saved"]["next_offset"] == offset,
                        "every RET immediately follows LEAVE", offset)
        patches = [(offset + 1 - spec["start"], 4) for offset in sorted(CALLS)
                   if CALLS[offset][0] == role]
        templates[role] = {
            "spec": spec, "raw": raw, "rows": rows, "edges": edges,
            "boundaries": boundaries, "patches": patches,
        }
    require(sorted(all_calls) == sorted(CALLS), "all five reference CALLs")
    for role in ("f10", "f11"):
        report = data[role + "_decoder"]
        current = {r["saved"]["text_offset"]: r for r in templates[role]["rows"]}
        projected = normalize_saved_edges(report["graph"]["edges"], current, role)
        require(set(projected) == set(templates[role]["edges"]) and
                len(projected) == len(templates[role]["edges"]),
                "complete saved graph/raw relation", role)
        bind_identity(report["interval"]["identity"], identity(templates[role]["raw"]),
                      "decoder complete interval identity")
    prefix_graphs = [p for p in data["prefix_decoder"]["graph"]["prefixes"] if p["name"] == "f12"]
    require(len(prefix_graphs) == 1, "unique f12 prefix graph")
    prefix_offsets = {r["text_offset"] for r in f12_prefix}
    suffix_offsets = {r["text_offset"] for r in data["f12_suffix_decoder"]["instructions"]}
    row_map = {r["saved"]["text_offset"]: r for r in templates["f12"]["rows"]}
    p_edges = normalize_saved_edges(prefix_graphs[0]["edges"], row_map, "prefix")
    s_edges = normalize_saved_edges(data["f12_suffix_decoder"]["graph"]["edges"], row_map, "suffix")
    require({e[0] for e in p_edges} == prefix_offsets and
            {e[0] for e in s_edges} == suffix_offsets and
            not (prefix_offsets & suffix_offsets), "f12 split edge coverage")
    require(set(p_edges + s_edges) == set(templates["f12"]["edges"]) and
            len(p_edges) + len(s_edges) == len(templates["f12"]["edges"]),
            "full f12 saved graph including CALL continuation")
    h = data["helper_decoder"]
    for role in ("f38", "f39"):
        saved = [f for f in h["graph"]["functions"] if f["name"] == role]
        require(len(saved) == 1 and saved[0]["start"] == FUNCTIONS[role]["start"] and
                saved[0]["end"] == FUNCTIONS[role]["end"], "helper saved interval")
        expected = [e for e in templates[role]["edges"]
                    if e[1] in ("conditional_branch", "direct_jump", "direct_call")]
        projected = [(e["from"], e["kind"], e["to"]) for e in saved[0]["control_edges"]]
        require(len(projected) == len(set(projected)) and set(projected) == set(expected),
                "helper saved control edges", role)
    require(h["graph"]["return_sites"] ==
            sorted(e[0] for role in ("f38", "f39") for e in templates[role]["edges"]
                   if e[1] == "return"), "all helper RET sites")
    require(h["graph"]["trap_sites"] ==
            sorted(e[0] for role in ("f38", "f39") for e in templates[role]["edges"]
                   if e[1] == "trap"), "all helper UD2 sites")
    bind_identity(h["interval"], identity(reference_text[70373:72371]),
                  "whole helper pair")
    require(sum(len(t["edges"]) for t in templates.values()) == 1612,
            "reference complete edge count")
    return templates

def immutable_segments(length, patches):
    position = 0
    result = []
    for offset, width in patches:
        integer(offset, 0, length - 1, "patch offset")
        require(width == 4 and position <= offset and offset + width <= length,
                "exact nonoverlapping rel32 patches")
        if position < offset:
            result.append((position, offset))
        position = offset + width
    if position < length:
        result.append((position, length))
    require(result, "at least one immutable segment")
    return result


def require_immutable_equal(reference, candidate, patches):
    require(len(reference) == len(candidate), "IMMUTABLE_LENGTH_MISMATCH")
    for start, end in immutable_segments(len(reference), patches):
        require(reference[start:end] == candidate[start:end],
                "IMMUTABLE_BYTE_MISMATCH", (start, end))


def locate_unique_slice(text, template, private_end):
    reference = template["raw"]
    segments = immutable_segments(len(reference), template["patches"])
    anchor_start, anchor_end = max(segments, key=lambda span: span[1] - span[0])
    anchor = reference[anchor_start:anchor_end]
    require(len(anchor) >= 32, "sufficient immutable anchor")
    cursor = 0
    hits = 0
    candidates = []
    while True:
        location = text.find(anchor, cursor, private_end)
        if location < 0:
            break
        hits += 1
        require(hits <= LIMITS["max_candidate_anchor_hits"], "candidate anchor budget")
        start = location - anchor_start
        end = start + len(reference)
        if 0 <= start and end <= private_end:
            candidate = text[start:end]
            if all(reference[a:b] == candidate[a:b] for a, b in segments):
                candidates.append(start)
        cursor = location + 1
    require(len(candidates) == 1, "UNIQUE_COMPLETE_PRIVATE_SLICE_REQUIRED",
            {"count": len(candidates), "candidates": candidates[:16]})
    return candidates[0], {
        "immutable_anchor_relative_range": [anchor_start, anchor_end],
        "anchor_occurrences_examined": hits,
        "complete_masked_matches": len(candidates),
        "discovery_is_not_public_entry_refinement": True,
    }


def require_nonoverlap(intervals):
    ordered = sorted(intervals, key=lambda item: (item[1], item[2], item[0]))
    for name, start, end in ordered:
        require(type(start) is int and type(end) is int and 0 <= start < end,
                "valid private interval", name)
    for left, right in zip(ordered, ordered[1:]):
        require(left[2] <= right[1], "PRIVATE_INTERVAL_OVERLAP", (left[0], right[0]))


def map_one_module(spec, text, elf, source_receipts, templates):
    roles = spec["roles"]
    private_end = spec["exports"][0]["offset"]
    starts = {}
    searches = {}
    for role in roles:
        start, search = locate_unique_slice(text, templates[role], private_end)
        starts[role], searches[role] = start, search
    intervals = [(role, start, start + len(templates[role]["raw"]))
                 for role, start in starts.items()]
    require_nonoverlap(intervals)
    require(all(end <= private_end for _, _, end in intervals), "private/public separation")
    source_order = sorted(roles, key=lambda role: source_receipts[role]["source_order"])
    machine_order = sorted(roles, key=lambda role: starts[role])
    require(source_order == machine_order, "complete selected source/byte order")
    require(starts["f38"] + len(templates["f38"]["raw"]) == starts["f39"],
            "contiguous canonical helper pair")
    require(starts["f39"] + len(templates["f39"]["raw"]) == private_end,
            "complete helper pair ends at wrapper boundary")
    if spec["name"] == REFERENCE:
        require(starts == {role: FUNCTIONS[role]["start"] for role in roles},
                "reference entries found exactly")
    output_functions = {}
    mapped_edges = []
    mapped_rows = []
    call_rows = []
    returns = []
    traps = []
    total_bytes = 0
    for role in roles:
        template = templates[role]
        ref_start = FUNCTIONS[role]["start"]
        start = starts[role]
        delta = start - ref_start
        reference = template["raw"]
        actual = text[start:start + len(reference)]
        require_immutable_equal(reference, actual, template["patches"])
        expected = bytearray(reference)
        allowed = set()
        call_patches = []
        for at in sorted(CALLS):
            if CALLS[at][0] != role:
                continue
            callee = CALLS[at][1]
            require(callee in starts, "mapped callee present", callee)
            mapped_at = at + delta
            continuation = mapped_at + 5
            target = starts[callee]
            displacement = target - continuation
            require(-(1 << 31) <= displacement < (1 << 31), "representable mapped rel32")
            relative = at + 1 - ref_start
            encoded = struct.pack("<i", displacement)
            expected[relative:relative + 4] = encoded
            allowed.update(range(relative, relative + 4))
            decoded = control_from_raw(actual[relative - 1:relative + 4], mapped_at)
            require(decoded["kind"] == "direct_call", "mapped CALL encoding")
            require_exact_callee(decoded["target"], target)
            require(decoded["fallthrough"] == continuation, "mapped CALL next address")
            patch = {
                "caller": role, "callee": callee,
                "reference_call": at, "mapped_call": mapped_at,
                "operand_relative_range": [relative, relative + 4],
                "reference_displacement_bytes": reference[relative:relative + 4].hex(),
                "mapped_displacement_bytes": encoded.hex(),
                "reference_target": FUNCTIONS[callee]["start"], "mapped_target": target,
                "reference_normal_return_address": at + 5,
                "mapped_normal_return_address": continuation,
                "normal_return_required": True,
                "actual_return_or_CET_validity_proved": False,
                "control_word_correspondence_is_only_an_address_mapping": True,
            }
            call_patches.append(patch)
            call_rows.append(patch)
        require(bytes(expected) == actual, "FULL_RECONSTRUCTED_SLICE_EQUALS_OBJECT",
                spec["name"] + "/" + role)
        differences = [index for index, (a, b) in enumerate(zip(reference, actual)) if a != b]
        require(set(differences) <= allowed, "ONLY_LISTED_CALL_OPERANDS_MAY_DIFFER")
        mapped_boundaries = {offset + delta for offset in template["boundaries"]}
        for row in template["rows"]:
            saved, ref_flow = row["saved"], row["flow"]
            ref_offset = saved["text_offset"]
            offset = ref_offset + delta
            actual_raw = text[offset:offset + saved["size"]]
            flow = control_from_raw(actual_raw, offset)
            require(flow["kind"] == ref_flow["kind"] and
                    flow["mnemonic"] == ref_flow["mnemonic"] and
                    flow["opcode_hex"] == ref_flow["opcode_hex"],
                    "same mapped control opcode", offset)
            if flow["kind"] == "direct_call":
                callee = CALLS[ref_offset][1]
                require_exact_callee(flow["target"], starts[callee])
            elif ref_flow["target"] is not None:
                require(flow["target"] == ref_flow["target"] + delta,
                        "same relative branch under translation", offset)
                require_branch_boundary(flow["target"], mapped_boundaries)
            if ref_flow["fallthrough"] is not None:
                require(flow["fallthrough"] == ref_flow["fallthrough"] + delta,
                        "same next address under translation", offset)
                require_branch_boundary(flow["fallthrough"], mapped_boundaries)
            require(flow["trap"] == ref_flow["trap"], "same exception boundary", offset)
            if flow["kind"] != "direct_call":
                require(actual_raw == row["raw"], "noncall row whole bytes", offset)
            mapped_rows.append({
                "function": role, "reference_offset": ref_offset, "text_offset": offset,
                "size": saved["size"], "raw_hex": actual_raw.hex(),
                "mnemonic": saved["mnemonic"],
                "only_relative_CALL_operand_can_differ": flow["kind"] == "direct_call",
                "all_other_encoding_bytes_identical": True,
            })
            for frm, kind, to in edges_for(offset, flow):
                mapped_edges.append({"function": role, "from": frm, "kind": kind, "to": to})
            if flow["kind"] == "return":
                require(text[offset - 1:offset + 1] == b"\xc9\xc3",
                        "mapped normal epilogue bytes", offset)
                returns.append({"function": role, "reference_RET": ref_offset,
                                "mapped_RET": offset, "mapped_LEAVE": offset - 1,
                                "normal_control_cell_required": True,
                                "CET_or_actual_return_destination_proved": False})
            if flow["kind"] == "trap":
                traps.append({"function": role, "reference_UD2": ref_offset,
                              "mapped_UD2": offset, "exception_handler_outside_scope": True})
        output_functions[role] = {
            "source": source_receipts[role],
            "reference_text_range": [ref_start, FUNCTIONS[role]["end"]],
            "mapped_text_range": [start, start + len(reference)],
            "mapped_file_range": [64 + start, 64 + start + len(reference)],
            "translation": delta, "bytes": len(reference),
            "reference_slice": identity(reference), "mapped_slice": identity(actual),
            "complete_reconstructed_byte_equality": True,
            "actual_different_relative_bytes": differences,
            "only_permitted_call_operand_ranges": template["patches"],
            "call_operand_relations": call_patches,
            "full_frame_prologue_and_probe_bytes_identical": True,
            "frame_bytes": FUNCTIONS[role]["frame"],
            "instruction_count": len(template["rows"]),
            "complete_byte_match_discovery": searches[role],
            "conditional_private_interval_only": True,
        }
        total_bytes += len(reference)
    require(len(mapped_rows) == sum(FUNCTIONS[role]["rows"] for role in roles),
            "complete mapped rows")
    require(len(mapped_edges) == sum(len(templates[role]["edges"]) for role in roles),
            "complete mapped edges")
    return {
        "module": spec["name"], "source_path": spec["source_path"],
        "source_identity": PIN_BY_ROLE[spec["source_role"]],
        "object_identity": PIN_BY_ROLE[spec["object_role"]],
        "whole_ELF": elf, "private_function_relations": output_functions,
        "source_order_and_private_interval_order": source_order,
        "private_intervals_pairwise_disjoint": True,
        "all_private_intervals_before_public_wrapper": True,
        "instruction_rows": mapped_rows, "control_edges": mapped_edges,
        "direct_calls": call_rows, "return_positions": returns,
        "exception_boundaries": traps, "mapped_bytes": total_bytes,
        "counts": {"private_functions": len(roles), "instructions": len(mapped_rows),
                   "edges": len(mapped_edges), "calls": len(call_rows),
                   "RET_sites": len(returns), "UD2_sites": len(traps)},
        "wrapper_status": "PENDING_SOURCE_ABI_CONTROL_AND_CALLER_BINDING",
        "entry_reachability_or_wrapper_to_private_body_proved": False,
        "new_machine_semantics_or_frame_alias_proof": False,
        "actual_object_or_privileged_instruction_executions": 0,
    }


def finite_local_refusals(templates):
    controls = []
    def expect(name, code, action):
        try:
            action()
        except Refusal as error:
            require(error.code == code, "negative control exact failure", name)
            controls.append({"name": name, "expected_refusal": code,
                             "observed_refusal": error.code, "rejected": True})
        else:
            raise Refusal("negative control unexpectedly accepted", name)
    template = templates["f10"]
    reference = template["raw"]
    changed = bytes([reference[0] ^ 1]) + reference[1:]
    expect("one immutable prologue byte changed", "IMMUTABLE_BYTE_MISMATCH",
           lambda: require_immutable_equal(reference, changed, template["patches"]))
    expect("direct CALL interior target instead of exact entry", "CALL_TARGET_NOT_EXACT_CALLEE",
           lambda: require_exact_callee(FUNCTIONS["f38"]["start"] + 1,
                                        FUNCTIONS["f38"]["start"]))
    expect("two private intervals overlap", "PRIVATE_INTERVAL_OVERLAP",
           lambda: require_nonoverlap([("f10", 100, 100 + 2539), ("f11", 101, 101 + 1919)]))
    targets = [row["flow"]["target"] for row in template["rows"]
               if row["flow"]["kind"] == "conditional_branch" and
               row["flow"]["target"] + 1 not in template["boundaries"]]
    require(targets, "available real branch-interior negative")
    expect("branch target moves one byte into an instruction", "BRANCH_TARGET_NOT_BOUNDARY",
           lambda: require_branch_boundary(targets[0] + 1, template["boundaries"]))
    require(len(controls) == 4, "exact finite control count")
    return controls


def analyze_fixed_data(raws):
    data = {item["role"]: parse_json(raws[item["role"]], item["role"])
            for item in FIXED_INPUTS if item["kind"] == "json"}
    data["_raw_composition_stdout"] = raws["composition_stdout"]
    require(raws["empty_stderr"] == b"", "empty original stderr")
    inventory_rows = bind_inventory(data)
    parsed_sources, source_receipts = source_relations(raws, inventory_rows)
    texts = {}
    elf_reports = {}
    for spec in MODULES:
        text, elf = inspect_elf(raws[spec["object_role"]], spec)
        texts[spec["name"]], elf_reports[spec["name"]] = text, elf
    context = bind_completed_composition(data)
    templates = build_templates(data, texts[REFERENCE])
    modules = [map_one_module(spec, texts[spec["name"]], elf_reports[spec["name"]],
                              source_receipts[spec["name"]], templates) for spec in MODULES]
    totals = {key: sum(m["counts"][key] for m in modules)
              for key in ("private_functions", "instructions", "edges", "calls",
                          "RET_sites", "UD2_sites")}
    totals["mapped_function_bytes"] = sum(m["mapped_bytes"] for m in modules)
    require(totals == {
        "private_functions": 43, "instructions": 13369, "edges": 13755,
        "calls": 42, "RET_sites": 111, "UD2_sites": 146,
        "mapped_function_bytes": 81186,
    }, "complete nine-module derived totals")
    controls = finite_local_refusals(templates)
    reference_rows = []
    for role in FUNCTIONS:
        for row in templates[role]["rows"]:
            saved, flow = row["saved"], row["flow"]
            reference_rows.append({
                "function": role, "text_offset": saved["text_offset"],
                "size": saved["size"], "raw_hex": saved["raw_hex"],
                "mnemonic": saved["mnemonic"],
                "complete_saved_row_canonical_identity": identity(encode_json(saved)),
                "control": {k: flow[k] for k in
                            ("kind", "target", "fallthrough", "trap",
                             "call_fallthrough_requires_normal_return")},
            })
    return {
        "schema": SCHEMA, "status": "FIXED_PRIVATE_SLICE_BYTE_RELATIONS_PASS",
        "source_commit": SOURCE_COMMIT, "inventory_adoption_commit": INVENTORY_ADOPTION_COMMIT,
        "module_count": len(modules), "totals": totals,
        "modules": modules, "reference_instruction_rows": reference_rows,
        "reference_source_and_object": {
            "source": PIN_BY_ROLE["source_" + REFERENCE],
            "object": PIN_BY_ROLE["object_" + REFERENCE],
        },
        "reference_completed_conditional_composition": context,
        "decoder_report_identities": {k: PIN_BY_ROLE[k] for k in DECODER_SCHEMAS},
        "finite_local_refusal_controls": controls,
        "calls_in_this_observation": {
            "full_nine_module_passes": 1, "finite_local_refusal_predicates": 4,
            "old_decoders": 0, "old_proofs": 0, "old_authors_or_reviewers": 0,
            "new_general_decoder": 0, "compilers": 0, "objects_or_targets": 0,
            "guest": 0, "loaders_or_owners": 0, "refs_written": 0,
        },
        "scope_and_limits": [
            "Complete reference row framing comes from five pinned saved decoder reports; this program does not rerun or replace their decoding.",
            "Every relative control target is independently recomputed from its bounded raw operand. Every other selected byte must be identical to the reference.",
            "The unique full-slice match, disjointness, source order and exact direct-call graph bind conditional private intervals. They do not prove a public wrapper reaches those intervals.",
            "No public wrapper instruction or wrapper ABI is refined here, even when the matching HIA source function is named f0.",
            "Actual call return, exceptions, probes, memory accessibility and physical aliases are not observed. Normal return and disabled or separately excluded CET state remain premises.",
            "RBP-relative control cells are not explicit data operands in these saved slices. This does not exclude aliasing through external argument or shared-state pointers.",
            "Non-RIP data addressing and exact ordinary bytes are relocation premises only. No semantic transfer theorem is mechanically proved by this report.",
            "All old caller/callee environmental and frame conditions remain attached to the reference evidence. Instantiating them for another object requires separate review.",
            "Atomicity, fence ordering, IRQ, scheduling, concurrent interference and whole-kernel correctness are not upgraded.",
            "Only one saved object from each historical pair is freshly read. Equality of the second member is historical archive/table evidence, not a second current object read.",
        ],
        "qualified_runtime_or_kernel_gates": 0,
        "all_public_wrappers_pending": True,
    }

def secure_root():
    require(Path(__file__).absolute() == SOURCE, "fixed source location")
    require(Path.cwd() == Path("/"), "fixed working directory")
    no_symlink_ancestors(ROOT)
    st = os.lstat(ROOT)
    require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and
            stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == os.geteuid(),
            "exclusive private root")
    require(len(FIXED_INPUTS) == len(PIN_BY_ROLE) == 31 and
            sum(x["identity"]["bytes"] for x in FIXED_INPUTS) == 8550737 and
            len(MODULES) == len(MODULE_BY_NAME) == 9, "internal fixed table counts")
    require(sum(x["identity"]["bytes"] for x in FIXED_INPUTS)
            <= LIMITS["max_all_input_bytes"], "all input cap")
    for item in FIXED_INPUTS:
        require(item["relative_path"] == "inputs/" + item["role"] + ".data",
                "fixed input relative path")
    fresh_file(OUTPUT)


def install_limits():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for resource_id, value in (
        (resource.RLIMIT_CPU, LIMITS["cpu_seconds"]),
        (resource.RLIMIT_AS, LIMITS["address_space_bytes"]),
        (resource.RLIMIT_FSIZE, LIMITS["file_size_bytes"]),
        (resource.RLIMIT_NOFILE, LIMITS["open_files"]),
    ):
        resource.setrlimit(resource_id, (value, value))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(LIMITS["alarm_seconds"])


def afterread_all(entries, before):
    result = {}
    all_equal = len(before) == 37
    for entry in entries:
        role, path, pin, private, bootstrap = entry
        try:
            _, receipt = read_fixed(path, pin, private, bootstrap)
            prior = before.get(role)
            equal = prior is not None and receipt == prior
            result[role] = {"equal_to_before": equal, "whole": receipt}
            all_equal = all_equal and equal
        except Exception as error:
            all_equal = False
            result[role] = {
                "equal_to_before": False, "error_type": type(error).__name__,
                "error": str(error)[:600],
            }
    return result, all_equal and len(result) == 37


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-sha256", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    install_limits()
    started_ns = time.monotonic_ns()
    entries = [
        ("method", SOURCE, None, True, args.self_sha256),
        ("manifest", MANIFEST, None, True, args.manifest_sha256),
    ] + [
        (item["role"], ROOT / item["relative_path"], item["identity"], True, None)
        for item in FIXED_INPUTS
    ] + [
        (item["role"], Path(item["path"]), item["identity"], False, None)
        for item in HOSTS
    ]
    require(len(entries) == len({entry[0] for entry in entries}) == 37,
            "exact whole-read entries")
    before, raws = {}, {}
    failure = None
    relation = None
    analysis_started = False
    output_owned = False
    try:
        secure_root()
        for role, path, pin, private, bootstrap in entries:
            raw, receipt = read_fixed(path, pin, private, bootstrap)
            before[role] = receipt
            if role not in {x["role"] for x in HOSTS}:
                raws[role] = raw
        manifest = parse_json(raws["manifest"], "manifest")
        validate_manifest(manifest, identity(raws["method"]))
        OUTPUT.mkdir(mode=0o700)
        output_owned = True
        write_exclusive_json(BEGIN, {
            "schema": "heptakernel.f10-family-byte-relations-begin.v1",
            "status": "ONE_NEW_SAVED_DATA_INVOCATION_STARTED",
            "method": identity(raws["method"]), "manifest": identity(raws["manifest"]),
            "complete_whole_before": before, "limits": LIMITS,
            "unknown_or_failed_invocation_must_not_be_retried": True,
            "new_author_or_target_invocations": 0,
        })
        analysis_started = True
        relation = analyze_fixed_data(raws)
    except Exception as error:
        failure = {
            "type": type(error).__name__,
            "code": error.code if isinstance(error, Refusal) else None,
            "message": str(error)[:1200],
            "traceback": traceback.format_exc()[-16384:],
        }
    after, equal = afterread_all(entries, before)
    if failure is None and not equal:
        failure = {"type": "Refusal", "code": "complete whole afterreads",
                   "message": "All 37 fixed receipts must remain equal.", "traceback": ""}
    elapsed_ns = time.monotonic_ns() - started_ns
    if failure is not None:
        failed = {
            "schema": SCHEMA, "status": "FIRST_OBSERVATION_FAILED",
            "first_failure": failure, "analysis_entered": analysis_started,
            "complete_whole_before": before, "complete_whole_after": after,
            "all_37_whole_afterreads_equal": equal, "elapsed_ns": elapsed_ns,
            "old_methods_or_targets_called": 0,
            "successful_byte_relation_claim": False,
        }
        if output_owned:
            try:
                write_exclusive_json(FAILURE, failed)
            except Exception as preservation_error:
                try:
                    sys.stderr.write("failure preservation: " +
                                     str(preservation_error)[:1200] + "\n")
                except Exception:
                    pass
        try:
            sys.stderr.write(json.dumps({"status": failed["status"],
                                         "first_failure": failure}, sort_keys=True) + "\n")
            sys.stderr.flush()
        except Exception:
            pass
        return 1
    require(relation is not None and analysis_started, "one complete analysis")
    relation.update({
        "method_identity": identity(raws["method"]),
        "manifest_identity": identity(raws["manifest"]),
        "complete_whole_before": before, "complete_whole_after": after,
        "all_37_whole_afterreads_equal": True, "elapsed_ns": elapsed_ns,
        "first_failure": None,
        "success_requires_unique_outer_exit_zero_complete_stdio_and_no_failure": True,
    })
    try:
        report_identity = write_exclusive_json(REPORT, relation)
        summary = {
            "schema": "heptakernel.f10-family-byte-relations-terminal.v1",
            "status": relation["status"], "report": report_identity,
            "modules": 9, "totals": relation["totals"],
            "whole_afterreads": 37, "complete_postreads_equal": True,
            "local_refusal_controls": 4, "full_nine_module_passes": 1,
            "old_method_decoder_compiler_target_guest_calls": 0,
            "public_wrappers": "PENDING", "runtime_qualified": False,
        }
        sys.stdout.buffer.write(encode_json(summary))
        sys.stdout.buffer.flush()
    except Exception as error:
        # Keep a complete report if already published; a later output/stdio
        # failure still prevents an exit-zero successful handoff.
        failed = {
            "schema": SCHEMA, "status": "FINAL_OUTPUT_FAILED",
            "first_failure": {"type": type(error).__name__, "message": str(error)[:1200]},
            "report_may_already_exist": os.path.lexists(REPORT),
            "complete_whole_before": before, "complete_whole_after": after,
            "all_37_whole_afterreads_equal": True,
            "successful_handoff": False,
        }
        try:
            write_exclusive_json(FAILURE, failed)
        except Exception:
            pass
        try:
            sys.stderr.write("final output failed: " + str(error)[:1200] + "\n")
            sys.stderr.flush()
        except Exception:
            pass
        return 1
    signal.alarm(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
