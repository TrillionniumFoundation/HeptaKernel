"""Independent native-adapter data controls; no HIA interpreter or native calls."""
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import linux_nsecs_to_jiffies_hz_native_cases as adapter
import linux_nsecs_to_jiffies_hz_v1_cases as original
import linux_nsecs_to_jiffies_hz_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Path(os.environ["HEPTA_NSECS_JIFFIES_ADAPTER_OUTPUT"])
assert OUTPUT.is_absolute() and OUTPUT.resolve() == OUTPUT and OUTPUT.is_dir()
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EINVAL = (1 << 64) - 22
EVIDENCE = {"vectors": [], "facts": {}, "pin_refusals": [], "python_refusals": []}
ABI = "compatibility/native-linux-nsecs-to-jiffies-hz-v1-abi.json"
AUTHOR = "tools/author_linux_nsecs_to_jiffies_hz_v1.py"
ADAPTER = "tests/linux_nsecs_to_jiffies_hz_native_cases.py"
LOCK = "compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json"
ORIGINAL_FILES = json.loads(r'''{
  "src/linux_nsecs_to_jiffies_hz_v1.hepta": [
    7695,
    "1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b",
    "175bb2f1694e7dce36b582fe8af4c7af4624592a"
  ],
  "tests/linux_nsecs_to_jiffies_hz_v1_reference.py": [
    1264,
    "f8bec8f8307e4b493b72d0d8e075677aee1f5097c3199e24286d2b8df57a7b32",
    "33565b29c73b0db09eeacf4c52de13472feea0a7"
  ],
  "tests/linux_nsecs_to_jiffies_hz_v1_cases.py": [
    2726,
    "832fb5e8c72376f7d111d4accf62d4b0c290b831be080f4e5abdf3d04bd88d6e",
    "3af1902f145df4965b485aea0be20788a74552a9"
  ]
}''')
ORIGINAL_ABI = json.loads(r'''{
  "bounded_text_execution": {
    "active_frames_max": 3,
    "divider_instructions_max": 1096,
    "divider_rounds": 64,
    "maximum_sequential_divider_calls": 3,
    "scope": "Conservative source-text bounds; machine stack remains unqualified.",
    "transitive_blocks_max": 1024,
    "transitive_instructions_max": 8192
  },
  "branch_order": [
    "1e9 divisible by HZ",
    "otherwise HZ divisible by 512",
    "otherwise rounded generic denominator"
  ],
  "buffers": 1,
  "default_runtime_integrated": false,
  "error_order": [
    "exact output length eight",
    "normalized HZ at least twelve",
    "normalized HZ below 12288"
  ],
  "expected_object": {
    "abi_records": 2,
    "call_relocations": 0,
    "exports": 2,
    "metadata_bytes": 672,
    "objects": 1,
    "scope": "Source expectation pending compilation; metadata is one 32-byte header plus two 320-byte records."
  },
  "export_count": 2,
  "exports": [
    {
      "effect_mask": 12,
      "effects": [
        "write",
        "trap"
      ],
      "metadata_contract": 1,
      "name": "native_linux_nsecs_to_jiffies64_hz_v1",
      "parameter_codes": [
        1,
        1,
        7
      ],
      "parameters": [
        "raw_ns:u64",
        "raw_hz:u64",
        "output:mutbuf"
      ],
      "result": "u64",
      "result_code": 1,
      "scalar_register_words": 4
    },
    {
      "effect_mask": 12,
      "effects": [
        "write",
        "trap"
      ],
      "metadata_contract": 1,
      "name": "native_linux_nsecs_to_jiffies_hz_v1",
      "parameter_codes": [
        1,
        1,
        7
      ],
      "parameters": [
        "raw_ns:u64",
        "raw_hz:u64",
        "output:mutbuf"
      ],
      "result": "u64",
      "result_code": 1,
      "scalar_register_words": 4
    }
  ],
  "external_view_contract": "Caller provides a resident writable exclusive eight-byte view with byte alignment; no view is retained.",
  "failure_policy": "No divider or output store before admission; preserve the complete output allocation.",
  "full_linux_acceptance": "HOLD",
  "import_count": 0,
  "imports": [],
  "invalid_return": "18446744073709551594",
  "linux_commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
  "linux_source_lock": "compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json",
  "metadata_contract": 1,
  "multiplication_policy": "Original unsigned-u64 multiplication precedes division in both multiplying branches; all overflows wrap modulo 2^64.",
  "normalization": {
    "hz": "low 32 bits; admitted integer profiles 12 through 12287",
    "ns": "full raw u64"
  },
  "operation": "Supplied-HZ projection of Linux nsecs_to_jiffies64 and its x86_64 LP64 alias.",
  "output_bytes": 8,
  "output_fields": [
    {
      "bytes": 8,
      "encoding": "little-endian u64",
      "name": "jiffies",
      "offset": 0
    }
  ],
  "profile": "hepta.hia.program.disjoint.v1",
  "schema": "heptakernel.native-linux-nsecs-to-jiffies-hz-v1-abi.v1",
  "source": "src/linux_nsecs_to_jiffies_hz_v1.hepta",
  "source_counts": {
    "blocks": 17,
    "functions": 3,
    "instructions": 108
  },
  "source_identity": {
    "bytes": 7695,
    "git_blob": "175bb2f1694e7dce36b582fe8af4c7af4624592a",
    "mode": 420,
    "sha256": "1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b"
  },
  "state": 0,
  "success_policy": "Compute the complete result, then write exactly eight little-endian bytes.",
  "success_return": 0
}
''')
ORIGINAL_ABI_LINE = "ABI_BASE=json.loads(\"{\\\"schema\\\":\\\"heptakernel.native-linux-nsecs-to-jiffies-hz-v1-abi.v1\\\",\\\"profile\\\":\\\"hepta.hia.program.disjoint.v1\\\",\\\"source\\\":\\\"src/linux_nsecs_to_jiffies_hz_v1.hepta\\\",\\\"source_identity\\\":{\\\"bytes\\\":7695,\\\"git_blob\\\":\\\"175bb2f1694e7dce36b582fe8af4c7af4624592a\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b\\\"},\\\"linux_commit\\\":\\\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\\\",\\\"linux_source_lock\\\":\\\"compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json\\\",\\\"operation\\\":\\\"Supplied-HZ projection of Linux nsecs_to_jiffies64 and its x86_64 LP64 alias.\\\",\\\"metadata_contract\\\":1,\\\"export_count\\\":2,\\\"exports\\\":[{\\\"name\\\":\\\"native_linux_nsecs_to_jiffies64_hz_v1\\\",\\\"parameters\\\":[\\\"raw_ns:u64\\\",\\\"raw_hz:u64\\\",\\\"output:mutbuf\\\"],\\\"parameter_codes\\\":[1,1,7],\\\"scalar_register_words\\\":4,\\\"result\\\":\\\"u64\\\",\\\"result_code\\\":1,\\\"effects\\\":[\\\"write\\\",\\\"trap\\\"],\\\"effect_mask\\\":12,\\\"metadata_contract\\\":1},{\\\"name\\\":\\\"native_linux_nsecs_to_jiffies_hz_v1\\\",\\\"parameters\\\":[\\\"raw_ns:u64\\\",\\\"raw_hz:u64\\\",\\\"output:mutbuf\\\"],\\\"parameter_codes\\\":[1,1,7],\\\"scalar_register_words\\\":4,\\\"result\\\":\\\"u64\\\",\\\"result_code\\\":1,\\\"effects\\\":[\\\"write\\\",\\\"trap\\\"],\\\"effect_mask\\\":12,\\\"metadata_contract\\\":1}],\\\"imports\\\":[],\\\"import_count\\\":0,\\\"buffers\\\":1,\\\"state\\\":0,\\\"output_bytes\\\":8,\\\"output_fields\\\":[{\\\"name\\\":\\\"jiffies\\\",\\\"offset\\\":0,\\\"bytes\\\":8,\\\"encoding\\\":\\\"little-endian u64\\\"}],\\\"normalization\\\":{\\\"ns\\\":\\\"full raw u64\\\",\\\"hz\\\":\\\"low 32 bits; admitted integer profiles 12 through 12287\\\"},\\\"error_order\\\":[\\\"exact output length eight\\\",\\\"normalized HZ at least twelve\\\",\\\"normalized HZ below 12288\\\"],\\\"invalid_return\\\":\\\"18446744073709551594\\\",\\\"success_return\\\":0,\\\"failure_policy\\\":\\\"No divider or output store before admission; preserve the complete output allocation.\\\",\\\"success_policy\\\":\\\"Compute the complete result, then write exactly eight little-endian bytes.\\\",\\\"branch_order\\\":[\\\"1e9 divisible by HZ\\\",\\\"otherwise HZ divisible by 512\\\",\\\"otherwise rounded generic denominator\\\"],\\\"multiplication_policy\\\":\\\"Original unsigned-u64 multiplication precedes division in both multiplying branches; all overflows wrap modulo 2^64.\\\",\\\"source_counts\\\":{\\\"functions\\\":3,\\\"blocks\\\":17,\\\"instructions\\\":108},\\\"bounded_text_execution\\\":{\\\"divider_rounds\\\":64,\\\"maximum_sequential_divider_calls\\\":3,\\\"divider_instructions_max\\\":1096,\\\"transitive_instructions_max\\\":8192,\\\"transitive_blocks_max\\\":1024,\\\"active_frames_max\\\":3,\\\"scope\\\":\\\"Conservative source-text bounds; machine stack remains unqualified.\\\"},\\\"expected_object\\\":{\\\"objects\\\":1,\\\"exports\\\":2,\\\"abi_records\\\":2,\\\"metadata_bytes\\\":672,\\\"call_relocations\\\":0,\\\"scope\\\":\\\"Source expectation pending compilation; metadata is one 32-byte header plus two 320-byte records.\\\"},\\\"external_view_contract\\\":\\\"Caller provides a resident writable exclusive eight-byte view with byte alignment; no view is retained.\\\",\\\"default_runtime_integrated\\\":false,\\\"full_linux_acceptance\\\":\\\"HOLD\\\"}\")"
ORIGINAL_LOCK_LINE = "LOCK_BASE=json.loads(\"{\\\"schema\\\":\\\"heptakernel.native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.v1\\\",\\\"repository\\\":\\\"torvalds/linux\\\",\\\"commit\\\":\\\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\\\",\\\"target_functions\\\":[\\\"nsecs_to_jiffies64\\\",\\\"nsecs_to_jiffies\\\"],\\\"target_path\\\":\\\"kernel/time/time.c\\\",\\\"files\\\":[{\\\"path\\\":\\\"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\\\",\\\"bytes\\\":3113,\\\"git_blob\\\":\\\"8a2d343f977ec788f29104b1fa76c7f3b7576e47\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\\\",\\\"upstream_path\\\":\\\"arch/x86/include/asm/div64.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/div64.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\\\",\\\"bytes\\\":6173,\\\"git_blob\\\":\\\"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\\\",\\\"upstream_path\\\":\\\"include/asm-generic/div64.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/div64.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/jiffies64_locked/include/linux/jiffies.h\\\",\\\"bytes\\\":21834,\\\"git_blob\\\":\\\"bbd57061802cd090ee65a1458cda4dbf82058c90\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650\\\",\\\"upstream_path\\\":\\\"include/linux/jiffies.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/jiffies.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\\\",\\\"bytes\\\":321,\\\"git_blob\\\":\\\"5d72c84588388793d0d54a21b8252c48af3347d6\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\\\",\\\"upstream_path\\\":\\\"arch/x86/include/uapi/asm/bitsperlong.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\\\",\\\"bytes\\\":1466,\\\"git_blob\\\":\\\"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\\\",\\\"upstream_path\\\":\\\"include/asm-generic/bitsperlong.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/bitsperlong.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\\\",\\\"bytes\\\":863,\\\"git_blob\\\":\\\"a248545f1e18ca3919a3971fa2df23ec09194807\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\\\",\\\"upstream_path\\\":\\\"include/asm-generic/int-ll64.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/int-ll64.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/include/linux/types.h\\\",\\\"bytes\\\":7039,\\\"git_blob\\\":\\\"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\\\",\\\"upstream_path\\\":\\\"include/linux/types.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\\\",\\\"bytes\\\":1107,\\\"git_blob\\\":\\\"fadb3f857f2855db40dca88333d977e6a51b4c11\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\\\",\\\"upstream_path\\\":\\\"include/uapi/asm-generic/bitsperlong.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/bitsperlong.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\\\",\\\"bytes\\\":879,\\\"git_blob\\\":\\\"1ed06964257c384b9a8cb0df90a650d043f8f232\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\\\",\\\"upstream_path\\\":\\\"include/uapi/asm-generic/int-ll64.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/int-ll64.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\\\",\\\"bytes\\\":2035,\\\"git_blob\\\":\\\"48b933938877d95d6c2a412ed2d7b2e62ace2797\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\\\",\\\"upstream_path\\\":\\\"include/uapi/linux/types.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/types.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\\\",\\\"bytes\\\":426,\\\"git_blob\\\":\\\"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\\\",\\\"upstream_path\\\":\\\"include/vdso/time64.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/time64.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h\\\",\\\"bytes\\\":6091,\\\"git_blob\\\":\\\"1e8fb3efbc8ce9099e11f43db6ff3088f1570e46\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1\\\",\\\"upstream_path\\\":\\\"include/linux/math.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h\\\",\\\"bytes\\\":11555,\\\"git_blob\\\":\\\"99189410d4bb73dd8ecaf63f998b87ca47d31506\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4\\\",\\\"upstream_path\\\":\\\"include/linux/math64.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math64.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h\\\",\\\"bytes\\\":1325,\\\"git_blob\\\":\\\"22ae212f8b28fe0323d3e5b707c09d516a282b83\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75\\\",\\\"upstream_path\\\":\\\"include/vdso/math64.h\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/vdso/math64.h\\\"},{\\\"path\\\":\\\"tests/linux_reference/time64_locked/kernel/time/time.c\\\",\\\"bytes\\\":27895,\\\"git_blob\\\":\\\"079ab34f61db66f9c71eb1ac59c7ee54f40d2839\\\",\\\"mode\\\":420,\\\"sha256\\\":\\\"ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e\\\",\\\"upstream_path\\\":\\\"kernel/time/time.c\\\",\\\"url\\\":\\\"https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c\\\"}],\\\"semantic_target\\\":{\\\"architecture\\\":\\\"x86_64 LP64 little-endian\\\",\\\"CONFIG_64BIT\\\":true,\\\"CONFIG_X86_32\\\":false,\\\"__ILP32__\\\":false,\\\"BITS_PER_LONG\\\":64,\\\"unsigned_long_bits\\\":64,\\\"u32_bits\\\":32,\\\"u64_bits\\\":64,\\\"NSEC_PER_SEC\\\":1000000000},\\\"HZ_interface\\\":{\\\"source\\\":\\\"Compile-time HZ in Linux; caller-supplied u32 profile in HIA.\\\",\\\"minimum\\\":12,\\\"exclusive_maximum\\\":12288,\\\"upper_raw_bits\\\":\\\"discarded\\\",\\\"configured_kernel_binding\\\":\\\"The configured-kernel caller must supply its actual HZ.\\\"},\\\"division_selection\\\":\\\"The BITS_PER_LONG==64 div_u64_rem definition plus the common div_u64 wrapper. All computed divisors remain nonzero u32 values.\\\",\\\"scope\\\":\\\"Complete selected functions and supporting width, constant, division and HZ-range files. Value arithmetic only; global counter acquisition and configured-kernel integration remain separate.\\\",\\\"invalid_configuration_extension\\\":\\\"Profiles outside the jiffies.h accepted range return HIA raw EINVAL before evaluation or stores.\\\",\\\"compiler_execution\\\":0}\")"
ORIGINAL_AUTHOR = (29665, "88990f2d0b4b3f871350234708a53cfd696218273a07cd2e6bb6232c28347803",
                   "1fdfa4c06f67943b8fed6afae63ee968ccf1d162")

def identity(raw):
    return (len(raw), hashlib.sha256(raw).hexdigest(),
            hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def encoded(args):
    return [{"word": value} if type(value) is int else {"hex": bytes(value).hex()}
            for value in args]

def case(ns=1000000000, hz=1000, length=8, entry=None):
    return {"id": "literal", "entry": reference.ENTRY if entry is None else entry,
            "args": (ns, hz, bytearray(b"\xa5" * length)), "output_index": 2,
            "origin": "independent-native-adapter-control"}

def assigned_json(source, name):
    tree = ast.parse(source)
    nodes = [node for node in tree.body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    if len(nodes) != 1:
        raise AssertionError("unique literal " + name)
    value = nodes[0].value
    if not (isinstance(value, ast.Call) and ast.unparse(value.func) == "json.loads"
            and len(value.args) == 1 and isinstance(value.args[0], ast.Constant)
            and type(value.args[0].value) is str and not value.keywords):
        raise AssertionError("literal JSON " + name)
    return json.loads(value.args[0].value)

class NsecsJiffiesNativeAdapterTests(unittest.TestCase):
    def test_two_exports_have_exact_four_word_record_layout(self):
        abi = json.loads((ROOT / ABI).read_bytes())
        self.assertEqual(abi["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (2, 0, []))
        self.assertEqual(tuple(row["name"] for row in abi["exports"]), adapter.EXPORTS)
        self.assertEqual(adapter.EXPORTS, (reference.ENTRY, reference.ALIAS))
        for export in abi["exports"]:
            self.assertEqual(export["parameter_codes"], [1, 1, 7])
            self.assertEqual(export["parameters"], ["raw_ns:u64", "raw_hz:u64", "output:mutbuf"])
            self.assertEqual((export["result_code"], export["result"], export["effect_mask"],
                              export["metadata_contract"], export["scalar_register_words"]),
                             (1, "u64", 12, 1, 4))
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 32 + 320 * 2)
        EVIDENCE["facts"]["ordinary_records"] = [
            [entry, 2, [1, 1, 7], 1, 12, 4, 0, 1] for entry in adapter.EXPORTS]

    def test_every_original_field_and_label_survives_adapter_mapping(self):
        originals, rows = original.cases(), adapter.selected_cases()
        self.assertEqual((len(originals), len(rows)), (14828, 14828))
        self.assertEqual(len({row["id"] for row in rows}), 14828)
        for source, row in zip(originals, rows):
            self.assertEqual({key: row[key] for key in vars(source)}, vars(source))
            self.assertEqual((row["id"], row["entry"], row["output_index"]),
                             (source.name, source.function, 2))
            self.assertEqual(row["args"][:2], (source.raw_ns, source.raw_hz))
            self.assertEqual(bytes(row["args"][2]), b"\xa5" * source.output_length)
            self.assertIs(type(row["args"][2]), bytearray)
        self.assertEqual(Counter(row["entry"] for row in rows),
                         {reference.ENTRY: 13552, reference.ALIAS: 1276})
        second = adapter.selected_cases()
        rows[0]["args"][2][0] ^= 1
        self.assertEqual(bytes(second[0]["args"][2]), b"\xa5" * 8)
        EVIDENCE["facts"]["original_corpus"] = {
            "rows": 14828, "all_original_fields_retained": True,
            "entry_rows": dict(Counter(row["entry"] for row in rows))}

    def test_complete_original_model_matrix_is_retained_without_input_mutation(self):
        observations = []
        for row in adapter.selected_cases():
            before = encoded(row["args"])
            status, result = adapter.expected(row)
            wanted_status, payload = reference.expected_bytes(
                row["raw_ns"], row["raw_hz"], row["output_length"])
            wanted = bytes(row["args"][2]) if payload is None else payload
            self.assertEqual((status, bytes(result[2])), (wanted_status, wanted))
            self.assertEqual(result[:2], row["args"][:2])
            self.assertIsNot(result[2], row["args"][2])
            self.assertEqual(encoded(row["args"]), before)
            observations.append({"id": row["id"], "entry": row["entry"], "origin": row["origin"],
                                 "original_fields": {k: row[k] for k in
                                                     ("name", "function", "raw_ns", "raw_hz", "output_length")},
                                 "arguments_before": before, "return_u64": status,
                                 "arguments_after": encoded(result)})
        self.assertEqual(len(observations), 14828)
        EVIDENCE["vectors"][:] = observations

    def test_clones_own_all_bytes_and_preserve_full_raw_words(self):
        for payload in (b"abcdefgh", bytearray(b"abcdefgh"), memoryview(b"abcdefgh")):
            args = (MASK, (1 << 63) | 1000, payload)
            copied = adapter.clone_args(args)
            self.assertEqual(copied[:2], args[:2])
            self.assertEqual(bytes(copied[2]), b"abcdefgh")
            self.assertIs(type(copied[2]), bytearray)
            copied[2][0] ^= 255
            self.assertEqual(bytes(payload), b"abcdefgh")
        zero = adapter.clone_args([0, 12, b""])
        self.assertEqual(zero, (0, 12, bytearray()))

    def test_eight_alignment_plan_counts_complete_roots_without_native_credit(self):
        rows = adapter.selected_cases()
        offsets = adapter.PLANNED_ALIGNMENTS
        self.assertEqual(offsets, tuple(range(8)))
        self.assertEqual(sum(len(row["args"][2]) for row in rows), 119116)
        counts = Counter(adapter.expected(row)[0] for row in rows)
        self.assertEqual(dict(counts), {0: 14748, EINVAL: 80})
        spans = sum(32 + offset + len(row["args"][2]) + 32
                    for offset in offsets for row in rows)
        self.assertEqual(spans, 8960048)
        EVIDENCE["facts"]["future_native_plan_only"] = {
            "alignments": list(offsets), "calls": 118624, "journal_events": 237248,
            "physical_roots": 118624, "successful_calls": 117984, "errno_calls": 640,
            "complete_root_guard_bytes_compared": spans,
            "actual_native_calls_in_source_controls": 0}
    def test_complete_u64_output_literals_preserve_branch_order_and_wrap(self):
        literals = ((0, 12, 0), (1000000000, 17, 16), (1000000000, 512, 512),
                    (1000000000, 2560, 2560), (1 << 54, 1024, 0),
                    ((1 << 54) - 1, 1024, 18446744073),
                    (MASK, 1000, 18446744073709))
        for entry in adapter.EXPORTS:
            for ns, hz, ticks in literals:
                row = case(ns, hz, entry=entry)
                status, result = adapter.expected(row)
                self.assertEqual(status, 0)
                self.assertEqual(bytes(result[2]), ticks.to_bytes(8, "little"))
                self.assertEqual(result[:2], (ns, hz))
                self.assertEqual(bytes(row["args"][2]), b"\xa5" * 8)
        EVIDENCE["facts"]["independent_literal_observations"] = 14

    def test_raw_hz_aliases_and_full_ns_words_are_preserved(self):
        for entry in adapter.EXPORTS:
            for hz in (12, 17, 300, 512, 1024, 12287):
                base = adapter.expected(case(MASK, hz, entry=entry))
                for upper in (1, U32):
                    raw_hz = (upper << 32) | hz
                    row = case(MASK, raw_hz, entry=entry)
                    code, args = adapter.expected(row)
                    self.assertEqual((code, bytes(args[2])), (base[0], bytes(base[1][2])))
                    self.assertEqual(args[:2], (MASK, raw_hz))
                    self.assertEqual(row["args"][:2], (MASK, raw_hz))
            self.assertNotEqual(adapter.expected(case(0, 1000, entry=entry))[1][2],
                                adapter.expected(case(1 << 32, 1000, entry=entry))[1][2])
        EVIDENCE["facts"]["raw_words_preserved_before_reference_normalization"] = True

    def test_all_refusals_preserve_complete_output_allocations(self):
        errors = []
        for row in adapter.selected_cases():
            code, args = adapter.expected(row)
            if code:
                self.assertEqual(code, EINVAL)
                self.assertEqual(args, row["args"])
                self.assertIsNot(args[2], row["args"][2])
                errors.append(row["id"])
        self.assertEqual(len(errors), 80)
        for entry in adapter.EXPORTS:
            for length in (0, 1, 2, 7, 9, 15, 16, 17, 31, 64):
                row = case(MASK, 0, length, entry)
                self.assertEqual(adapter.expected(row), (EINVAL, row["args"]))
        EVIDENCE["facts"]["native_plan_refusal_cases"] = 80

    def test_invalid_python_carriers_are_separate_from_linux_errno(self):
        row = case()
        bad = [None, [], {**row, "entry": "different_entry"},
               {**row, "output_index": None}, {**row, "output_index": 3},
               {**row, "args": None}, {**row, "args": row["args"][:2]},
               {**row, "args": (*row["args"], 0)},
               {**row, "args": (*row["args"][:2], 8)}]
        for axis in range(2):
            for value in (-1, 1 << 64, True, 1.5, "1"):
                args = list(row["args"])
                args[axis] = value
                bad.append({**row, "args": tuple(args)})
        for index, malformed in enumerate(bad):
            with self.assertRaises(ValueError):
                adapter.expected(malformed)
            EVIDENCE["python_refusals"].append({"index": index, "category": "host-carrier",
                                                "native_errno_observation": False})
        self.assertEqual(len(bad), 19)

    def test_complete_seventeen_data_pins_and_original_sources_match(self):
        source = (ROOT / AUTHOR).read_bytes()
        pins = assigned_json(source, "PINS")
        self.assertEqual(tuple(pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(pins), 17)
        self.assertEqual(adapter.author_data_paths(ROOT, component=adapter.COMPONENT),
                         {ROOT / pin["path"] for pin in pins})
        for relative, expected in ORIGINAL_FILES.items():
            self.assertEqual(identity((ROOT / relative).read_bytes()), tuple(expected))
            self.assertEqual(stat.S_IMODE((ROOT / relative).stat().st_mode), 0o644)
        lock = json.loads((ROOT / LOCK).read_bytes())
        linux_paths = {row["local_path"] for row in lock["files"]}
        self.assertEqual(len(linux_paths), 15)
        self.assertEqual(linux_paths, {row["path"] for row in pins
                                     if row["path"].startswith("tests/linux_reference/")})
        EVIDENCE["facts"]["explicit_data_pin_paths"] = [row["path"] for row in pins]
    def test_other_components_take_empty_branch_before_any_io(self):
        class InvalidRoot:
            def __fspath__(self):
                raise AssertionError("other component accessed root")
        for name in ("values", "arithmetic", "timeval", "calendar", "predicates", "jiffies",
                     "ktime", "ktime_scalars", "ktime_order", "ktime_set", "ktime_add_safe",
                     "ktime_delta", "clocksource_delta", "clocksource_cyc2ns",
                     "clock_mult_shift", "clocksource_limits", "clockevent_delta2ns", "unknown"):
            self.assertEqual(adapter.author_data_paths(InvalidRoot(), component=name), set())

    def test_pin_byte_size_hash_git_and_mode_refusals(self):
        root = Path(tempfile.mkdtemp(prefix="nsecs-jiffies-pin-", dir=OUTPUT)).resolve()
        path = root / "input.bin"
        raw = b"nsecs-jiffies-original-data\n"
        path.write_bytes(raw)
        path.chmod(0o644)
        length, sha, git = identity(raw)
        pin = {"path": "input.bin", "bytes": length, "sha256": sha,
               "git_blob": git, "mode": 0o644}
        self.assertEqual(adapter._checked_pin(root, pin), path)
        for key, changed in (("bytes", length + 1), ("sha256", "0" * 64),
                             ("git_blob", "0" * 40), ("mode", 0o600)):
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, key: changed})
            EVIDENCE["pin_refusals"].append(key)
        path.write_bytes(raw[:-1] + b"!")
        with self.assertRaises(AssertionError):
            adapter._checked_pin(root, pin)
        EVIDENCE["pin_refusals"].append("changed-original-byte")

    def test_noncanonical_or_nonregular_pin_paths_are_refused(self):
        root = Path(tempfile.mkdtemp(prefix="nsecs-jiffies-path-", dir=OUTPUT)).resolve()
        actual = root / "input.bin"
        actual.write_bytes(b"x")
        actual.chmod(0o644)
        length, sha, git = identity(b"x")
        pin = {"path": "input.bin", "bytes": length, "sha256": sha,
               "git_blob": git, "mode": 0o644}
        for invalid in (str(actual), "../input.bin"):
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": invalid})
        (root / "link.bin").symlink_to(actual)
        with self.assertRaises(AssertionError):
            adapter._checked_pin(root, {**pin, "path": "link.bin"})
        (root / "directory").mkdir()
        with self.assertRaises(AssertionError):
            adapter._checked_pin(root, {**pin, "path": "directory"})
        EVIDENCE["pin_refusals"].extend(("absolute", "parent-escape", "symlink", "directory"))

    def test_adapter_dependency_and_numerical_route_have_no_machine_path(self):
        tree = ast.parse((ROOT / ADAPTER).read_bytes())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module)
        self.assertEqual(names, {"__future__", "hashlib", "json", "pathlib", "stat",
                                "linux_nsecs_to_jiffies_hz_v1_cases",
                                "linux_nsecs_to_jiffies_hz_v1_reference"})
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertEqual(set(functions), {"clone_args", "selected_cases", "expected",
                                         "_checked_pin", "author_data_paths"})
        route_calls = [ast.unparse(node.func) for node in ast.walk(functions["expected"])
                       if isinstance(node, ast.Call)]
        self.assertEqual(route_calls.count("source_reference.expected_bytes"), 1)
        forbidden = {"eval", "exec", "__import__", "compile", "CDLL", "Popen", "system"}
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & forbidden)

    def test_minimal_discovery_aliases_preserve_whole_author_abi_and_lock(self):
        raw = (ROOT / AUTHOR).read_bytes()
        candidate = assigned_json(raw, "ABI_BASE")
        current = json.loads((ROOT / ABI).read_bytes())
        self.assertEqual(current, candidate)
        alias = {"commit": ORIGINAL_ABI["linux_commit"], "lock": ORIGINAL_ABI["linux_source_lock"]}
        self.assertEqual(current["linux_reference"], alias)
        remainder = dict(current)
        remainder.pop("linux_reference")
        self.assertEqual(remainder, ORIGINAL_ABI)
        canonical = (json.dumps(current, sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual((ROOT / ABI).read_bytes(), canonical)
        lines = [line for line in raw.decode().splitlines() if line.startswith("ABI_BASE=")]
        self.assertEqual(len(lines), 1)
        self.assertEqual(raw.count(lines[0].encode()), 1)
        lock_lines = [line for line in raw.decode().splitlines() if line.startswith("LOCK_BASE=")]
        self.assertEqual(len(lock_lines), 1)
        current_lock = json.loads((ROOT / LOCK).read_bytes())
        self.assertEqual(current_lock, assigned_json(raw, "LOCK_BASE"))
        restored_lock = dict(current_lock)
        restored_files = []
        for item in current_lock["files"]:
            self.assertEqual(item["local_path"], item["path"])
            prior = dict(item)
            prior.pop("local_path")
            restored_files.append(prior)
        restored_lock["files"] = restored_files
        original_lock_bytes = (json.dumps(restored_lock, sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual(identity(original_lock_bytes)[2], "4a3c5b2ef950e8423f2be9191bfc31ff7f421e10")
        self.assertEqual((ROOT / LOCK).read_bytes(),
                         (json.dumps(current_lock, sort_keys=True, indent=2) + "\n").encode())
        restored = raw.replace(lines[0].encode(), ORIGINAL_ABI_LINE.encode(), 1)
        restored = restored.replace(lock_lines[0].encode(), ORIGINAL_LOCK_LINE.encode(), 1)
        self.assertEqual(identity(restored), ORIGINAL_AUTHOR)
        old_abi = (json.dumps(ORIGINAL_ABI, sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual(identity(old_abi)[2], "86438b58b352a82a034dba4e48eb31880ae637f2")
        self.assertEqual(current["expected_object"]["metadata_bytes"], 672)
        EVIDENCE["facts"]["minimal_alias"] = {
            "linux_reference": alias, "whole_author_inverse": True,
            "all_original_abi_fields_unchanged": True, "all_original_lock_fields_unchanged": True,
            "linux_path_aliases": 15, "original_source21_not_rerun": True}

    def test_non_byte_or_noncontiguous_memoryviews_are_refused(self):
        storage = bytearray(range(8))
        variants = (memoryview(storage)[::2], memoryview(storage).cast("H"),
                    memoryview(storage).cast("B", shape=[2, 4]))
        for index, view in enumerate(variants):
            before = bytes(storage)
            row = case()
            row["args"] = (row["args"][0], row["args"][1], view)
            with self.assertRaises(ValueError):
                adapter.expected(row)
            self.assertEqual(bytes(storage), before)
            EVIDENCE["python_refusals"].append({"layout_index": index, "category": "host-view",
                                                "native_errno_observation": False})

if __name__ == "__main__":
    unittest.main()
