#!/usr/bin/env python3
"""Pure source controls for pinned kstrtobool; no compiler or machine execution."""
import argparse
import copy
import hashlib
import importlib
import json
from pathlib import Path
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = None
author = ref = cases = vm = None
SOURCE = PROGRAM = None
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []

VM_EDITS = json.loads(r'''[
  {
    "position": 23,
    "count": 1,
    "old": "\"\"\"Typed interpreter of bounded kstrtoull HIA source; no native code or parser oracle.\"\"\"",
    "new": "\"\"\"Typed interpreter of actual kstrtobool HIA; no native code or table oracle.\"\"\""
  },
  {
    "position": 128,
    "count": 1,
    "old": "MASK = (1 << 64) - 1\nEXPORT = \"native_linux_kstrtoull_v1\"\nNUL = \"kstrtoull_v1_nul\"\nAT = \"kstrtoull_v1_at\"\nDIGIT = \"kstrtoull_v1_digit\"\nRADIX = \"kstrtoull_v1_radix\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {\n    EXPORT: ((\"readbuf\", \"u64\", \"mutbuf\"), (\"read\", \"write\", \"trap\")),\n    NUL: ((\"readbuf\",), (\"read\", \"trap\")),\n    AT: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n    DIGIT: ((\"u64\",), ()),\n    RADIX: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n}\nINSTRUCTION_FUEL = {EXPORT: 500000, NUL: 60000, AT: 16, DIGIT: 20, RADIX: 200}\nBLOCK_FUEL = {EXPORT: 100000, NUL: 20000, AT: 3, DIGIT: 5, RADIX: 32}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"loads\": 0, \"stores\": 0}\n",
    "new": "MASK = (1 << 64) - 1\nEXPORT = \"native_linux_kstrtobool_v1\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {EXPORT: ((\"readbuf\", \"mutbuf\"), (\"read\", \"write\", \"trap\"))}\nINSTRUCTION_FUEL = {EXPORT: 128}\nBLOCK_FUEL = {EXPORT: 32}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"loads\": 0, \"stores\": 0}\n"
  },
  {
    "position": 1582,
    "count": 1,
    "old": "0 < len(source) <= 32768",
    "new": "0 < len(source) <= 16384"
  },
  {
    "position": 1705,
    "count": 1,
    "old": "len(lines) <= 512",
    "new": "len(lines) <= 256"
  },
  {
    "position": 3469,
    "count": 1,
    "old": "(EXPORT, NUL, AT, DIGIT, RADIX)",
    "new": "(EXPORT,)"
  },
  {
    "position": 3676,
    "count": 1,
    "old": "1 <= len(blocks) <= 64",
    "new": "1 <= len(blocks) <= 32"
  },
  {
    "position": 4202,
    "count": 1,
    "old": "1 <= len(block[\"lines\"]) <= 82",
    "new": "1 <= len(block[\"lines\"]) <= 16"
  },
  {
    "position": 10608,
    "count": 1,
    "old": "require(calls == {EXPORT: {NUL, RADIX, AT, DIGIT}, NUL: set(), AT: set(),\n                      DIGIT: set(), RADIX: {AT, DIGIT}}, \"exact five-function acyclic local call graph\")",
    "new": "require(calls == {EXPORT: set()}, \"exact one-function call-free graph\")"
  },
  {
    "position": 11890,
    "count": 1,
    "old": "supplied_args[0].obj is not supplied_args[2].obj",
    "new": "supplied_args[0].obj is not supplied_args[1].obj"
  },
  {
    "position": 12363,
    "count": 1,
    "old": "\"block_visits\": {}, \"digit_states\": [], \"active_frames_max\": 0",
    "new": "\"block_visits\": {}, \"active_frames_max\": 0"
  },
  {
    "position": 12454,
    "count": 1,
    "old": "require(depth <= 2 and name in program, \"three-frame local call bound\")",
    "new": "require(depth == 0 and name in program, \"single-frame call-free execution\")"
  },
  {
    "position": 13318,
    "count": 1,
    "old": "            if trace and name == EXPORT and label == \"digit_loop\":\n                context[\"digit_states\"].append({\n                    key: scope[key] for key in\n                    (\"dl_end\", \"dl_radix\", \"dl_first\", \"dl_index\", \"dl_value\", \"dl_overflow\")\n                })\n",
    "new": ""
  }
]''')
LINUX_DEFINITION = "noinline\nint kstrtobool(const char *s, bool *res)\n{\n\tif (!s)\n\t\treturn -EINVAL;\n\n\tswitch (s[0]) {\n\tcase 'e':\n\tcase 'E':\n\tcase 'y':\n\tcase 'Y':\n\tcase 't':\n\tcase 'T':\n\tcase '1':\n\t\t*res = true;\n\t\treturn 0;\n\tcase 'd':\n\tcase 'D':\n\tcase 'n':\n\tcase 'N':\n\tcase 'f':\n\tcase 'F':\n\tcase '0':\n\t\t*res = false;\n\t\treturn 0;\n\tcase 'o':\n\tcase 'O':\n\t\tswitch (s[1]) {\n\t\tcase 'n':\n\t\tcase 'N':\n\t\t\t*res = true;\n\t\t\treturn 0;\n\t\tcase 'f':\n\t\tcase 'F':\n\t\t\t*res = false;\n\t\t\treturn 0;\n\t\tdefault:\n\t\t\tbreak;\n\t\t}\n\t\tbreak;\n\tdefault:\n\t\tbreak;\n\t}\n\n\treturn -EINVAL;\n}\nEXPORT_SYMBOL(kstrtobool);\n"


def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}


def snapshot(paths):
    rows = []
    for path in paths:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("regular single-link declared source")
        rows.append({"path": str(path.relative_to(ROOT)), "mode": st.st_mode & 0o777,
                     **identity(path.read_bytes())})
    return rows


def replace_once(text, old, new):
    if type(old) is not str or not old or text.count(old) != 1:
        raise ValueError("unique complete-text mutation")
    return text.replace(old, new, 1)


def record_case(case, *, program=None, offset=0):
    if type(offset) is not int or not 0 <= offset <= 7:
        raise ValueError("exact bounded offset")
    captured, before_output = case["captured"], case["output"]
    if type(captured) is not bytes or type(before_output) is not bytes:
        raise TypeError("immutable complete case bytes")
    prefix = 32 + offset
    input_root = bytearray(b"\xa3" * prefix + captured + b"\x7d" * 32)
    output_root = bytearray(b"\xc7" * prefix + before_output + b"\x59" * 32)
    input_before, output_before = bytes(input_root), bytes(output_root)
    input_view = memoryview(input_root)[prefix:prefix + len(captured)].toreadonly()
    output_view = memoryview(output_root)[prefix:prefix + len(before_output)]
    exception = None
    try:
        actual = vm.run(PROGRAM if program is None else program, ref.EXPORT,
                        input_view, output_view, trace=True)
    except Exception as error:
        actual = None
        exception = {"type": type(error).__name__, "message": str(error)}
    expected_status, expected_args = ref.expected(case)
    expected_root = b"\xc7" * prefix + expected_args[1] + b"\x59" * 32
    return {"case": case["label"], "family": case["family"], "entry": ref.EXPORT,
            "offset": offset, "captured": captured.hex(), "output_before": before_output.hex(),
            "return_u64": actual["return"] if actual is not None else None,
            "exception": exception, "expected_return_u64": expected_status,
            "input_root_before": input_before.hex(), "input_root_after": bytes(input_root).hex(),
            "output_root_before": output_before.hex(), "output_root_after": bytes(output_root).hex(),
            "expected_output_root_after": expected_root.hex(), "actual_interpreter": actual}


def validate_observation(row):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    need(type(row) is dict, "exact observation")
    actual = row["actual_interpreter"]
    need(row["exception"] is None and type(actual) is dict, "ordinary interpretation returned")
    need(type(row["return_u64"]) is int and type(row["expected_return_u64"]) is int and
         type(actual["return"]) is int, "exact integer return carriers, never bool")
    need(row["return_u64"] == row["expected_return_u64"] == actual["return"], "return agrees")
    need(row["return_u64"] in (0, ref.EINVAL), "complete status word")
    need(type(row["offset"]) is int and 0 <= row["offset"] <= 7, "exact offset")
    for field in ("captured", "output_before", "input_root_before", "input_root_after",
                  "output_root_before", "output_root_after", "expected_output_root_after"):
        need(type(row[field]) is str, "complete hex carrier")
        bytes.fromhex(row[field])
    need(row["input_root_before"] == row["input_root_after"], "whole input root unchanged")
    need(row["output_root_after"] == row["expected_output_root_after"], "whole output root")
    stores = actual["stores"]
    need(type(stores) is list and len(stores) == (1 if row["return_u64"] == 0 else 0), "exact store count")
    for store in stores:
        need(type(store) is tuple and len(store) == 2 and
             all(type(value) is int for value in store), "integer store fields")
        need(store[0] == 0 and store[1] in (0, 1), "one canonical byte")
    captured = bytes.fromhex(row["captured"])
    loads = actual["loads"]
    need(type(loads) is list and len(loads) <= 2, "at most two loads")
    for load in loads:
        need(type(load) is tuple and len(load) == 3 and load[0] == ref.EXPORT and
             type(load[1]) is int and type(load[2]) is int, "exact load fields")
        need(0 <= load[1] < len(captured) and load[1] <= 1 and
             captured[load[1]] == load[2], "only actual first/second bytes loaded")
    output_before = bytes.fromhex(row["output_before"])
    expected_loads = ([] if len(output_before) != 1 or not captured else
                      [0, 1] if captured[0] in (111, 79) and len(captured) >= 2 else [0])
    need([load[1] for load in loads] == expected_loads, "exact prefix access sequence")
    need(type(actual["active_frames_max"]) is int and actual["active_frames_max"] == 1,
         "single actual interpreter frame")
    need(type(actual["instructions"]) is int and 0 < actual["instructions"] <= 128 and
         type(actual["blocks"]) is int and 0 < actual["blocks"] <= 32, "bounded execution")
    if row["return_u64"]:
        need(row["output_root_before"] == row["output_root_after"], "failure preserves whole root")
    else:
        output = bytes.fromhex(row["output_root_after"])
        need(output[32 + row["offset"]] == stores[0][1], "stored byte observed")


def require_case(test, case, destination, *, offset=0):
    row = record_case(case, offset=offset)
    destination.append(row)
    validate_observation(row)
    test.assertIs(type(row["return_u64"]), int)
    return row

SEMANTIC_MUTANTS = (
    ("omit-e", "fo_e:u64 = const() {\"value\":101}", "fo_e:u64 = const() {\"value\":120}", bytes.fromhex("65"), bytes.fromhex("a5")),
    ("omit-y", "cy_y:u64 = const() {\"value\":121}", "cy_y:u64 = const() {\"value\":120}", bytes.fromhex("79"), bytes.fromhex("a5")),
    ("omit-t", "ct_t:u64 = const() {\"value\":116}", "ct_t:u64 = const() {\"value\":120}", bytes.fromhex("74"), bytes.fromhex("a5")),
    ("omit-d", "cd_d:u64 = const() {\"value\":100}", "cd_d:u64 = const() {\"value\":120}", bytes.fromhex("64"), bytes.fromhex("a5")),
    ("omit-n", "cn_n:u64 = const() {\"value\":110}", "cn_n:u64 = const() {\"value\":120}", bytes.fromhex("6e"), bytes.fromhex("a5")),
    ("omit-f", "cf_f:u64 = const() {\"value\":102}", "cf_f:u64 = const() {\"value\":120}", bytes.fromhex("66"), bytes.fromhex("a5")),
    ("control-byte-one-alias", "fi_one:u64 = const() {\"value\":49}", "fi_one:u64 = const() {\"value\":17}", bytes.fromhex("11"), bytes.fromhex("a5")),
    ("control-byte-zero-alias", "dz_zero:u64 = const() {\"value\":48}", "dz_zero:u64 = const() {\"value\":16}", bytes.fromhex("10"), bytes.fromhex("a5")),
    ("omit-first-case-fold", "fo_case_bit:u64 = const() {\"value\":32}", "fo_case_bit:u64 = const() {\"value\":0}", bytes.fromhex("45"), bytes.fromhex("a5")),
    ("omit-second-case-fold", "sc_case_bit:u64 = const() {\"value\":32}", "sc_case_bit:u64 = const() {\"value\":0}", bytes.fromhex("6f4e"), bytes.fromhex("a5")),
    ("d-is-true", "branch cd_is_d false_result(cd_output)", "branch cd_is_d true_result(cd_output)", bytes.fromhex("64"), bytes.fromhex("a5")),
    ("on-second-wrong", "sc_n:u64 = const() {\"value\":110}", "sc_n:u64 = const() {\"value\":102}", bytes.fromhex("6f6e"), bytes.fromhex("a5")),
    ("of-second-wrong", "sf_f:u64 = const() {\"value\":102}", "sf_f:u64 = const() {\"value\":110}", bytes.fromhex("6f66"), bytes.fromhex("a5")),
    ("single-o-unsafe", "se_minimum:usize = const() {\"value\":2}", "se_minimum:usize = const() {\"value\":1}", bytes.fromhex("6f"), bytes.fromhex("a5")),
    ("second-index-zero", "sc_index:usize = const() {\"value\":1}", "sc_index:usize = const() {\"value\":0}", bytes.fromhex("6f6e"), bytes.fromhex("a5")),
    ("output-shape-loose", "output_valid:bool = compare.eq(output_size,output_exact)", "output_valid:bool = compare.ge(output_size,output_exact)", bytes.fromhex("65"), bytes.fromhex("a5a5")),
    ("empty-unsafe", "cc_nonempty:bool = compare.gt(cc_size,cc_zero)", "cc_nonempty:bool = compare.ge(cc_size,cc_zero)", bytes.fromhex(""), bytes.fromhex("a5")),
    ("true-noncanonical", "tr_byte:u8 = const() {\"value\":1}", "tr_byte:u8 = const() {\"value\":2}", bytes.fromhex("65"), bytes.fromhex("a5")),
    ("false-noncanonical", "fr_byte:u8 = const() {\"value\":0}", "fr_byte:u8 = const() {\"value\":3}", bytes.fromhex("64"), bytes.fromhex("a5")),
    ("store-before-classification", "  output_size:usize = buffer.len(output)", "  early_index:usize = const() {\"value\":0}\n  early_byte:u8 = const() {\"value\":0}\n  _ = buffer.store(output,early_index,early_byte)\n  output_size:usize = buffer.len(output)", bytes.fromhex("78"), bytes.fromhex("a5")),
    ("missing-publish-store", "  _ = buffer.store(pu_output,pu_index,pu_byte)\n", "", bytes.fromhex("65"), bytes.fromhex("a5")),
    ("duplicate-publish-store", "  _ = buffer.store(pu_output,pu_index,pu_byte)\n", "  _ = buffer.store(pu_output,pu_index,pu_byte)\n  _ = buffer.store(pu_output,pu_index,pu_byte)\n", bytes.fromhex("65"), bytes.fromhex("a5")),
    ("unnecessary-second-load", "  fi_char:u64 = int.cast(fi_byte) {\"mode\":\"wrap\"}", "  fi_char:u64 = int.cast(fi_byte) {\"mode\":\"wrap\"}\n  fi_extra_index:usize = const() {\"value\":1}\n  fi_extra_byte:u8 = buffer.load(fi_input,fi_extra_index)", bytes.fromhex("65"), bytes.fromhex("a5")),
    ("one-byte-only-token", "  cc_nonempty:bool = compare.gt(cc_size,cc_zero)", "  cc_exact:usize = const() {\"value\":1}\n  cc_nonempty:bool = compare.eq(cc_size,cc_exact)", bytes.fromhex("79657321"), bytes.fromhex("a5")),
)
PARSER_MUTANTS = (
    ("profile", "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "hia-asm.v1 hepta.hia.program.disjoint.v2 selfhost_elf"),
    ("export", "exports(native_linux_kstrtobool_v1)", "exports(native_linux_kstrtobool_bad)"),
    ("signature", "fn native_linux_kstrtobool_v1(captured:readbuf,output:mutbuf)", "fn native_linux_kstrtobool_v1(captured:mutbuf,output:mutbuf)"),
    ("effects", "effects(read,write,trap)", "effects(read,write)"),
    ("duplicate-function", "end\n", "end\nfn native_linux_kstrtobool_v1(captured:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,output:mutbuf)\n  output_size:usize = buffer.len(output)\n  output_exact:usize = const() {\"value\":1}\n  output_valid:bool = compare.eq(output_size,output_exact)\n  branch output_valid check_capture(captured,output) invalid()\nblock check_capture(cc_input:readbuf,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_zero:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_zero)\n  branch cc_nonempty first(cc_input,cc_output) invalid()\nblock first(fi_input:readbuf,fi_output:mutbuf)\n  fi_index:usize = const() {\"value\":0}\n  fi_byte:u8 = buffer.load(fi_input,fi_index)\n  fi_char:u64 = int.cast(fi_byte) {\"mode\":\"wrap\"}\n  fi_one:u64 = const() {\"value\":49}\n  fi_is_one:bool = compare.eq(fi_char,fi_one)\n  branch fi_is_one true_result(fi_output) digit_zero(fi_input,fi_output,fi_char)\nblock digit_zero(dz_input:readbuf,dz_output:mutbuf,dz_char:u64)\n  dz_zero:u64 = const() {\"value\":48}\n  dz_is_zero:bool = compare.eq(dz_char,dz_zero)\n  branch dz_is_zero false_result(dz_output) fold(dz_input,dz_output,dz_char)\nblock fold(fo_input:readbuf,fo_output:mutbuf,fo_char:u64)\n  fo_case_bit:u64 = const() {\"value\":32}\n  fo_lower:u64 = bit.or(fo_char,fo_case_bit)\n  fo_e:u64 = const() {\"value\":101}\n  fo_is_e:bool = compare.eq(fo_lower,fo_e)\n  branch fo_is_e true_result(fo_output) check_y(fo_input,fo_output,fo_lower)\nblock check_y(cy_input:readbuf,cy_output:mutbuf,cy_char:u64)\n  cy_y:u64 = const() {\"value\":121}\n  cy_is_y:bool = compare.eq(cy_char,cy_y)\n  branch cy_is_y true_result(cy_output) check_t(cy_input,cy_output,cy_char)\nblock check_t(ct_input:readbuf,ct_output:mutbuf,ct_char:u64)\n  ct_t:u64 = const() {\"value\":116}\n  ct_is_t:bool = compare.eq(ct_char,ct_t)\n  branch ct_is_t true_result(ct_output) check_d(ct_input,ct_output,ct_char)\nblock check_d(cd_input:readbuf,cd_output:mutbuf,cd_char:u64)\n  cd_d:u64 = const() {\"value\":100}\n  cd_is_d:bool = compare.eq(cd_char,cd_d)\n  branch cd_is_d false_result(cd_output) check_n(cd_input,cd_output,cd_char)\nblock check_n(cn_input:readbuf,cn_output:mutbuf,cn_char:u64)\n  cn_n:u64 = const() {\"value\":110}\n  cn_is_n:bool = compare.eq(cn_char,cn_n)\n  branch cn_is_n false_result(cn_output) check_f(cn_input,cn_output,cn_char)\nblock check_f(cf_input:readbuf,cf_output:mutbuf,cf_char:u64)\n  cf_f:u64 = const() {\"value\":102}\n  cf_is_f:bool = compare.eq(cf_char,cf_f)\n  branch cf_is_f false_result(cf_output) check_o(cf_input,cf_output,cf_char)\nblock check_o(co_input:readbuf,co_output:mutbuf,co_char:u64)\n  co_o:u64 = const() {\"value\":111}\n  co_is_o:bool = compare.eq(co_char,co_o)\n  branch co_is_o second_extent(co_input,co_output) invalid()\nblock second_extent(se_input:readbuf,se_output:mutbuf)\n  se_size:usize = buffer.len(se_input)\n  se_minimum:usize = const() {\"value\":2}\n  se_present:bool = compare.ge(se_size,se_minimum)\n  branch se_present second(se_input,se_output) invalid()\nblock second(sc_input:readbuf,sc_output:mutbuf)\n  sc_index:usize = const() {\"value\":1}\n  sc_byte:u8 = buffer.load(sc_input,sc_index)\n  sc_char:u64 = int.cast(sc_byte) {\"mode\":\"wrap\"}\n  sc_case_bit:u64 = const() {\"value\":32}\n  sc_lower:u64 = bit.or(sc_char,sc_case_bit)\n  sc_n:u64 = const() {\"value\":110}\n  sc_is_n:bool = compare.eq(sc_lower,sc_n)\n  branch sc_is_n true_result(sc_output) check_second_f(sc_output,sc_lower)\nblock check_second_f(sf_output:mutbuf,sf_char:u64)\n  sf_f:u64 = const() {\"value\":102}\n  sf_is_f:bool = compare.eq(sf_char,sf_f)\n  branch sf_is_f false_result(sf_output) invalid()\nblock true_result(tr_output:mutbuf)\n  tr_byte:u8 = const() {\"value\":1}\n  jump publish(tr_output,tr_byte)\nblock false_result(fr_output:mutbuf)\n  fr_byte:u8 = const() {\"value\":0}\n  jump publish(fr_output,fr_byte)\nblock publish(pu_output:mutbuf,pu_byte:u8)\n  pu_index:usize = const() {\"value\":0}\n  _ = buffer.store(pu_output,pu_index,pu_byte)\n  pu_success:u64 = const() {\"value\":0}\n  ret(pu_success)\nblock invalid()\n  invalid_errno:u64 = const() {\"value\":18446744073709551594}\n  ret(invalid_errno)\nend\n"),
    ("blank-line", "exports(native_linux_kstrtobool_v1)\n", "exports(native_linux_kstrtobool_v1)\n\n"),
    ("function-wide-ssa", "block check_capture(cc_input:readbuf,cc_output:mutbuf)\n  cc_size:usize = buffer.len(cc_input)\n  cc_zero:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(cc_size,cc_zero)\n  branch cc_nonempty first(cc_input,cc_output) invalid()\n", "block check_capture(cc_input:readbuf,cc_output:mutbuf)\n  output_size:usize = buffer.len(cc_input)\n  cc_zero:usize = const() {\"value\":0}\n  cc_nonempty:bool = compare.gt(output_size,cc_zero)\n  branch cc_nonempty first(cc_input,cc_output) invalid()\n"),
    ("branch-type", "branch output_valid check_capture", "branch output_size check_capture"),
    ("edge-arity", "check_capture(captured,output) invalid()", "check_capture(captured) invalid()"),
    ("readonly-store", "  fi_byte:u8 = buffer.load(fi_input,fi_index)\n", "  fi_byte:u8 = buffer.load(fi_input,fi_index)\n  _ = buffer.store(fi_input,fi_index,fi_byte)\n"),
    ("store-offset-type", "pu_index:usize = const() {\"value\":0}", "pu_index:u64 = const() {\"value\":0}"),
    ("byte-constant-range", "tr_byte:u8 = const() {\"value\":1}", "tr_byte:u8 = const() {\"value\":256}"),
    ("python-bool-constant", "output_exact:usize = const() {\"value\":1}", "output_exact:usize = const() {\"value\":true}"),
    ("unknown-call", "block true_result(tr_output:mutbuf)\n", "block true_result(tr_output:mutbuf)\n  unknown_result:u64 = call(tr_output) {\"function\":\"absent\"}\n"),
    ("unknown-opcode", "fo_lower:u64 = bit.or(fo_char,fo_case_bit)", "fo_lower:u64 = bit.xor(fo_char,fo_case_bit)"),
    ("missing-end", "end\n", ""),
    ("duplicate-annotation-key", "output_exact:usize = const() {\"value\":1}", "output_exact:usize = const() {\"value\":1,\"value\":1}"),
    ("return-type", "ret(pu_success)", "ret(pu_byte)"),
)


class Controls(unittest.TestCase):
    def test_01_complete_source_pins_abi_and_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 1, "blocks": 18, "instructions": 65})
        self.assertEqual(report["pinned_data_files"], 10)
        self.assertTrue(report["function_wide_ssa_unique"])
        abi = author.abi_contract()
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        self.assertEqual(abi["expected_metadata_bytes"], 32 + 320 * len(abi["exports"]))
        self.assertEqual(abi["expected_metadata_bytes"], 352)
        self.assertEqual((abi["import_count"], abi["export_count"], abi["imports"]), (0, 1, []))
        record = abi["exports"][0]
        self.assertEqual(record["parameter_codes"], [6, 7])
        self.assertEqual((record["result_code"], record["effect_mask"],
                          record["scalar_register_words"], record["metadata_contract"]), (1, 14, 4, 1))
        self.assertEqual(tuple(PROGRAM), (ref.EXPORT,))
        self.assertEqual(sum(len(fn["blocks"]) for fn in PROGRAM.values()), 18)
        self.assertEqual(sum(len(block["instructions"]) for fn in PROGRAM.values()
                             for block in fn["blocks"].values()), 65)

    def test_02_complete_vm_forward_inverse(self):
        original = (ROOT / "tests/fixtures/linux_kstrtobool_v1/typed-parent.py.txt").read_text(encoding="ascii")
        self.assertEqual(identity(original.encode("ascii"))["git_blob"],
                         "62f83a92a418104e354504fdd6a48ee9caddffc3")
        current = original
        for edit in VM_EDITS:
            position = edit["position"]
            self.assertEqual(current[position:position + len(edit["old"])], edit["old"])
            self.assertEqual(current.count(edit["old"]), edit["count"])
            current = current[:position] + edit["new"] + current[position + len(edit["old"]):]
        self.assertEqual(current, (ROOT / "tests/linux_kstrtobool_v1_text.py").read_text(encoding="ascii"))
        for edit in reversed(VM_EDITS):
            position = edit["position"]
            self.assertEqual(current[position:position + len(edit["new"])], edit["new"])
            current = current[:position] + edit["old"] + current[position + len(edit["new"]):]
        self.assertEqual(current, original)
        self.assertEqual(len(VM_EDITS), 12)

    def test_03_exhaustive_prefix_corpus(self):
        labels, families = set(), {}
        for case in cases.selected_cases():
            self.assertNotIn(case["label"], labels)
            labels.add(case["label"])
            families[case["family"]] = families.get(case["family"], 0) + 1
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(families, {"empty": 1, "single": 256, "pair": 65536,
                                   "literal": 55, "suffix": 168, "shape": 36})
        self.assertEqual(len(labels), 66052)
        self.assertEqual(len(CORPUS_OBSERVATIONS), 66052)
        self.assertEqual(sum(row["family"] == "pair" for row in CORPUS_OBSERVATIONS), 256 * 256)

    def test_04_literals_all_eight_offsets(self):
        self.assertEqual(len(cases.LITERALS), 55)
        for label, captured, status, value in cases.LITERALS:
            self.assertIs(type(status), int)
            if value is not None:
                self.assertIs(type(value), int)
                self.assertIn(value, (0, 1))
            expected_output = b"\xa5" if value is None else bytes((value,))
            expected_status, expected_bytes = ref.oracle(captured, b"\xa5")
            self.assertIs(type(expected_status), int)
            self.assertEqual((expected_status, expected_bytes), (status, expected_output))
            for offset in range(8):
                row = require_case(self, cases.row("literal-offset-" + label, captured),
                                   GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], status)
                observed = bytes.fromhex(row["output_root_after"])[32+offset:33+offset]
                self.assertEqual(observed, expected_output)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 440)

    def test_05_every_first_byte_at_all_offsets(self):
        start = len(PROPERTY_OBSERVATIONS)
        for value in range(256):
            for offset in range(8):
                require_case(self, cases.row("all-first-%02x-%d" % (value, offset), bytes((value,))),
                             PROPERTY_OBSERVATIONS, offset=offset)
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 2048)

    def test_06_every_o_second_byte_at_all_offsets(self):
        start = len(PROPERTY_OBSERVATIONS)
        for first in (111, 79):
            for second in range(256):
                for offset in range(8):
                    row = require_case(self, cases.row("all-second-%02x-%02x-%d" % (first, second, offset),
                                                       bytes((first, second))),
                                       PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual([load[1] for load in row["actual_interpreter"]["loads"]], [0, 1])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 4096)

    def test_07_suffix_invariance_and_no_tail_loads(self):
        start = len(PROPERTY_OBSERVATIONS)
        for prefix in cases.PREFIXES:
            baseline = ref.oracle(prefix, b"\xa5")
            for suffix_index, suffix in enumerate(cases.SUFFIXES):
                candidate = prefix + suffix
                self.assertEqual(ref.oracle(candidate, b"\xa5"), baseline)
                row = require_case(self, cases.row("suffix-property-" + prefix.hex() + "-" + str(suffix_index),
                                                   candidate), PROPERTY_OBSERVATIONS, offset=7)
                self.assertLessEqual(len(row["actual_interpreter"]["loads"]), 2)
                self.assertTrue(all(load[1] < len(prefix) for load in row["actual_interpreter"]["loads"]))
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 168)

    def test_08_output_shape_precedes_all_loads(self):
        start = len(PROPERTY_OBSERVATIONS)
        for captured in (b"", b"e", b"d", b"o", b"on", b"ox"):
            for size in cases.OUTPUT_SIZES:
                for offset in range(8):
                    row = require_case(self, cases.row("shape-property-%s-%d-%d" % (captured.hex(), size, offset),
                                                       captured, bytes((0xA5,)) * size),
                                       PROPERTY_OBSERVATIONS, offset=offset)
                    self.assertEqual(row["return_u64"], ref.EINVAL)
                    self.assertEqual(row["actual_interpreter"]["loads"], [])
                    self.assertEqual(row["actual_interpreter"]["stores"], [])
                    self.assertEqual(row["output_root_after"], row["output_root_before"])
        self.assertEqual(len(PROPERTY_OBSERVATIONS) - start, 288)

    def test_09_empty_and_minimal_prefix_accesses(self):
        for captured, expected_loads in ((b"", []), (b"o", [0]), (b"O", [0]),
                                        (b"x", [0]), (b"\0", [0]), (b"ox", [0, 1]),
                                        (b"e", [0]), (b"d", [0]), (b"on", [0, 1]), (b"of", [0, 1])):
            row = require_case(self, cases.row("access-" + captured.hex(), captured), PROPERTY_OBSERVATIONS)
            self.assertEqual([load[1] for load in row["actual_interpreter"]["loads"]], expected_loads)
            self.assertEqual(len(row["actual_interpreter"]["stores"]), 1 if captured in (b"e", b"d", b"on", b"of") else 0)

    def test_10_python_carriers_fuel_and_disjoint_roots(self):
        refused = 0
        invalid_calls = (
            ("input-str", ("e", bytearray(b"\xa5")), {}),
            ("input-bool", (True, bytearray(b"\xa5")), {}),
            ("output-bytes", (b"e", b"\xa5"), {}),
            ("output-bool", (b"e", False), {}),
            ("input-noncontiguous", (memoryview(b"eXeX")[::2], bytearray(b"\xa5")), {}),
            ("output-noncontiguous", (b"e", memoryview(bytearray(b"abcd"))[::2]), {}),
            ("fuel-bool", (b"e", bytearray(b"\xa5")), {"fuel": True}),
            ("fuel-zero", (b"e", bytearray(b"\xa5")), {"fuel": 0}),
            ("fuel-129", (b"e", bytearray(b"\xa5")), {"fuel": 129}),
            ("trace-int", (b"e", bytearray(b"\xa5")), {"trace": 1}),
            ("missing-arg", (b"e",), {}),
            ("extra-arg", (b"e", bytearray(b"\xa5"), 0), {}),
        )
        for label, args, kwargs in invalid_calls:
            with self.assertRaises((ValueError, TypeError)):
                vm.run(PROGRAM, ref.EXPORT, *args, **kwargs)
            REFUSAL_OBSERVATIONS.append({"kind": "python", "label": label, "refused": True})
            refused += 1
        root = bytearray(b"e\xa5")
        with self.assertRaises(ValueError):
            vm.run(PROGRAM, ref.EXPORT, memoryview(root)[:1].toreadonly(), memoryview(root)[1:])
        REFUSAL_OBSERVATIONS.append({"kind": "python", "label": "one-owner-root", "refused": True})
        refused += 1
        with self.assertRaises(ValueError):
            vm.run(PROGRAM, ref.EXPORT, b"e", bytearray(b"\xa5"), fuel=1)
        REFUSAL_OBSERVATIONS.append({"kind": "fuel", "label": "insufficient-positive-fuel", "refused": True})
        self.assertEqual(refused, 13)
        for value in (False, True, 0, "e", bytearray(b"e")):
            with self.assertRaises(TypeError):
                ref.classify(value)
        for args in ((b"e", False), (False, b"\xa5"), (b"e", bytearray(b"\xa5"))):
            with self.assertRaises(TypeError):
                ref.oracle(*args)

    def test_11_parser_refusals(self):
        for label, old, new in PARSER_MUTANTS:
            mutated = replace_once(SOURCE, old, new)
            with self.assertRaises(ValueError):
                vm.parse(mutated)
            PARSER_OBSERVATIONS.append({"label": label, "source": identity(mutated.encode("ascii")),
                                        "refused": True})
        self.assertEqual(len(PARSER_OBSERVATIONS), len(PARSER_MUTANTS))
        self.assertEqual(len(PARSER_MUTANTS), 18)

    def test_12_actual_hia_semantic_mutants(self):
        for label, old, new, captured, before_output in SEMANTIC_MUTANTS:
            mutant_source = replace_once(SOURCE, old, new)
            mutant_program = vm.parse(mutant_source)
            case = cases.row("mutant-" + label, captured, before_output)
            baseline = record_case(case)
            validate_observation(baseline)
            actual = record_case(case, program=mutant_program)
            difference = (actual["exception"] is not None or
                          type(actual["return_u64"]) is not type(baseline["return_u64"]) or
                          actual["return_u64"] != baseline["return_u64"] or
                          actual["input_root_after"] != baseline["input_root_after"] or
                          actual["output_root_after"] != baseline["output_root_after"] or
                          actual["actual_interpreter"]["loads"] != baseline["actual_interpreter"]["loads"] or
                          actual["actual_interpreter"]["stores"] != baseline["actual_interpreter"]["stores"])
            MUTANT_OBSERVATIONS.append({"label": label, "mutated_source": identity(mutant_source.encode("ascii")),
                                        "baseline": baseline, "actual": actual, "distinguished": difference})
            self.assertTrue(difference, label)
            with self.assertRaises(ValueError):
                validate_observation(actual)
        self.assertEqual(len(MUTANT_OBSERVATIONS), len(SEMANTIC_MUTANTS))
        self.assertEqual(len(SEMANTIC_MUTANTS), 24)

    def test_13_strict_observer_refuses_bool_and_root_corruption(self):
        baseline = record_case(cases.row("strict-baseline", b"e"))
        validate_observation(baseline)
        changes = (
            ("bool-return", lambda row: row.update(return_u64=False)),
            ("bool-expected", lambda row: row.update(expected_return_u64=False)),
            ("bool-vm-return", lambda row: row["actual_interpreter"].update({"return": False})),
            ("bool-offset", lambda row: row.update(offset=False)),
            ("bool-store-index", lambda row: row["actual_interpreter"].update(stores=[(False, 1)])),
            ("bool-store-value", lambda row: row["actual_interpreter"].update(stores=[(0, True)])),
            ("bool-frame", lambda row: row["actual_interpreter"].update(active_frames_max=True)),
            ("extra-store", lambda row: row["actual_interpreter"]["stores"].append((0, 1))),
            ("changed-input", lambda row: row.update(input_root_after="00" + row["input_root_after"][2:])),
            ("changed-output-guard", lambda row: row.update(output_root_after="00" + row["output_root_after"][2:])),
        )
        for label, change in changes:
            mutated = copy.deepcopy(baseline)
            change(mutated)
            with self.assertRaises(ValueError):
                validate_observation(mutated)
            REFUSAL_OBSERVATIONS.append({"kind": "observation", "label": label,
                                         "actual": mutated, "refused": True})
        self.assertEqual(len(changes), 10)

    def test_14_complete_fixed_linux_definition_and_aliases(self):
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(len(lock["files"]), 8)
        source_row = next(row for row in lock["files"] if row["upstream_path"] == "lib/kstrtox.c")
        linux_text = (ROOT / source_row["local_path"]).read_text(encoding="utf-8")
        self.assertEqual(linux_text.count(LINUX_DEFINITION), 1)
        self.assertEqual(ref.TRUE_FIRST, frozenset((101, 69, 121, 89, 116, 84, 49)))
        self.assertEqual(ref.FALSE_FIRST, frozenset((100, 68, 110, 78, 102, 70, 48)))
        self.assertEqual(ref.SECOND, {110: 1, 78: 1, 102: 0, 70: 0})
        self.assertEqual(ref.classify(b"\x10"), None)
        self.assertEqual(ref.classify(b"\x11"), None)
        self.assertEqual(ref.classify(b"of"), 0)
        for row in lock["files"]:
            self.assertEqual(row["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
            self.assertEqual(identity((ROOT / row["local_path"]).read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})

    def test_15_pin_identity_and_mode_refusals(self):
        original = author.PINS[0]
        self.assertEqual(identity(author.read_pin(original)),
                         {key: original[key] for key in ("bytes", "sha256", "git_blob")})
        for field, value in (("bytes", original["bytes"] + 1), ("sha256", "0" * 64),
                             ("git_blob", "0" * 40), ("mode", 0o600)):
            changed = dict(original)
            changed[field] = value
            with self.assertRaises(ValueError):
                author.read_pin(changed)
            REFUSAL_OBSERVATIONS.append({"kind": "pin", "field": field, "refused": True})
        self.assertEqual(author.PINS[0], original)

    def test_16_independent_table_cardinalities_and_clones(self):
        self.assertEqual(len(ref.TRUE_FIRST), 7)
        self.assertEqual(len(ref.FALSE_FIRST), 7)
        self.assertTrue(ref.TRUE_FIRST.isdisjoint(ref.FALSE_FIRST))
        outcomes = [ref.classify(bytes((value,))) for value in range(256)]
        self.assertEqual(sum(type(value) is int and value == 1 for value in outcomes), 7)
        self.assertEqual(sum(type(value) is int and value == 0 for value in outcomes), 7)
        self.assertEqual(sum(value is None for value in outcomes), 242)
        selected = list(cases.selected_cases())
        self.assertEqual(len(selected), 66052)
        case = selected[1 + ord("e")]
        first, second = ref.clone_args(case), ref.clone_args(case)
        self.assertIs(type(first[0]), bytes)
        self.assertIs(type(first[1]), bytearray)
        self.assertIsNot(first[1], second[1])
        first[1][0] = 0
        self.assertEqual(second[1], bytearray(b"\xa5"))
        self.assertEqual(case["output"], b"\xa5")

def main():
    global OUTPUT, author, ref, cases, vm, SOURCE, PROGRAM
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    output = Path(args.output)
    if not output.is_absolute() or output.exists():
        raise ValueError("fresh absolute output required")
    if output != output.resolve():
        raise ValueError("canonical output path required")
    if output == ROOT or ROOT in output.parents:
        raise ValueError("source evidence must be outside the source root")
    output.mkdir(parents=True)
    OUTPUT = output
    previous_pycache_prefix = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
    author = importlib.import_module("author_linux_kstrtobool_v1")
    ref = importlib.import_module("linux_kstrtobool_v1_reference")
    cases = importlib.import_module("linux_kstrtobool_v1_cases")
    vm = importlib.import_module("linux_kstrtobool_v1_text")
    paths = author.source_paths()
    before = snapshot(paths)
    for row in before:
        destination = output / "sources" / row["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / row["path"]).read_bytes()
        if identity(data) != {key: row[key] for key in ("bytes", "sha256", "git_blob")}:
            raise ValueError("snapshot byte identity")
        destination.write_bytes(data)
        destination.chmod(row["mode"])
    SOURCE = (ROOT / author.SOURCE).read_text(encoding="ascii")
    PROGRAM = vm.parse(SOURCE)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    streams = {}
    for name, rows in (
            ("corpus", CORPUS_OBSERVATIONS), ("goldens", GOLDEN_OBSERVATIONS),
            ("properties", PROPERTY_OBSERVATIONS), ("mutants", MUTANT_OBSERVATIONS),
            ("parser-refusals", PARSER_OBSERVATIONS),
            ("python-observer-pin-refusals", REFUSAL_OBSERVATIONS)):
        path = output / (name + ".jsonl")
        with path.open("w", encoding="ascii", newline="\n") as destination:
            for row in rows:
                destination.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        streams[name] = {"path": str(path), "rows": len(rows), **identity(path.read_bytes())}
    after = snapshot(paths)
    report = {
        "schema": "heptakernel.linux-kstrtobool-v1-source-controls.v1",
        "status": "PASS" if result.wasSuccessful() and before == after else "FAIL",
        "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "source_read_scope": "Declared snapshots include documentary inputs; actual functional reads require the external audit record.",
        "counts": dict(vm.COUNTERS), "observation_streams": streams,
        "literal_vectors": len(cases.LITERALS), "semantic_mutants": len(MUTANT_OBSERVATIONS),
        "parser_refusals": len(PARSER_OBSERVATIONS), "alignment_offsets": list(range(8)),
        "full_pair_exhaustion_at_offset": 0,
        "all_first_and_o_second_bytes_exhausted_at_offsets": list(range(8)),
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent byte-table model only",
        "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
        "native_loads": 0, "native_calls": 0, "guest_executions": 0,
    }
    (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="ascii")
    print(json.dumps({"status": report["status"], "tests": result.testsRun,
                      "source_inputs": len(before), "corpus_rows": len(CORPUS_OBSERVATIONS)},
                     sort_keys=True))
    if report["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
