#!/usr/bin/env python3
"""Source-only controls for actual bounded kstrtoull HIA; no machine execution."""
import argparse
import hashlib
import importlib
import itertools
import json
import os
from pathlib import Path
import re
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = None
author = ref = cases = vm = None
SOURCE = None
PROGRAM = None
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
PARSER_OBSERVATIONS = []

VM_EDITS = json.loads(r'''[
  {
    "count": 1,
    "new": "\"\"\"Typed interpreter of bounded kstrtoull HIA source; no native code or parser oracle.\"\"\"",
    "old": "\"\"\"Bounded typed interpreter of actual supplied-HZ jiffies64 unit-conversion HIA; no machine code.\"\"\"",
    "position": 23
  },
  {
    "count": 1,
    "new": "MASK = (1 << 64) - 1\nEXPORT = \"native_linux_kstrtoull_v1\"\nNUL = \"kstrtoull_v1_nul\"\nAT = \"kstrtoull_v1_at\"\nDIGIT = \"kstrtoull_v1_digit\"\nRADIX = \"kstrtoull_v1_radix\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {\n    EXPORT: ((\"readbuf\", \"u64\", \"mutbuf\"), (\"read\", \"write\", \"trap\")),\n    NUL: ((\"readbuf\",), (\"read\", \"trap\")),\n    AT: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n    DIGIT: ((\"u64\",), ()),\n    RADIX: ((\"readbuf\", \"u64\", \"u64\"), (\"read\", \"trap\")),\n}\nINSTRUCTION_FUEL = {EXPORT: 500000, NUL: 60000, AT: 16, DIGIT: 20, RADIX: 200}\nBLOCK_FUEL = {EXPORT: 100000, NUL: 20000, AT: 3, DIGIT: 5, RADIX: 32}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"loads\": 0, \"stores\": 0}\n",
    "old": "MASK = (1 << 64) - 1\nU32 = (1 << 32) - 1\nNSECS = \"native_linux_jiffies64_to_nsecs_hz_v1\"\nMSECS = \"native_linux_jiffies64_to_msecs_hz_v1\"\nCONVERT = \"jiffies64_units_convert\"\nGCD = \"jiffies64_units_gcd\"\nDIVIDER = \"jiffies64_units_div_u64_u32\"\nNAME = r\"[A-Za-z_][A-Za-z_0-9]*\"\nLIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}\nSIGNATURES = {\n    NSECS: ((\"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),\n    MSECS: ((\"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),\n    CONVERT: ((\"u64\", \"u64\", \"u64\", \"mutbuf\"), (\"write\", \"trap\")),\n    GCD: ((\"u64\", \"u64\"), (\"trap\",)),\n    DIVIDER: ((\"u64\", \"u64\"), (\"trap\",)),\n}\nINSTRUCTION_FUEL = {NSECS: 8192, MSECS: 8192, CONVERT: 8192, GCD: 4096, DIVIDER: 1096}\nBLOCK_FUEL = {NSECS: 1024, MSECS: 1024, CONVERT: 1024, GCD: 512, DIVIDER: 195}\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"instructions\": 0,\n            \"blocks\": 0, \"internal_calls\": 0, \"stores\": 0}\n",
    "position": 136
  },
  {
    "count": 1,
    "new": "r\"):(u64|usize|u8|bool|readbuf|mutbuf)\"",
    "old": "r\"):(u64|usize|u8|bool|mutbuf)\"",
    "position": 1462
  },
  {
    "count": 1,
    "new": "0 < len(source) <= 32768",
    "old": "0 < len(source) <= 16384",
    "position": 1982
  },
  {
    "count": 1,
    "new": "len(lines) <= 512",
    "old": "len(lines) <= 320",
    "position": 2105
  },
  {
    "count": 1,
    "new": "\"exports(\" + EXPORT + \")\"",
    "old": "\"exports(\" + NSECS + \",\" + MSECS + \")\"",
    "position": 2222
  },
  {
    "count": 1,
    "new": "(EXPORT, NUL, AT, DIGIT, RADIX)",
    "old": "(NSECS, MSECS, CONVERT, GCD, DIVIDER)",
    "position": 3869
  },
  {
    "count": 1,
    "new": "1 <= len(blocks) <= 64",
    "old": "1 <= len(blocks) <= 14",
    "position": 4098
  },
  {
    "count": 1,
    "new": "require(blocks[\"start\"][\"parameters\"] == function[\"parameters\"], \"entry binding\")\n        require(sum(2 if typ in (\"readbuf\", \"mutbuf\") else 1 for _, typ in function[\"parameters\"]) <= 6, \"six flattened words per function\")",
    "old": "require(blocks[\"start\"][\"parameters\"] == function[\"parameters\"], \"entry binding\")",
    "position": 4170
  },
  {
    "count": 1,
    "new": "require(raw_annotation is None and typ == \"usize\" and types in ((\"readbuf\",), (\"mutbuf\",)), \"view length types\")\n                    elif op == \"buffer.load\":\n                        require(raw_annotation is None and typ == \"u8\" and types == (\"readbuf\", \"usize\"), \"readonly byte load types\")\n                        require({\"read\", \"trap\"} <= set(function[\"effects\"]), \"byte load effects\")",
    "old": "require(raw_annotation is None and typ == \"usize\" and types == (\"mutbuf\",), \"view length types\")",
    "position": 7241
  },
  {
    "count": 1,
    "new": "require(typ in (\"u64\", \"usize\", \"u8\") and len(types) == 1 and types[0] in (\"u64\", \"usize\", \"u8\") and annotation(raw_annotation) == {\"mode\": \"wrap\"}, \"unsigned wrapping cast\")",
    "old": "require(typ == \"u8\" and types == (\"u64\",) and annotation(raw_annotation) == {\"mode\": \"wrap\"}, \"low byte cast\")",
    "position": 7700
  },
  {
    "count": 1,
    "new": "require(calls == {EXPORT: {NUL, RADIX, AT, DIGIT}, NUL: set(), AT: set(),\n                      DIGIT: set(), RADIX: {AT, DIGIT}}, \"exact five-function acyclic local call graph\")",
    "old": "require(calls == {NSECS: {CONVERT}, MSECS: {CONVERT}, CONVERT: {GCD, DIVIDER},\n                      GCD: set(), DIVIDER: set()}, \"exact five-function acyclic local call graph\")",
    "position": 11030
  },
  {
    "count": 1,
    "new": "def checked_value(value, typ):\n    if typ in (\"readbuf\", \"mutbuf\"):\n        require(type(value) is memoryview and value.ndim == 1 and value.format == \"B\" and\n                value.c_contiguous, \"resident contiguous byte view\")\n        require(value.readonly if typ == \"readbuf\" else not value.readonly,\n                \"declared readonly or mutable view\")\n    else:\n        require(type(value) is int and 0 <= value <= LIMITS[typ], \"typed scalar value\")\n    return value\n",
    "old": "def checked_value(value, typ):\n    if typ == \"mutbuf\":\n        require(type(value) is memoryview and value.ndim == 1 and value.format == \"B\" and\n                value.c_contiguous and not value.readonly, \"resident mutable byte view\")\n    else:\n        require(type(value) is int and 0 <= value <= LIMITS[typ], \"typed scalar value\")\n    return value\n",
    "position": 11232
  },
  {
    "count": 1,
    "new": "def run(program, entry, *args, fuel=None, trace=False):\n    require(type(entry) is str and entry in SIGNATURES, \"declared interpreter entry\")\n    require(len(args) == len(SIGNATURES[entry][0]), \"complete argument count\")\n    supplied_args = []\n    for value, typ in zip(args, SIGNATURES[entry][0]):\n        if typ == \"readbuf\":\n            require(type(value) in (bytes, bytearray, memoryview), \"complete byte input\")\n            value = memoryview(value).toreadonly()\n        elif typ == \"mutbuf\":\n            require(type(value) in (bytearray, memoryview), \"mutable byte root\")\n            value = memoryview(value)\n        supplied_args.append(checked_value(value, typ))\n    if entry == EXPORT:\n        require(supplied_args[0].obj is not supplied_args[2].obj,\n                \"separately owned input and output Python roots\")\n    limit = INSTRUCTION_FUEL[entry] if fuel is None else fuel\n    require(type(limit) is int and 0 < limit <= INSTRUCTION_FUEL[entry],\n            \"bounded requested instruction fuel\")\n    require(type(trace) is bool, \"explicit trace flag\")\n    COUNTERS[\"calls\"] += 1\n    context = {\"instructions\": 0, \"blocks\": 0, \"loads\": [], \"stores\": [],\n               \"block_visits\": {}, \"digit_states\": [], \"active_frames_max\": 0}\n\n    def execute(name, values, depth):\n        require(depth <= 2 and name in program, \"three-frame local call bound\")\n        function = program[name]\n        require(len(values) == len(function[\"parameters\"]), \"function arity\")\n        context[\"active_frames_max\"] = max(context[\"active_frames_max\"], depth + 1)\n        label, supplied = \"start\", tuple(values)\n        for _ in range(BLOCK_FUEL[entry] + 1):\n            block = function[\"blocks\"][label]\n            require(len(supplied) == len(block[\"parameters\"]), \"block arity\")\n            scope = {n: checked_value(v, t) for (n, t), v in zip(block[\"parameters\"], supplied)}\n            context[\"blocks\"] += 1\n            COUNTERS[\"blocks\"] += 1\n            require(context[\"blocks\"] <= BLOCK_FUEL[entry], \"transitive block fuel\")\n            key = name + \":\" + label\n            context[\"block_visits\"][key] = context[\"block_visits\"].get(key, 0) + 1\n            if trace and name == EXPORT and label == \"digit_loop\":\n                context[\"digit_states\"].append({\n                    key: scope[key] for key in\n                    (\"dl_end\", \"dl_radix\", \"dl_first\", \"dl_index\", \"dl_value\", \"dl_overflow\")\n                })\n            for instruction in block[\"instructions\"]:\n                context[\"instructions\"] += 1\n                COUNTERS[\"instructions\"] += 1\n                require(context[\"instructions\"] <= limit, \"transitive instruction fuel\")\n                kind = instruction[0]\n                if kind == \"assign\":\n                    _, target, typ, op, names, literal = instruction\n                    operands = tuple(scope[n] for n in names)\n                    if op == \"const\":\n                        value = literal\n                    elif op == \"int.add.wrap\":\n                        value = (operands[0] + operands[1]) & MASK\n                    elif op == \"int.sub.wrap\":\n                        value = (operands[0] - operands[1]) & MASK\n                    elif op == \"int.mul.wrap\":\n                        value = (operands[0] * operands[1]) & MASK\n                    elif op in (\"int.shl.checked\", \"int.shr.checked\"):\n                        require(0 <= operands[1] < 64, \"checked shift range\")\n                        value = ((operands[0] << operands[1]) & MASK) if op == \"int.shl.checked\" else operands[0] >> operands[1]\n                    elif op == \"bit.and\":\n                        value = operands[0] & operands[1]\n                    elif op == \"bit.or\":\n                        value = operands[0] | operands[1]\n                    elif op == \"compare.eq\":\n                        value = int(operands[0] == operands[1])\n                    elif op == \"compare.ne\":\n                        value = int(operands[0] != operands[1])\n                    elif op == \"compare.lt\":\n                        value = int(operands[0] < operands[1])\n                    elif op == \"compare.le\":\n                        value = int(operands[0] <= operands[1])\n                    elif op == \"compare.gt\":\n                        value = int(operands[0] > operands[1])\n                    elif op == \"compare.ge\":\n                        value = int(operands[0] >= operands[1])\n                    elif op == \"buffer.len\":\n                        value = len(operands[0])\n                    elif op == \"buffer.load\":\n                        view, offset = operands\n                        require(type(offset) is int and 0 <= offset < len(view), \"checked byte load\")\n                        value = view[offset]\n                        context[\"loads\"].append((name, offset, value))\n                        COUNTERS[\"loads\"] += 1\n                    elif op == \"int.cast\":\n                        value = operands[0] & LIMITS[typ]\n                    elif op == \"call\":\n                        COUNTERS[\"internal_calls\"] += 1\n                        value = execute(literal, operands, depth + 1)\n                    else:\n                        raise ValueError(\"unvalidated operation\")\n                    scope[target] = checked_value(value, typ)\n                elif kind == \"store\":\n                    view, offset, value = (scope[n] for n in instruction[1])\n                    require(type(offset) is int and 0 <= offset < len(view), \"checked byte store\")\n                    view[offset] = value\n                    context[\"stores\"].append((offset, value))\n                    COUNTERS[\"stores\"] += 1\n                elif kind == \"branch\":\n                    condition = scope[instruction[1]]\n                    require(type(condition) is int and condition in (0, 1), \"canonical branch\")\n                    label, names = instruction[2][0 if condition else 1]\n                    supplied = tuple(scope[n] for n in names)\n                    break\n                elif kind == \"jump\":\n                    label, names = instruction[1]\n                    supplied = tuple(scope[n] for n in names)\n                    break\n                else:\n                    require(kind == \"return\", \"known terminal\")\n                    return checked_value(scope[instruction[1]], \"u64\")\n            else:\n                raise ValueError(\"unterminated block\")\n        raise ValueError(\"local block fuel\")\n    result = execute(entry, tuple(supplied_args), 0)\n    COUNTERS[\"returns\"] += 1\n    return {\"return\": result, **context}\n",
    "old": "def run(program, entry, *args, fuel=None, trace_divider=False, trace_gcd=False):\n    require(type(entry) is str and entry in SIGNATURES, \"declared interpreter entry\")\n    require(len(args) == len(SIGNATURES[entry][0]), \"complete argument count\")\n    supplied_args = []\n    for value, typ in zip(args, SIGNATURES[entry][0]):\n        if typ == \"mutbuf\":\n            require(type(value) in (bytearray, memoryview), \"mutable byte root\")\n            value = memoryview(value)\n        supplied_args.append(checked_value(value, typ))\n    limit = INSTRUCTION_FUEL[entry] if fuel is None else fuel\n    require(type(limit) is int and 0 < limit <= INSTRUCTION_FUEL[entry], \"bounded requested instruction fuel\")\n    require(type(trace_divider) is bool and type(trace_gcd) is bool, \"explicit trace flags\")\n    COUNTERS[\"calls\"] += 1\n    context = {\"instructions\": 0, \"blocks\": 0, \"stores\": [], \"divisions\": [],\n               \"block_visits\": {}, \"gcd_calls\": [],\n               \"active_frames_max\": 0}\n\n    def execute(name, values, depth):\n        require(depth <= 2 and name in program, \"three-frame local call bound\")\n        function = program[name]\n        require(len(values) == len(function[\"parameters\"]), \"function arity\")\n        context[\"active_frames_max\"] = max(context[\"active_frames_max\"], depth + 1)\n        started = context[\"instructions\"]\n        division = None\n        gcd_record = None\n        if name == GCD:\n            gcd_record = {\"arguments\": tuple(values), \"blocks\": 0,\n                          \"common_shifts\": 0, \"a_shifts\": 0, \"b_shifts\": 0,\n                          \"subtractions\": 0}\n            if trace_gcd:\n                gcd_record[\"block_states\"] = []\n        if name == DIVIDER:\n            division = {\"arguments\": tuple(values), \"rounds\": 0, \"subtract_steps\": 0,\n                        \"max_remainder\": 0, \"max_candidate\": 0, \"final_remainder\": None}\n            if trace_divider:\n                division[\"loop_states\"] = []\n        label, supplied = \"start\", tuple(values)\n        for _ in range(BLOCK_FUEL[entry] + 1):\n            block = function[\"blocks\"][label]\n            require(len(supplied) == len(block[\"parameters\"]), \"block arity\")\n            scope = {n: checked_value(v, t) for (n, t), v in zip(block[\"parameters\"], supplied)}\n            context[\"blocks\"] += 1\n            COUNTERS[\"blocks\"] += 1\n            require(context[\"blocks\"] <= BLOCK_FUEL[entry], \"transitive block fuel\")\n            key = name + \":\" + label\n            context[\"block_visits\"][key] = context[\"block_visits\"].get(key, 0) + 1\n            if gcd_record is not None:\n                gcd_record[\"blocks\"] += 1\n                if label in (\"common_shift\", \"a_shift\", \"b_shift\", \"subtract\"):\n                    field = {\"common_shift\": \"common_shifts\", \"a_shift\": \"a_shifts\",\n                             \"b_shift\": \"b_shifts\", \"subtract\": \"subtractions\"}[label]\n                    gcd_record[field] += 1\n                if trace_gcd:\n                    gcd_record[\"block_states\"].append((label, tuple(supplied)))\n            if division is not None:\n                if label == \"next_bit\":\n                    division[\"rounds\"] += 1\n                elif label == \"subtract\":\n                    division[\"subtract_steps\"] += 1\n                elif label == \"loop\":\n                    remainder = scope[\"loop_remainder\"]\n                    division[\"max_remainder\"] = max(division[\"max_remainder\"], remainder)\n                    division[\"final_remainder\"] = remainder\n                    if trace_divider:\n                        division[\"loop_states\"].append(tuple(scope[k] for k in\n                            (\"loop_value\", \"loop_divisor\", \"loop_index\", \"loop_quotient\", \"loop_remainder\")))\n            for instruction in block[\"instructions\"]:\n                context[\"instructions\"] += 1\n                COUNTERS[\"instructions\"] += 1\n                require(context[\"instructions\"] <= limit, \"transitive instruction fuel\")\n                kind = instruction[0]\n                if kind == \"assign\":\n                    _, target, typ, op, names, literal = instruction\n                    operands = tuple(scope[n] for n in names)\n                    if op == \"const\":\n                        value = literal\n                    elif op == \"int.add.wrap\":\n                        value = (operands[0] + operands[1]) & MASK\n                    elif op == \"int.sub.wrap\":\n                        value = (operands[0] - operands[1]) & MASK\n                    elif op == \"int.mul.wrap\":\n                        value = (operands[0] * operands[1]) & MASK\n                    elif op in (\"int.shl.checked\", \"int.shr.checked\"):\n                        require(0 <= operands[1] < 64, \"checked shift range\")\n                        value = ((operands[0] << operands[1]) & MASK) if op == \"int.shl.checked\" else operands[0] >> operands[1]\n                    elif op == \"bit.and\":\n                        value = operands[0] & operands[1]\n                    elif op == \"bit.or\":\n                        value = operands[0] | operands[1]\n                    elif op == \"compare.eq\":\n                        value = int(operands[0] == operands[1])\n                    elif op == \"compare.ne\":\n                        value = int(operands[0] != operands[1])\n                    elif op == \"compare.lt\":\n                        value = int(operands[0] < operands[1])\n                    elif op == \"compare.le\":\n                        value = int(operands[0] <= operands[1])\n                    elif op == \"compare.gt\":\n                        value = int(operands[0] > operands[1])\n                    elif op == \"compare.ge\":\n                        value = int(operands[0] >= operands[1])\n                    elif op == \"buffer.len\":\n                        value = len(operands[0])\n                    elif op == \"int.cast\":\n                        value = operands[0] & 255\n                    elif op == \"call\":\n                        COUNTERS[\"internal_calls\"] += 1\n                        value = execute(literal, operands, depth + 1)\n                    else:\n                        raise ValueError(\"unvalidated operation\")\n                    scope[target] = checked_value(value, typ)\n                    if division is not None and target == \"remainder_candidate\":\n                        division[\"max_candidate\"] = max(division[\"max_candidate\"], value)\n                elif kind == \"store\":\n                    view, offset, value = (scope[n] for n in instruction[1])\n                    require(type(offset) is int and 0 <= offset < len(view), \"checked byte store\")\n                    view[offset] = value\n                    context[\"stores\"].append((offset, value))\n                    COUNTERS[\"stores\"] += 1\n                elif kind == \"branch\":\n                    condition = scope[instruction[1]]\n                    require(type(condition) is int and condition in (0, 1), \"canonical branch\")\n                    label, names = instruction[2][0 if condition else 1]\n                    supplied = tuple(scope[n] for n in names)\n                    break\n                elif kind == \"jump\":\n                    label, names = instruction[1]\n                    supplied = tuple(scope[n] for n in names)\n                    break\n                else:\n                    require(kind == \"return\", \"known terminal\")\n                    value = checked_value(scope[instruction[1]], \"u64\")\n                    if gcd_record is not None:\n                        gcd_record[\"return\"] = value\n                        gcd_record[\"instructions\"] = context[\"instructions\"] - started\n                        context[\"gcd_calls\"].append(gcd_record)\n                    if division is not None:\n                        division[\"return\"] = value\n                        division[\"instructions\"] = context[\"instructions\"] - started\n                        context[\"divisions\"].append(division)\n                    return value\n            else:\n                raise ValueError(\"unterminated block\")\n        raise ValueError(\"local block fuel\")\n    result = execute(entry, tuple(supplied_args), 0)\n    COUNTERS[\"returns\"] += 1\n    return {\"return\": result, **context}\n",
    "position": 11705
  }
]''')


def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}


def snapshot(paths):
    result = []
    for path in paths:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("only regular declared files")
        result.append({"path": str(path.relative_to(ROOT)), "mode": st.st_mode & 0o777,
                       **identity(path.read_bytes())})
    return result


def record_case(case, *, program=None, offset=0, trace=False):
    if type(offset) is not int or not 0 <= offset <= 7:
        raise ValueError("bounded source observer offset")
    input_prefix = bytes([0xA3]) * (32 + offset)
    input_suffix = bytes([0x7D]) * 32
    input_root = bytearray(input_prefix + case.captured + input_suffix)
    output_prefix = bytes([0xC7]) * (32 + offset)
    output_suffix = bytes([0x59]) * 32
    output_root = bytearray(output_prefix + case.output + output_suffix)
    input_before, output_before = bytes(input_root), bytes(output_root)
    input_view = memoryview(input_root)[len(input_prefix):len(input_prefix) + len(case.captured)].toreadonly()
    output_view = memoryview(output_root)[len(output_prefix):len(output_prefix) + len(case.output)]
    result = vm.run(PROGRAM if program is None else program, ref.EXPORT,
                    input_view, case.raw_base, output_view, trace=trace)
    expected_status, expected_args = ref.expected(case)
    expected_output = output_prefix + expected_args[2] + output_suffix
    return {
        "case": case.name, "entry": ref.EXPORT, "raw_base": case.raw_base,
        "source_offset": offset, "captured": case.captured.hex(),
        "output_before": case.output.hex(), "return_u64": result["return"],
        "expected_return_u64": expected_status,
        "input_root_before": input_before.hex(), "input_root_after": bytes(input_root).hex(),
        "output_root_before": output_before.hex(), "output_root_after": bytes(output_root).hex(),
        "expected_output_root_after": expected_output.hex(), "actual_interpreter": result,
    }


def require_case(test, case, destination, *, offset=0, trace=False):
    row = record_case(case, offset=offset, trace=trace)
    destination.append(row)
    test.assertEqual(row["return_u64"], row["expected_return_u64"], case.name)
    test.assertEqual(row["input_root_after"], row["input_root_before"], case.name)
    test.assertEqual(row["output_root_after"], row["expected_output_root_after"], case.name)
    test.assertEqual(len(row["actual_interpreter"]["stores"]), 8 if row["return_u64"] == 0 else 0, case.name)
    return row


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unique explicit full-text mutation")
    return text.replace(old, new, 1)


class Controls(unittest.TestCase):
    def test_01_full_source_pins_abi_and_function_wide_ssa(self):
        report = author.check()
        self.assertEqual(report["counts"], {"functions": 5, "blocks": 48, "instructions": 217})
        self.assertEqual(report["pinned_data_files"], 20)
        abi = author.abi_contract()
        export = abi["exports"][0]
        self.assertEqual(export["parameter_codes"], [6, 1, 7])
        self.assertEqual((export["result_code"], export["effect_mask"],
                          export["scalar_register_words"], export["metadata_contract"]), (1, 14, 5, 1))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["source_identity"], identity(SOURCE.encode("ascii")))
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(len(lock["files"]), 18)
        for row in lock["files"]:
            data = (ROOT / row["local_path"]).read_bytes()
            self.assertEqual(identity(data), {k: row[k] for k in ("bytes", "sha256", "git_blob")})
        original = (ROOT / "tests/fixtures/linux_kstrtoull_v1/typed-parent.py.txt").read_text()
        current = original
        for edit in VM_EDITS:
            self.assertEqual(current.find(edit["old"]), edit["position"])
            current = replace_once(current, edit["old"], edit["new"])
        self.assertEqual(current, (ROOT / "tests/linux_kstrtoull_v1_text.py").read_text())
        for edit in reversed(VM_EDITS):
            self.assertEqual(current.find(edit["new"]), edit["position"])
            current = replace_once(current, edit["new"], edit["old"])
        self.assertEqual(current, original)

    def test_02_complete_raw_corpus_and_whole_roots(self):
        selected = cases.selected_cases()
        self.assertTrue(selected)
        self.assertEqual(len(selected), len({case.name for case in selected}))
        for case in selected:
            require_case(self, case, CORPUS_OBSERVATIONS)
        self.assertEqual(len(CORPUS_OBSERVATIONS), len(selected))

    def test_03_literal_facts_all_eight_offsets(self):
        for name, captured, base, status, value in cases.LITERALS:
            case = cases.Case("golden-" + name, captured, base)
            expected = cases.POISON if value is None else value.to_bytes(8, "little")
            self.assertEqual(ref.oracle(captured, base, cases.POISON), (status, expected))
            for offset in range(8):
                row = require_case(self, case, GOLDEN_OBSERVATIONS, offset=offset)
                self.assertEqual(row["return_u64"], status)
                self.assertEqual(bytes.fromhex(row["output_root_after"])[32+offset:40+offset], expected)

    def test_04_overflow_precedes_tail_and_private_state_saturates(self):
        for base, raw in ((10, b"18446744073709551616"),
                          (16, b"10000000000000000"),
                          (2, b"1" + b"0" * 64)):
            for suffix in (b"", b"!", b"\n!", b"00000"):
                case = cases.Case(f"overflow-order-{base}-{suffix.hex()}", raw + suffix + b"\0", base)
                row = require_case(self, case, PROPERTY_OBSERVATIONS, trace=True)
                self.assertEqual(row["return_u64"], ref.ERANGE)
                states = row["actual_interpreter"]["digit_states"]
                saturated = [index for index, state in enumerate(states) if state["dl_overflow"]]
                self.assertTrue(saturated)
                for state in states[saturated[0]:]:
                    self.assertEqual((state["dl_value"], state["dl_overflow"]), (ref.MASK, 1))
        for tail in (b"!", b"\n!", b"\n\n"):
            row = require_case(self, cases.Case("max-tail-" + tail.hex(),
                               b"18446744073709551615" + tail + b"\0", 10), PROPERTY_OBSERVATIONS)
            self.assertEqual(row["return_u64"], ref.EINVAL)

    def test_05_radix_one_prefixes_and_single_newline(self):
        for prefix in (b"", b"+"):
            for length in (1, 2, 15, 128):
                for suffix in (b"", b"\n"):
                    case = cases.Case(f"one-{prefix.hex()}-{length}-{suffix.hex()}",
                                      prefix + b"0" * length + suffix + b"\0", 1)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["return_u64"], 0)
        for base in (0, 1, 2, 8, 10, 16):
            for index, raw in enumerate((b"0x", b"0xg", b"0Xf", b"0x0", b"+0Xff",
                                         b"08", b"077", b"1\n\n", b"1\r\n", b"-0")):
                require_case(self, cases.Case(f"prefix-{base}-{index}", raw+b"\0", base),
                             PROPERTY_OBSERVATIONS)

    def test_06_high32_base_aliases_preserve_full_raw_word(self):
        for base in range(17):
            for raw in (b"0\0", b"+0Xff\0", b"000\n\0", b"18446744073709551616!\0"):
                baseline = ref.oracle(raw, base, cases.POISON)
                for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                    case = cases.Case(f"base-alias-{base}-{raw.hex()}-{high}", raw, high | base)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertEqual(row["raw_base"], high | base)
                    self.assertEqual(row["return_u64"], baseline[0])
        for base in (17, 255, (1 << 32) - 1):
            row = require_case(self, cases.Case("base-refusal-" + str(base), b"0\0", base),
                               PROPERTY_OBSERVATIONS)
            self.assertEqual(row["actual_interpreter"]["loads"], [])

    def test_07_shape_before_loads_and_no_failure_store(self):
        for size in (0, 1, 7, 9, 16):
            case = cases.Case("shape-" + str(size), b"18446744073709551616!\0",
                              10, bytes([0xA6]) * size)
            row = require_case(self, case, PROPERTY_OBSERVATIONS)
            self.assertEqual(row["actual_interpreter"]["loads"], [])
            self.assertEqual(row["actual_interpreter"]["stores"], [])
        for raw in (b"", b"0" * 4097):
            row = require_case(self, cases.Case("capture-shape-" + str(len(raw)), raw, 10),
                               PROPERTY_OBSERVATIONS)
            self.assertEqual(row["actual_interpreter"]["loads"], [])
            self.assertEqual(row["return_u64"], ref.EINVAL)

    def test_08_first_nul_ignores_and_never_loads_suffix(self):
        for first in (b"0", b"42", b"+0xF", b""):
            for tail in (b"\xff" * 31, b"1234\n\0", b"!" * (4095-len(first))):
                raw = first + b"\0" + tail
                for base in (0, 10, 16):
                    case = cases.Case(f"nul-tail-{first.hex()}-{len(tail)}-{base}", raw, base)
                    row = require_case(self, case, PROPERTY_OBSERVATIONS)
                    self.assertTrue(all(offset <= len(first) for _, offset, _ in
                                        row["actual_interpreter"]["loads"]))
        row = require_case(self, cases.Case("missing-nul-long", b"0" * 4096, 10),
                           PROPERTY_OBSERVATIONS)
        self.assertEqual(row["return_u64"], ref.EINVAL)
        self.assertEqual([offset for _, offset, _ in row["actual_interpreter"]["loads"]], list(range(4096)))

    def test_09_complete_short_alphabet_cross_product(self):
        alphabet = (0, 43, 45, 48, 56, 70, 120, 10, 255)
        for length in range(4):
            for values in itertools.product(alphabet, repeat=length):
                raw = bytes(values) + b"\0"
                for base in (0, 1, 16):
                    case = cases.Case(f"short-{length}-{raw.hex()}-{base}", raw, base)
                    require_case(self, case, PROPERTY_OBSERVATIONS)

    def test_10_capture_limits_and_explicit_fuel_refusal(self):
        for base, raw in ((1, b"0" * 4095 + b"\0"),
                          (10, b"0" * 4094 + b"1\0"),
                          (16, b"f" * 4095 + b"\0")):
            row = require_case(self, cases.Case("maximum-" + str(base), raw, base),
                               PROPERTY_OBSERVATIONS, trace=True)
            self.assertLess(row["actual_interpreter"]["instructions"], vm.INSTRUCTION_FUEL[vm.EXPORT])
            self.assertLess(row["actual_interpreter"]["blocks"], vm.BLOCK_FUEL[vm.EXPORT])
            self.assertLessEqual(row["actual_interpreter"]["active_frames_max"], 3)
        output = bytearray(cases.POISON)
        with self.assertRaisesRegex(ValueError, "instruction fuel"):
            vm.run(PROGRAM, vm.EXPORT, b"123\0", 10, output, fuel=1)
        self.assertEqual(output, cases.POISON)
        PROPERTY_OBSERVATIONS.append({"kind": "explicit_fuel_refusal", "fuel": 1,
                                      "input": b"123\0".hex(), "output_after": output.hex()})

    def test_11_explicit_semantic_mutants_are_observed(self):
        # Each whole literal replacement below has one explicit witness.
        definitions = (
            ("output-shape", "compare.eq(output_size,output_exact)", "compare.ge(output_size,output_exact)", cases.Case("m-shape", b"1\0", 10, b"\xa5"*9), False),
            ("capture-limit", 'ce_maximum:usize = const() {"value":4096}', 'ce_maximum:usize = const() {"value":4097}', cases.Case("m-length", b"1\0"+b"0"*4095, 10), False),
            ("base-normalization", 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":18446744073709551615}', cases.Case("m-base", b"42\0", (1<<32)|10), False),
            ("base-sixteen", 'cb_maximum:u64 = const() {"value":16}', 'cb_maximum:u64 = const() {"value":15}', cases.Case("m-base16", b"f\0", 16), False),
            ("plus-sign", 'plus_character:u64 = const() {"value":43}', 'plus_character:u64 = const() {"value":45}', cases.Case("m-minus", b"-1\0", 10), False),
            ("hex-autodetection", "compare.lt(axd_digit,axd_limit)", "compare.gt(axd_digit,axd_limit)", cases.Case("m-autohex", b"0x10\0", 0), False),
            ("octal-autodetection", 'oc_base:u64 = const() {"value":8}', 'oc_base:u64 = const() {"value":10}', cases.Case("m-octal", b"010\0", 0), False),
            ("hex-prefix-extent", 'sp_two:u64 = const() {"value":2}', 'sp_two:u64 = const() {"value":1}', cases.Case("m-strip", b"0x1\0", 16), False),
            ("decimal-nine", 'decimal_maximum:u64 = const() {"value":9}', 'decimal_maximum:u64 = const() {"value":8}', cases.Case("m-nine", b"9\0", 10), False),
            ("hexadecimal-f", 'he_maximum:u64 = const() {"value":5}', 'he_maximum:u64 = const() {"value":4}', cases.Case("m-f", b"f\0", 16), False),
            ("checked-multiply", "compare.gt(mu_combined_high,mu_mask)", "compare.gt(mu_mask,mu_mask)", cases.Case("m-multiply", b"10000000000000000\0", 16), False),
            ("checked-add", "compare.lt(ad_sum,ad_product)", "compare.lt(ad_product,ad_product)", cases.Case("m-add", b"18446744073709551616\0", 10), False),
            ("sticky-overflow", "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_one)", "jump digit_loop(sa_input,sa_output,sa_end,sa_radix,sa_first,sa_next,sa_maximum,sa_first)", cases.Case("m-sticky", b"18446744073709551616\0", 10), False),
            ("private-saturation", 'sa_maximum:u64 = const() {"value":18446744073709551615}', 'sa_maximum:u64 = const() {"value":0}', cases.Case("m-saturation", b"1844674407370955161600\0", 10), True),
            ("range-errno", 'range_errno:u64 = const() {"value":18446744073709551582}', 'range_errno:u64 = const() {"value":18446744073709551594}', cases.Case("m-erange", b"18446744073709551616\0", 10), False),
            ("range-before-tail", "compare.ne(fi_overflow,fi_zero)", "compare.ne(fi_zero,fi_zero)", cases.Case("m-order", b"18446744073709551616!\0", 10), False),
            ("single-newline", 'cn_newline:u64 = const() {"value":10}', 'cn_newline:u64 = const() {"value":13}', cases.Case("m-newline", b"1\n\0", 10), False),
            ("reject-tail", "compare.eq(ct_char,ct_zero)", "compare.ge(ct_char,ct_zero)", cases.Case("m-tail", b"1!\0", 10), False),
            ("first-nul", 'in_zero:u64 = const() {"value":0}', 'in_zero:u64 = const() {"value":255}', cases.Case("m-nul", b"1\0", 10), False),
            ("scan-bound", "compare.lt(sc_index,sc_length)", "compare.le(sc_index,sc_length)", cases.Case("m-oob", b"1", 10), False),
            ("last-output-byte", "  _ = buffer.store(pu_output,pu_address_7,pu_octet_7)\n", "", cases.Case("m-last-byte", b"1\0", 10), False),
            ("last-output-shift", 'pu_shift_7:u64 = const() {"value":56}', 'pu_shift_7:u64 = const() {"value":48}', cases.Case("m-byte-order", b"1122334455667788\0", 16), False),
            ("at-least-one-digit", "compare.ne(cd_index,cd_first)", "compare.eq(cd_index,cd_first)", cases.Case("m-empty", b"\0", 10), False),
        )
        for label, old, new, case, private_trace in definitions:
            altered = replace_once(SOURCE, old, new)
            parsed = vm.parse(altered)
            difference = False
            row = {"kind": label, "source_identity": identity(altered.encode("ascii")),
                   "captured": case.captured.hex(), "raw_base": case.raw_base}
            try:
                observation = record_case(case, program=parsed, trace=private_trace)
                row["observation"] = observation
                difference = (observation["return_u64"] != observation["expected_return_u64"] or
                              observation["output_root_after"] != observation["expected_output_root_after"] or
                              observation["input_root_before"] != observation["input_root_after"])
                if private_trace:
                    difference = difference or any(state["dl_overflow"] and state["dl_value"] != ref.MASK
                        for state in observation["actual_interpreter"]["digit_states"])
            except ValueError as exc:
                row["observed_interpreter_refusal"] = str(exc)
                difference = True
            MUTANT_OBSERVATIONS.append(row)
            self.assertTrue(difference, label)

    def test_12_independent_limb_overflow_bounds(self):
        values = {0, 1, ref.MASK, ref.MASK-1}
        for bit in range(64):
            for delta in (-1, 0, 1):
                value = (1 << bit) + delta
                if 0 <= value <= ref.MASK:
                    values.add(value)
        for base in range(1, 17):
            for value in sorted(values):
                low_product = (value & ((1 << 32)-1)) * base
                high_product = (value >> 32) * base + (low_product >> 32)
                self.assertLess(high_product, 1 << 36)
                self.assertEqual(high_product > (1 << 32)-1, value * base > ref.MASK)
                for digit in range(base):
                    product = (value * base) & ref.MASK
                    summed = (product + digit) & ref.MASK
                    self.assertEqual(summed < product, product + digit > ref.MASK)
        PROPERTY_OBSERVATIONS.append({"kind": "independent_limb_bounds",
                                      "values": sorted(values), "bases": list(range(1, 17)),
                                      "proof_scope": "unsigned mathematical identities, not native execution"})

    def test_13_typed_parser_refuses_malformed_or_duplicate_ssa(self):
        definitions = (
            ("blank-line", "exports(native_linux_kstrtoull_v1)\n", "exports(native_linux_kstrtoull_v1)\n\n"),
            ("wrong-export", "exports(native_linux_kstrtoull_v1)", "exports(kstrtoull_v1_nul)"),
            ("duplicate-ssa", "pr_token:u64 = call", "raw_base:u64 = call"),
            ("duplicate-block-param", "dl_first:u64,dl_index:u64,dl_value:u64", "dl_first:u64,dl_value:u64,dl_value:u64"),
            ("out-of-range-literal", 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-json-key", 'cb_mask:u64 = const() {"value":4294967295}', 'cb_mask:u64 = const() {"value":1,"value":4294967295}'),
            ("unbound-ssa", "compare.eq(output_size,output_exact)", "compare.eq(output_size,unknown)"),
            ("missing-effect", "effects(read,write,trap) entry(start)", "effects(read,write) entry(start)"),
            ("unknown-call", '{"function":"kstrtoull_v1_nul"}', '{"function":"unknown"}'),
            ("unknown-edge", "branch output_valid check_capture", "branch output_valid missing_block"),
            ("bad-cast", 'pu_octet_0:u8 = int.cast(pu_shifted_0) {"mode":"wrap"}', 'pu_octet_0:u8 = int.cast(pu_shifted_0) {"mode":"checked"}'),
            ("readonly-store", "  branch in_nul found(in_index) advance(in_input,in_length,in_index)", "  _ = buffer.store(in_input,in_index,in_octet)\n  branch in_nul found(in_index) advance(in_input,in_length,in_index)"),
        )
        for label, old, new in definitions:
            altered = replace_once(SOURCE, old, new)
            with self.assertRaises(ValueError) as caught:
                vm.parse(altered)
            PARSER_OBSERVATIONS.append({"kind": label, "source_identity": identity(altered.encode("ascii")),
                                        "refusal": str(caught.exception)})

    def test_14_raw_carriers_and_disjoint_python_roots(self):
        for bad in (-1, 1 << 64, True, 10.0, "10", None):
            output = bytearray(cases.POISON)
            with self.assertRaises(ValueError):
                vm.run(PROGRAM, vm.EXPORT, b"1\0", bad, output)
            self.assertEqual(output, cases.POISON)
        with self.assertRaises(ValueError):
            vm.run(PROGRAM, vm.EXPORT, b"1\0", 10, memoryview(cases.POISON))
        shared = bytearray(b"1\0" + b"\xa5" * 6)
        shared_before = bytes(shared)
        with self.assertRaisesRegex(ValueError, "separately owned"):
            vm.run(PROGRAM, vm.EXPORT, memoryview(shared).toreadonly(), 10, shared)
        self.assertEqual(bytes(shared), shared_before)


def main():
    global OUTPUT, author, ref, cases, vm, SOURCE, PROGRAM
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    output = Path(args.output)
    if not output.is_absolute() or output.exists():
        raise ValueError("fresh absolute output required")
    output = output.resolve()
    if output == ROOT or ROOT in output.parents:
        raise ValueError("source evidence must be outside the source root")
    output.mkdir(parents=True)
    OUTPUT = output
    previous_pycache_prefix = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
    author = importlib.import_module("author_linux_kstrtoull_v1")
    ref = importlib.import_module("linux_kstrtoull_v1_reference")
    cases = importlib.import_module("linux_kstrtoull_v1_cases")
    vm = importlib.import_module("linux_kstrtoull_v1_text")
    paths = author.source_paths()
    before = snapshot(paths)
    SOURCE = (ROOT / author.SOURCE).read_text(encoding="ascii")
    PROGRAM = vm.parse(SOURCE)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    streams = {}
    for name, rows in (
            ("corpus", CORPUS_OBSERVATIONS), ("goldens", GOLDEN_OBSERVATIONS),
            ("properties", PROPERTY_OBSERVATIONS), ("mutants", MUTANT_OBSERVATIONS),
            ("parser-refusals", PARSER_OBSERVATIONS)):
        path = output / (name + ".jsonl")
        with path.open("w", encoding="ascii", newline="\n") as destination:
            for row in rows:
                destination.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        streams[name] = {"path": str(path), "rows": len(rows), **identity(path.read_bytes())}
    after = snapshot(paths)
    report = {
        "schema": "heptakernel.linux-kstrtoull-v1-source-controls.v1",
        "status": "PASS" if result.wasSuccessful() and before == after else "FAIL",
        "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "source_inputs_before": before, "source_inputs_after": after,
        "source_inputs_unchanged": before == after,
        "source_read_scope": "Declared snapshots include documentary inputs; actual functional reads require the external audit record.",
        "counts": dict(vm.COUNTERS), "observation_streams": streams,
        "old_pycache_prefix": previous_pycache_prefix, "pycache_prefix": sys.pycache_prefix,
        "stage": "source interpreter and independent integer model only",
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
