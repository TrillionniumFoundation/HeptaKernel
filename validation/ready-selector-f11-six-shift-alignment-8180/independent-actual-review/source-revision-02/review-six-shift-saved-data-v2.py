#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""New independent saved-data review of the fixed f11 six-shift/alignment result.
No input source, author method, flags solver, decoder or target is executed.
Only immutable saved expressions/rows/receipts are compared; no HIA or CPU engine.
"""
import argparse
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import sys
import time
import traceback

BASE = Path("/tmp/heptakernel-8180-f11-six-shift-peer-l-01")
OUT = BASE / "data-02"
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_RESULT = 2 * 1024 * 1024
STATUS = "COMPLETE_SAVED_F11_SIX_SHIFT_ALIGNMENT_RELATIONS_VERIFIED"
PINS = json.loads(r'''{
  "baseline": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/baseline.data",
    "bytes": 65405,
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d",
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1"
  },
  "disassembly": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/disassembly.data",
    "bytes": 656037,
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4",
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/source.data",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "stack": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/stack.data",
    "bytes": 108866,
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160",
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/decoder.data",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/decoder_source.data",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/decoder_execution.data",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/decoder_stdout.data",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "decoder_stderr": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/decoder_stderr.data",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder_launch": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/decoder_launch.data",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/checker.data",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e"
  },
  "proof_observer": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/proof_observer.data",
    "bytes": 20603,
    "sha256": "ccf95ac925b5b5eb41e90e042e17a2babce59970350ab3747780a478e91157eb",
    "git_blob": "f87aab4b9f74418a9e454ba0918089e3ce235335"
  },
  "proof": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/proof.data",
    "bytes": 3625689,
    "sha256": "9d42000d22bed4373a7e809fa532bb8c16dee02e5c9374f7b453b7c6395b9a6b",
    "git_blob": "f6cceff6c0b0b3e297f76bd9ae3822159711224e"
  },
  "proof_execution": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/proof_execution.data",
    "bytes": 27552,
    "sha256": "cfcf47e4f4df16359520c551a57566af07ed0ffc6a1c590f0566b6e8f6669937",
    "git_blob": "080627bf5be6805b490a1a72c47d03c50933f48d"
  },
  "proof_recipe": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/proof_recipe.data",
    "bytes": 6439,
    "sha256": "1d9475297b6455c4c36de34326aca468fafb9586bcf5c292bc9553b0c6a3d4c3",
    "git_blob": "bdb01835a3820caac8ae4884da12adb243fbac22"
  },
  "proof_stdout": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/proof_stdout.data",
    "bytes": 486,
    "sha256": "eaef0aacdf9eb59811c125846fd573dd969672ebcff8b2d2e564db94b9f9c055",
    "git_blob": "f3085ed854160672a846a996422d63615ab6eb55"
  },
  "proof_stderr": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/proof_stderr.data",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "paper": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/paper.data",
    "bytes": 5800,
    "sha256": "82ad9e54f0a0bae4dc3238ecc56651f384ae1979fe3d5f1282baa7393fe961be",
    "git_blob": "381b1f768ada8385f34c94ab25eb6d4112c42a9c"
  },
  "author_source": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_source.data",
    "bytes": 30647,
    "sha256": "f8b342b2ca0215831031f3cdcaa701d2679b3b8ab4bf92c8c439cf63642e82b7",
    "git_blob": "952283572dd39a9e8de41e77e3bf30293f842392"
  },
  "author_recipe": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_recipe.data",
    "bytes": 8588,
    "sha256": "62bc4900db8ea931848bb5190a1c65937c0d0066e2f3e78122d6e04775d2c71c",
    "git_blob": "4d2833b189393af682be21472ac92feb7e19b379"
  },
  "author_report": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_report.data",
    "bytes": 156900,
    "sha256": "b4032e0a5d747b21825d636dd8ec4f6ce840de3787f87f5a92b7fd6450c3f22d",
    "git_blob": "2b5f2ab51a68f5eac4239deb4aab90c659a733b3"
  },
  "author_original": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_original.data",
    "bytes": 219130,
    "sha256": "aac9f47534249f7a0a4f6dc57f90d23e9f53a56e2f19971c31861034211a64b5",
    "git_blob": "ec550b5a4eb6a078d66971d719db53026749c75e"
  },
  "author_READY": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_READY.data",
    "bytes": 3727,
    "sha256": "478aedf31a05c01756db68cdd10f7023e7855895005165d9cf3264d6fd1f096f",
    "git_blob": "eb9d5630b1976c7cdbc0a0c8a7c5c545cf46d84a"
  },
  "author_source_peer": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_source_peer.data",
    "bytes": 15052,
    "sha256": "5f2255eaa4149523173cb8618f07a9f580409bf52e73837a826ae6d8eee20954",
    "git_blob": "f59704057a70de4e64db3e0826d3ae95c63347cd"
  },
  "author_README": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_README.data",
    "bytes": 1653,
    "sha256": "d5b71b57716b71b13a780796804a432fd25ed7d2f627ecae1d2cc244526dbe23",
    "git_blob": "03dedd64c3b93970b7af8530824e0202a15ce254"
  },
  "author_stdout": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_stdout.data",
    "bytes": 797,
    "sha256": "13da2c76a73ebbb6c01281819acb8dd31337520966b04a9a641949110edc6891",
    "git_blob": "42a911d907b6c4cca40ad7ca0f1cbfd347104d1a"
  },
  "author_stderr": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_stderr.data",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "author_capture": {
    "path": "/tmp/heptakernel-8180-f11-six-shift-peer-l-01/inputs/author_capture.data",
    "bytes": 2572,
    "sha256": "767e26fe3efcdbe1dee5f39491cf8ecdc64884eaf334b138fa8bf2059b634486",
    "git_blob": "f57790a5466848b264b47ca0cac5e926495d6263"
  }
}''')
PHASES = []
DEADLINE = 0

class Refusal(Exception):
    pass

def need(ok, why):
    if not ok:
        raise Refusal(why)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def trio(row):
    need(type(row) is dict and type(row.get("bytes")) is int and row["bytes"] >= 0, "whole identity size")
    need(type(row.get("sha256")) is str and re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
         and type(row.get("git_blob")) is str and re.fullmatch(r"[0-9a-f]{40}", row["git_blob"]), "whole identity hashes")
    return {k: row[k] for k in ("bytes", "sha256", "git_blob")}

def tick():
    if DEADLINE:
        need(time.monotonic() < DEADLINE, "cooperative saved-data work deadline")

def stamp(s):
    return {k: str(getattr(s, k)) for k in
            ("st_dev", "st_ino", "st_mode", "st_size", "st_nlink", "st_mtime_ns", "st_ctime_ns")}

def parents(path):
    need(path.is_absolute() and str(path) == os.path.normpath(str(path)), "normalized absolute path")
    for p in reversed((path,) + tuple(path.parents)):
        need(not stat.S_ISLNK(p.lstat().st_mode), "no symbolic links in fixed data path")

def read_file(path, pin=None, check_deadline=True):
    if check_deadline:
        tick()
    path = Path(path)
    parents(path)
    prior = path.lstat()
    need(stat.S_ISREG(prior.st_mode) and prior.st_nlink == 1
         and stat.S_IMODE(prior.st_mode) == 0o600 and 0 <= prior.st_size <= MAX_FILE,
         "bounded private ordinary data file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        need(stamp(os.fstat(fd)) == stamp(prior), "opened exact fixed data file")
        chunks = []
        total = 0
        while True:
            block = os.read(fd, min(65536, prior.st_size + 1 - total))
            if not block:
                break
            chunks.append(block)
            total += len(block)
            need(total <= prior.st_size, "whole read bounded by fixed size")
        raw = b"".join(chunks)
        need(stamp(os.fstat(fd)) == stamp(prior), "stable opened file")
    finally:
        os.close(fd)
    need(stamp(path.lstat()) == stamp(prior) and len(raw) == prior.st_size, "stable whole file and EOF")
    info = {"path": str(path), **identity(raw), "stat": stamp(prior)}
    if pin is not None:
        need(trio(info) == trio(pin), "complete fixed identity: " + str(path))
    return raw, info

def no_duplicates(items):
    result = {}
    for k, v in items:
        need(k not in result, "duplicate JSON key")
        result[k] = v
    return result

def integer(token):
    need(len(token) <= 256, "bounded integer spelling")
    return int(token)

def parse(raw, metadata=False):
    need(type(raw) is bytes and len(raw) <= MAX_FILE, "bounded whole JSON")
    def fractional(token):
        need(metadata and len(token) <= 128, "fractional numeric token is metadata only")
        v = Decimal(token)
        need(v.is_finite(), "finite exact decimal metadata")
        return v
    def nonfinite(token):
        raise Refusal("nonfinite JSON token " + token)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates,
                       parse_int=integer, parse_float=fractional, parse_constant=nonfinite)
    pending = [(value, 0)]
    count = 0
    while pending:
        v, depth = pending.pop()
        count += 1
        need(depth <= 96 and count <= 800000, "bounded JSON tree")
        if type(v) is dict:
            pending.extend((x, depth + 1) for x in v.values())
        elif type(v) is list:
            pending.extend((x, depth + 1) for x in v)
    return value

def safe_metadata(value):
    if isinstance(value, Decimal):
        return {"exact_metadata_decimal": str(value)}
    if type(value) is dict:
        return {k: safe_metadata(v) for k, v in value.items()}
    if type(value) is list:
        return [safe_metadata(v) for v in value]
    return value

def encode(value):
    raw = (json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, indent=2) + "\n").encode("ascii")
    need(len(raw) <= MAX_RESULT, "bounded complete new report")
    return raw

def data_identity(value):
    return identity((json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii"))

def one(rows, predicate, why):
    selected = [r for r in rows if predicate(r)]
    need(len(selected) == 1, why)
    return selected[0]

def scalar_constant(n):
    need(type(n) is int and 0 <= n < (1 << 64), "u64 literal")
    return {"k": "const", "v": str(n), "b": n.bit_length()}

def variable(name):
    return {"k": "var", "name": name, "b": 64}

def expression(kind, *args, bits=1):
    return {"k": kind, "a": list(args), "b": bits}

def frame_cell(offset):
    return {"k": "ptr", "region": "frame", "offset": offset}

def positive_atoms(conditions):
    need(type(conditions) is list, "condition array")
    pending = list(conditions)
    output = []
    visited = 0
    while pending:
        v = pending.pop()
        visited += 1
        need(visited <= 4096 and type(v) is dict, "bounded saved positive condition")
        if v.get("k") == "bool_and":
            need(set(v) == {"k", "a", "b"} and v["b"] == 1 and type(v["a"]) is list and len(v["a"]) == 2,
                 "only positive binary conjunction may be flattened")
            pending.extend(v["a"])
        else:
            output.append(v)
    return output

def substitute_saved(value, bindings, budget, depth=0):
    """Replace only saved variable leaves. No operation is evaluated or simplified."""
    budget[0] += 1
    need(depth <= 80 and budget[0] <= 100000, "bounded structural phi substitution")
    if type(value) is list:
        return [substitute_saved(v, bindings, budget, depth + 1) for v in value]
    if type(value) is not dict:
        return value
    if value.get("k") == "var" and value.get("name") in bindings:
        need(set(value) == {"k", "name", "b"} and value["b"] == 64, "typed saved variable leaf")
        return bindings[value["name"]]
    return {k: substitute_saved(v, bindings, budget, depth + 1) for k, v in value.items()}

def terminal(record, chunk):
    t = record["original_terminal"]
    need(t["chunk_id"] == chunk and type(t["exit_code"]) is int and t["exit_code"] == 0
         and t["output"] == "" and "session_id" not in t, "exact successful original terminal")
    need(record["original_initial"] == t and record["session"] is None, "same synchronous original initial/final")
    return t

def same_terminal_with_decimal_string(saved, actual):
    need(set(saved) == set(actual), "complete original terminal fields")
    for k in actual:
        if k == "wall_time_seconds":
            need(type(saved[k]) is str and len(saved[k]) <= 128, "original author's decimal metadata string")
            a, b = Decimal(saved[k]), Decimal(str(actual[k]))
            need(a.is_finite() and b.is_finite() and a == b, "same exact decimal timing metadata")
        else:
            need(saved[k] == actual[k], "complete original terminal field " + k)

def original_receipts(rows, expected):
    need(type(rows) is list and len(rows) == len(expected), "all original whole receipts")
    table = {}
    for row in rows:
        path = row["path"]
        need(path not in table and path in expected, "unique expected original path")
        need(trio(row) == trio(expected[path]), "original complete identity")
        st = row["stat"]
        need(set(st) == {"st_dev", "st_ino", "st_mode", "st_size", "st_nlink", "st_mtime_ns", "st_ctime_ns"}
             and all(type(v) is str and re.fullmatch(r"[0-9]+", v) for v in st.values()), "exact original stat strings")
        need(st["st_mode"] == str(stat.S_IFREG | 0o600) and st["st_nlink"] == "1"
             and st["st_size"] == str(row["bytes"]), "private regular original receipt")
        table[path] = row
    need(set(table) == set(expected), "no omitted original receipt")
    return table

def write_new(path, raw):
    need(len(raw) <= MAX_RESULT, "bounded new artifact")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        at = 0
        while at < len(raw):
            n = os.write(fd, raw[at:])
            need(n > 0, "write progress")
            at += n
        os.fsync(fd)
    finally:
        os.close(fd)
    back, _ = read_file(path, identity(raw), False)
    need(back == raw, "whole output readback")
    return identity(raw)

def custody(raw, report, proof, decoder):
    old = parse(raw["author_recipe"], True)
    original = parse(raw["author_original"], True)
    ready = parse(raw["author_READY"], True)
    peer = parse(raw["author_source_peer"], True)
    capture = parse(raw["author_capture"], True)
    need(original["schema"] == "heptakernel.f11-six-shift-original-execution.v1"
         and original["status"] == "UNIQUE_FIRST_SAVED_DATA_JOIN_EXIT_ZERO", "original author schema")
    t = terminal(original, "d02776")
    need(original["unique_new_join_invocations"] == 1 and original["old_author_decoder_target_calls"] == 0,
         "one original saved join, zero prior producer calls")
    need(original["invocation"] == old["invocation"] and trio(original["method"]) == trio(PINS["author_source"])
         and trio(old["method"]) == trio(PINS["author_source"])
         and trio(original["recipe"]) == trio(PINS["author_recipe"]), "entire frozen original source/recipe/command")
    need(original["failure_marker_absent_after_terminal"] is True
         and original["output_names"] == ["shift-alignment-join.json"]
         and original["complete_twenty_postreads_equal"] is True, "original output completion, not prefix success")
    for role in ("stdout", "stderr"):
        item = original[role]
        need(item["complete_text"].encode("utf-8") == raw["author_" + role]
             and trio(item) == trio(PINS["author_" + role]), "full original author stream")
    need(raw["author_stderr"] == b"" and trio(original["report"]) == trio(PINS["author_report"]), "complete result and empty stderr")
    summary = parse(raw["author_stdout"])
    need(summary["schema"] == "heptakernel.f11-six-shift-and-alignment-terminal.v1"
         and summary["status"] == report["status"]
         and trio(summary["report"]) == trio(PINS["author_report"]), "entire author summary/result")
    for k, v in {"shifts": 6, "variable_exclusions": 3, "constant_exclusions": 3,
                 "alignment_UD2": 19795, "data_refusals": 5, "complete_postreads": 20}.items():
        need(type(summary[k]) is int and summary[k] == v, "original summary exact count " + k)
    need(summary["scope"] == report["scope"], "original whole scope retained")

    need(old["input_count"] == 19 and old["input_bytes"] == 5943843
         and old["input_and_method_bytes"] == 5974490, "fixed original aggregate")
    need(len(old["inputs"]) == 19, "nineteen whole original input pins")
    original_pin_match = re.search(r"^PINS=json\.loads\(r'''([\s\S]*?)'''\)", raw["author_source"].decode("ascii"), re.M)
    need(original_pin_match is not None and parse(original_pin_match.group(1).encode("ascii")) == old["inputs"],
         "entire original source literal pin table equals original recipe")
    expected = {old["method"]["path"]: old["method"]}
    for role, pin in old["inputs"].items():
        here = "proof_observer" if role == "self" else role
        need(here in PINS and trio(pin) == trio(PINS[here]), "whole current and original input identity " + role)
        need(pin["path"] not in expected, "unique original file path")
        expected[pin["path"]] = pin
    need(report["all_nineteen_fixed_inputs"] == {role: trio(pin) for role, pin in old["inputs"].items()},
         "complete nineteen-result input table")
    need(report["complete_twenty_postreads_equal"] is True
         and report["whole_input_and_method_receipts"] == original["whole_input_and_method_receipts"],
         "whole report and original receipt equality")
    original_receipts(report["whole_input_and_method_receipts"], expected)
    need(trio(report["method"]) == trio(PINS["author_source"]), "executed original method identity")

    saved = original["original_saved_capture"]
    ct = saved["original"]
    need(ct["chunk_id"] == "90b108" and type(ct["exit_code"]) is int and ct["exit_code"] == 0,
         "original saved capture terminal")
    captured = parse(ct["output"].encode("utf-8"), True)
    need(captured["schema"] == "heptakernel.f11-six-shift-saved-output-capture.v1"
         and captured["failure_exists"] is False
         and captured["output_names"] == ["shift-alignment-join.json"]
         and captured["new_join_calls_in_this_reader"] == 0, "complete prior saved-output reader")
    need(set(captured["files"]) == {"report", "stdout", "stderr"}, "all saved artifacts")
    for role in ("report", "stdout", "stderr"):
        item = captured["files"][role]
        need(item["complete_text"].encode("utf-8") == raw["author_" + role]
             and trio(item) == trio(PINS["author_" + role]), "full embedded captured artifact " + role)

    leaf_roles = {"README.md": "author_README", "frozen-recipe.json": "author_recipe",
                  "executed-source.py.txt": "author_source", "shift-alignment-join.json": "author_report",
                  "original-execution.json": "author_original", "original.stdout": "author_stdout",
                  "original.stderr": "author_stderr", "root-original-capture.json": "author_capture"}
    need(ready["schema"] == "heptakernel.f11-six-shift-first-actual-ready.v1"
         and ready["status"] == "FIRST_ACTUAL_CAPTURED_INDEPENDENT_RESULT_REVIEW_PENDING"
         and ready["independent_actual_review_pending"] is True, "historical actual READY not retroactively rewritten")
    need(ready["leaf_count"] == len(ready["leaves"]) == 8 and ready["leaf_bytes"] == 420287, "all original packet leaves")
    seen = set()
    for leaf in ready["leaves"]:
        name = Path(leaf["path"]).name
        need(name in leaf_roles and name not in seen and leaf["mode"] == "100644", "unique fixed original leaf")
        need(leaf["path"] == ready["base"] + name and trio(leaf) == trio(PINS[leaf_roles[name]]), "complete published leaf identity")
        seen.add(name)
    need(seen == set(leaf_roles) and sum(x["bytes"] for x in ready["leaves"]) == 420287, "whole original packet bytes")
    need(ready["original_terminal"] == {"chunk_id": "d02776", "exit_code": 0}
         and ready["unique_new_method_calls"] == 1
         and trio(ready["independent_source_peer"]) == trio(PINS["author_source_peer"]), "published original event and source review")
    need(peer["status"] == "COMPLETE_SOURCE_REVIEW_NO_REMAINING_SOURCE_BLOCKER"
         and trio(peer["reviewed"]["source"]) == trio(PINS["author_source"])
         and trio(peer["reviewed"]["recipe"]) == trio(PINS["author_recipe"])
         and peer["original_finding_and_resolution"]["status"] == "CLOSED_IN_NEW_SOURCE_BEFORE_ANY_AUTHOR_INVOCATION"
         and peer["author_execution"]["old_source_calls"] == 0,
         "prior unrun route-index correction preserved as source history")
    need(capture["status"] == "ORIGINAL_EXIT_ZERO_AND_COMPLETE_NEW_RESULT_CAPTURED"
         and capture["original"] == t and trio(capture["report"]) == trio(PINS["author_report"])
         and trio(capture["source"]) == trio(PINS["author_source"])
         and trio(capture["recipe"]) == trio(PINS["author_recipe"])
         and capture["independent_actual_review_pending"] is True, "whole root capture and pending independent status")

    prior = parse(raw["proof_execution"], True)
    prior_recipe = parse(raw["proof_recipe"], True)
    pt = terminal(prior, "95fb61")
    need(prior["schema"] == "heptakernel.ready-f11-pre-atomic-original-execution.v1"
         and prior["unique_new_f11_proof_invocations"] == 1
         and prior["failure_marker_absent_after_terminal"] is True
         and prior["complete_postreads_equal"] is True
         and prior["invocation"] == prior_recipe["invocation"], "prior actual proof and exact invocation")
    for name, role in (("checker", "checker"), ("observer", "proof_observer"), ("recipe", "proof_recipe"), ("report", "proof")):
        need(trio(prior[name]) == trio(PINS[role]), "prior complete identity " + role)
    for role in ("stdout", "stderr"):
        need(prior[role]["text"].encode("utf-8") == raw["proof_" + role]
             and trio(prior[role]) == trio(PINS["proof_" + role]), "prior whole standard stream")
    need(raw["proof_stderr"] == b"", "prior empty proof stderr")
    ps = parse(raw["proof_stdout"])
    need(ps["status"] == proof["status"] == "CONDITIONAL_FIXED_F11_PRE_ATOMIC_REFINEMENT_PASS"
         and trio(ps["output"]) == trio(PINS["proof"])
         and ps["full_instructions"] == 334 and ps["CFG_edges"] == 316
         and ps["atomic_transferred"] is False and ps["complete_postreads_equal"] is True,
         "prior complete proof summary")
    thirteen = {**prior_recipe["fixed_inputs"], "self": prior_recipe["observer"]}
    receipts = prior["complete_input_and_self_receipts"]
    need(len(thirteen) == 13 and set(thirteen) == set(receipts) == set(proof["observer"]["inputs"]),
         "all thirteen original proof input receipts")
    for role, pin in thirteen.items():
        here = "proof_observer" if role == "self" else role
        need(trio(pin) == trio(PINS[here]) == trio(receipts[role])
             and receipts[role] == proof["observer"]["inputs"][role]
             and receipts[role]["complete_postread_equal"] is True, "whole proof receipt " + role)
    need(report["original"]["thirteen_original_whole_inputs_joined"] is True
         and report["original"]["author_invocations_in_this_join"] == 0, "author joined prior proof without replay")
    same_terminal_with_decimal_string(report["original"]["original_terminal"], pt)

    dx = parse(raw["decoder_execution"], True)
    need(dx["original_terminal"]["chunk_id"] == "2198e4" and dx["original_terminal"]["exit_code"] == 0
         and dx["successful_original_exit"] is True and dx["failure_marker_absent_after_terminal"] is True
         and dx["new_decoder_invocations"] == 1, "original decoder completed once")
    need(trio(dx["source"]) == trio(PINS["decoder_source"]) and trio(dx["report"]) == trio(PINS["decoder"])
         and dx["frozen_launch_git_blob"] == PINS["decoder_launch"]["git_blob"], "complete original decoder binding")
    launch = parse(raw["decoder_launch"], True)
    need(dx["launch"]["cmd"] == launch["command"], "complete prior decoder launch")
    for role in ("stdout", "stderr"):
        need(dx[role]["text"].encode("utf-8") == raw["decoder_" + role]
             and trio(dx[role]) == trio(PINS["decoder_" + role]), "whole decoder stream")
    ds = parse(raw["decoder_stdout"])
    need(raw["decoder_stderr"] == b"" and ds["status"] == decoder["status"]
         and trio(ds["report"]) == trio(PINS["decoder"]) and ds["postreads_equal"] is True,
         "whole prior decoder summary")
    return {"author_terminal": safe_metadata(t), "prior_proof_terminal": safe_metadata(pt),
            "prior_decoder_terminal": safe_metadata(dx["original_terminal"]),
            "original_receipts_checked": 20, "prior_proof_receipts_checked": 13,
            "published_leaves_checked": 8, "published_leaf_bytes": 420287,
            "complete_original_streams_and_capture_bound": True,
            "historical_pending_and_unrun_source_statuses_preserved": True,
            "old_methods_called": 0}

def source_and_raw(raw, report, proof, decoder):
    source = raw["source"]
    need(source.count(b"\nfn f11(") == 1 and source.find(b"fn f11(") == 22640, "one fixed whole f11 function")
    end = source.index(b"\nend\n", 22640) + 5
    function = source[22640:end]
    fid = identity(function)
    need(fid == {"bytes": 2657, "sha256": "e8cb5fddaf3fdf816d36e7bcbd86e8aba6b782443b133f4fb1d54e193309a808",
                 "git_blob": "8bba145527f2972924150e4f396132d20e67c4b9"}
         and fid == trio(report["function"]) == trio(proof["observer"]["complete_source_function_identity"]),
         "whole function, not a count envelope")
    need(type(report["source_SSA_slots"]) is int and report["source_SSA_slots"] == 70,
         "original source_SSA_slots is integer 70")
    declared, raw_ops, raw_shifts = [], {}, []
    current = None
    for line in function.decode("ascii").splitlines():
        match = re.fullmatch(r"block ([A-Za-z0-9_]+)\((.*)\)", line)
        if match:
            current = match.group(1)
            for parameter in match.group(2).split(",") if match.group(2) else []:
                need(re.fullmatch(r"[A-Za-z0-9_]+:(u64|bool)", parameter), "complete typed block declaration")
                declared.append(parameter.split(":")[0])
            continue
        match = re.fullmatch(r"  ([A-Za-z0-9_]+):(u64|bool) = ([A-Za-z0-9_.]+)\(([^)]*)\)(?: (.*))?", line)
        if match:
            name, typ, op, args, attrs = match.groups()
            declared.append(name)
            raw_ops[(current, name)] = {"raw": line, "type": typ, "op": op, "args": args.split(",") if args else [], "attributes": attrs}
            if op in ("int.shl.checked", "int.shr.checked"):
                raw_shifts.append((current, name))
    need(len(declared) == len(set(declared)) == 70 and len(raw_shifts) == 6, "whole declaration order and six source shifts")
    slots = {name: -32 - 16 * at for at, name in enumerate(declared)}
    blocks = {b["name"]: b for b in proof["blocks"]}
    need(set(blocks) == {"start", "decode", "compensate", "invalid"}, "four selected source blocks")
    for block in blocks.values():
        for op in block["source_operations"]:
            source_op = raw_ops[(block["name"], op["name"])]
            need(all(op[k] == source_op[k] for k in ("raw", "type", "op", "args", "attributes")),
                 "complete saved source operation")
    need(raw_ops[("decode", "upper")]["args"] == ["bits", "n"], "upper count is n, not n-1")
    for block, name in (("decode", "shift"), ("compensate", "sh")):
        op = raw_ops[(block, name)]
        need(op["op"] == "const" and op["args"] == [] and parse(op["attributes"].encode("ascii")) == {"value": 32},
             "exact source literal 32")

    match = re.search(r"const PRECONDITIONS=(\[[\s\S]*?\n\]);", raw["checker"].decode("ascii"))
    need(match is not None, "whole original preconditions literal")
    premises = parse(match.group(1).encode("ascii"))
    need(type(premises) is list and len(premises) == 11
         and premises == proof["preconditions"] == report["unchanged_eleven_preproof_preconditions"],
         "all eleven strong original sufficient premises retained verbatim")
    need(proof["complete_activation_memory"]["covered_span"] == [-1712, 16]
         and proof["no_source_or_machine_CALL"] is True
         and proof["all_source_traps_unreachable_claimed"] is False
         and proof["atomic_memory_or_fence_effects_qualified"] is False,
         "original prefix scope remains conditional and pre-atomic")

    obj = raw["object"]
    need(len(obj) == 73120 and obj[:6] == b"\x7fELF\x02\x01", "fixed object is only data")
    text = obj[64:64 + 72470]
    need(identity(text) == trio(decoder["text_section"]) == trio(proof["observer"]["text_identity"]),
         "whole fixed text bytes")
    need(identity(text[18083:20002]) == trio(decoder["interval"]["identity"])
         == trio(proof["observer"]["complete_function_identity"]), "whole fixed f11 machine interval")
    index, cursor = {}, 18083
    for row in decoder["instructions"]:
        at, size = row["text_offset"], row["size"]
        need(type(at) is int and type(size) is int and at == cursor and at not in index
             and 1 <= size <= 15 and row["next_offset"] == at + size, "complete disjoint raw partition")
        need(type(row["raw_hex"]) is str and bytes.fromhex(row["raw_hex"]) == text[at:at + size],
             "every saved raw instruction equals immutable object bytes")
        index[at] = row
        cursor += size
    need(cursor == 20002 and len(index) == decoder["instruction_count"] == 334, "all raw rows accounted")
    return blocks, slots, raw_ops, index, premises, {"whole_function": fid, "SSA_slots": 70,
        "fixed_raw_rows": 334, "fixed_raw_bytes": 1919, "whole_text_identity": identity(text),
        "independent_general_ISA_decoder_calls": 0}

SHIFT_TABLE = (
    ("decode", "g", "shift", 18934, 18938, 18940, 18942, 32, 32),
    ("decode", "upper", "n", 18990, 18994, 18996, 18998, 1, 32),
    ("decode", "depbit", "dep", 19056, 19060, 19062, 19064, 0, 31),
    ("decode", "selbit", "sel", 19088, 19092, 19094, 19096, 0, 31),
    ("compensate", "afterhigh", "sh", 19685, 19689, 19691, 19693, 32, 32),
    ("compensate", "rollbackhigh", "sh", 19717, 19721, 19723, 19725, 32, 32),
)
ALL_FLAGS = ["CF", "PF", "AF", "ZF", "SF", "OF"]

def trace_rows(path, index):
    trace = path["trace"]
    need(type(trace) is list and 0 < len(trace) <= 334, "finite original local trace")
    rows = {}
    for step in trace:
        at = step["offset"]
        need(type(at) is int and at in index and at not in rows and step["end"] == index[at]["next_offset"],
             "each complete trace row bound to fixed raw interval")
        decoded = index[at]["mnemonic"]
        allowed = ("jcc" if decoded in ("jb", "je", "jne", "jbe", "jae", "ja") else
                   "setcc" if decoded in ("setb", "sete", "setne", "setbe", "seta", "setae") else decoded)
        if decoded in ("movabs", "movzbl"):
            row = index[at]
            encoded = bytes.fromhex(row["raw_hex"])
            if decoded == "movabs":
                need(row["size"] == len(encoded) == 10 and encoded[:2] == b"\x48\xb8",
                     "only fixed MOVABS RAX, imm64 label alias")
                value = int.from_bytes(encoded[2:], "little")
                expected_operands = [
                    {"access": "write", "bit_offset": 0, "kind": "register", "name": "rax",
                     "parent": "rax", "width": 64, "write_preserves_parent_bits": None,
                     "write_zeroes_parent_bits": None},
                    {"access": "read", "effective_value": value, "encoded_width": 64,
                     "interpretation": "bit_pattern", "kind": "immediate", "operation_width": 64,
                     "raw_hex": encoded[2:].hex(), "signed_value": int.from_bytes(encoded[2:], "little", signed=True),
                     "unsigned_value": value},
                ]
                allowed, width = "mov", 64
            else:
                need(row["size"] == 3 and encoded == b"\x0f\xb6\xc0",
                     "only fixed MOVZBL EAX, AL label alias")
                expected_operands = [
                    {"access": "write", "bit_offset": 0, "kind": "register", "name": "eax",
                     "parent": "rax", "width": 32, "write_preserves_parent_bits": None,
                     "write_zeroes_parent_bits": [32, 64]},
                    {"access": "read", "bit_offset": 0, "kind": "register", "name": "al",
                     "parent": "rax", "width": 8, "write_preserves_parent_bits": None,
                     "write_zeroes_parent_bits": None},
                ]
                allowed, width = "movzx", 32
            need(row["operands"] == expected_operands
                 and step["memory_reads"] == step["memory_writes"] == step["flags_read"] == [],
                 "complete fixed alias operands and no memory or flag reads")
            writes = step["register_writes"]
            need(type(writes) is list and len(writes) == 1
                 and set(writes[0]) == {"register", "operand_width", "value"}
                 and writes[0]["register"] == "rax" and writes[0]["operand_width"] == width,
                 "fixed alias saved parent-register write structure")
        need(step["op"] == allowed, "original trace operation class matches saved raw row")
        rows[at] = step
    return rows

def six_shift_relations(report, proof, blocks, slots, raw_ops, index, paper):
    joins = report["six_local_guard_joins"]
    need(type(joins) is list and len(joins) == len(paper["six_checked_shifts"]) == 6, "six complete reported guard joins")
    checked, all_observations, normal_assignments = [], 0, 0
    for spec, join, written in zip(SHIFT_TABLE, joins, paper["six_checked_shifts"]):
        tick()
        block, name, count, cmp_at, branch_at, trap_at, shift_at, low, high = spec
        op = "shr" if name in ("g", "upper") else "shl"
        need((join["block"], join["result"], join["CMP"], join["JB"], join["UD2"], join["shift"])
             == (block, name, cmp_at, branch_at, trap_at, shift_at), "exact six-site mapping")
        need(join["range"] == written["range"] == [low, high]
             and written["block"] == block and written["result"] == name
             and 0 <= low <= high < 64, "exact stated integer range")
        need(join["count_cell"] == slots[count] and join["result_cell"] == slots[name], "source-derived complete qword slots")
        source_op = one(blocks[block]["source_operations"], lambda x: x["name"] == name, "unique original checked-shift source operation")
        need(join["source_operation"] == source_op
             and source_op["op"] == "int." + op + ".checked"
             and source_op["args"][1] == count and source_op["type"] == "u64"
             and raw_ops[(block, name)]["raw"] == source_op["raw"], "whole original source operation and full count")
        count_value = scalar_constant(32) if count in ("shift", "sh") else variable("f11." + block + "." + count)
        cf = scalar_constant(1) if count in ("shift", "sh") else expression("lt", count_value, scalar_constant(64))
        need(join["full_RCX"] == count_value, "full count expression, no u8 masking")
        expected = [
            (cmp_at - 7, "mov", "488b8d" + slots[count].to_bytes(4, "little", signed=True).hex()),
            (cmp_at, "cmp", "4883f940"),
            (branch_at, "jb", "7202"),
            (trap_at, "ud2", "0f0b"),
            (shift_at, op, "48d3e8" if op == "shr" else "48d3e0"),
            (shift_at + 3, "mov", "488985" + slots[name].to_bytes(4, "little", signed=True).hex()),
        ]
        expected_rows = []
        for at, mnemonic, raw_hex in expected:
            row = index[at]
            need(row["raw_hex"] == raw_hex and row["mnemonic"] == mnemonic and row["size"] == len(raw_hex) // 2,
                 "exact fixed byte pattern for count/guard/trap/shift/result")
            expected_rows.append(row)
        need(join["complete_raw_rows"] == expected_rows, "all six complete raw records retained")
        load, cmp_row, jump, trap, shift, store = expected_rows
        need(load["operands"][0]["name"] == "rcx" and load["operands"][0]["width"] == 64
             and load["operands"][0]["access"] == "write"
             and load["operands"][1]["base"] == "rbp" and load["operands"][1]["index"] is None
             and load["operands"][1]["displacement"] == slots[count] and load["operands"][1]["width"] == 64,
             "actual RCX load reads the complete source count qword")
        immediate = cmp_row["operands"][1]
        need(cmp_row["operands"][0]["name"] == "rcx" and cmp_row["operands"][0]["width"] == 64
             and immediate["encoded_width"] == 8 and immediate["operation_width"] == 64
             and immediate["effective_value"] == immediate["signed_value"] == immediate["unsigned_value"] == 64
             and immediate["raw_hex"] == "40" and cmp_row["flags"]["defined"] == ALL_FLAGS,
             "fixed full-width CMP immediate64")
        need(jump["flags"]["read"] == ["CF"] and jump["condition"] == {"flags_read": ["CF"], "predicate": "CF == 1"}
             and jump["control"]["target"] == shift_at and jump["control"]["fallthrough"] == trap_at,
             "both exact JB outcomes and fresh-CF consumer class")
        need(trap["control"]["kind"] == "trap" and trap["control"]["trap"] == "#UD"
             and shift["operands"][0]["name"] == "rax" and shift["operands"][0]["width"] == 64
             and shift["operands"][1]["name"] == "cl" and shift["operands"][1]["parent"] == "rcx"
             and shift["operands"][1]["width"] == 8,
             "architectural UD2 boundary and exact downstream CL use")
        need(shift["flags"]["conditional"]["count_zero"]["preserved"] == ALL_FLAGS,
             "zero-count flags behavior is not erased by this review")
        need(store["operands"][0]["base"] == "rbp" and store["operands"][0]["displacement"] == slots[name]
             and store["operands"][0]["width"] == 64 and store["operands"][0]["access"] == "write"
             and store["operands"][1]["name"] == "rax" and store["operands"][1]["width"] == 64,
             "whole result qword destination")

        b = blocks[block]
        sp_at, mp_at = join["source_path"], join["machine_path"]
        need(type(sp_at) is int and type(mp_at) is int
             and 0 <= sp_at < len(b["source_paths"]) and 0 <= mp_at < len(b["machine_paths"]),
             "bounded exact saved trap-path indices")
        source_trap, machine_trap = b["source_paths"][sp_at], b["machine_paths"][mp_at]
        match = one(b["all_matches"], lambda x: x["source_path"] == sp_at and x["machine_path"] == mp_at,
                    "one whole original source-machine trap match")
        need(match["kind"] == source_trap["kind"] == machine_trap["kind"] == "trap"
             and source_trap["source_shift"] == name
             and match["all_assignment_values_equal"] is True
             and match["all_edge_arguments_return_or_atomic_arguments_equal"] is True
             and match["condition"] == source_trap["condition"] == machine_trap["condition"]
             == join["local_trap_condition"]
             and source_trap["assigned"] == machine_trap["assigned"]
             and machine_trap["trace"][-1]["offset"] == trap_at,
             "whole local trap correspondence and all pre-trap assignments")
        source_values = [a for p in b["source_paths"] for a in p["assigned"] if a["name"] == name]
        need(source_values and all(x == source_values[0] for x in source_values)
             and source_values[0]["offset"] == slots[name], "unique saved source result across local paths")
        source_result = source_values[0]
        observations, store_bindings = [], []
        for path_at, path in enumerate(b["machine_paths"]):
            tr = trace_rows(path, index)
            if cmp_at not in tr:
                continue
            need(cmp_at - 7 in tr and branch_at in tr, "complete count load and branch in every observed guard path")
            a, c, j = tr[cmp_at - 7], tr[cmp_at], tr[branch_at]
            need(a["memory_reads"] == [{"address": frame_cell(slots[count]), "value": count_value, "width": 64}]
                 and a["register_writes"] == [{"register": "rcx", "operand_width": 64, "value": count_value}]
                 and a["memory_writes"] == [], "saved whole RCX value came from its complete frame qword")
            need(c["flags_source"] == cmp_at and c["flags_written"]["CF"] == cf
                 and c["register_writes"] == [] and c["memory_writes"] == []
                 and j["flags_read"] == [{"flag": "CF", "writer": cmp_at, "value": cf}],
                 "fresh complete CF writer and immediate saved branch read")
            reached = shift_at in tr
            if reached:
                need(shift_at + 3 in tr and trap_at not in tr, "normal shift branch, complete result store, no UD2")
                shift_step, store_step = tr[shift_at], tr[shift_at + 3]
                lemma = shift_step["checked_count_lemma"]
                need(lemma["full_count"] == count_value and lemma["guard"] == cf
                     and lemma["rule"] == "For unsigned c<64, (low8(c)&63)=c.",
                     "original full-count lemma, not an assumed masked count")
                need(shift_step["flags_forget"]["CF"] is True and shift_step["flags_forget"]["ZF"] is True,
                     "original shift flag over-approximation remains explicit")
                value = source_result["value"]
                need(shift_step["register_writes"] == [{"register": "rax", "operand_width": 64, "value": value}]
                     and store_step["memory_writes"] == [{"address": frame_cell(slots[name]), "width": 64, "value": value}],
                     "actual saved full RAX result and entire qword store equal saved source result")
                assigned = one(path["assigned"], lambda x: x["name"] == name, "one saved result assignment")
                need(assigned == source_result, "whole machine result assignment and source expression")
                cell_writes = [w for step in path["trace"] for w in step["memory_writes"]
                               if w["address"] == frame_cell(slots[name])]
                need(cell_writes == store_step["memory_writes"], "result qword has exactly the shown saved store")
                normal_assignments += 1
                store_bindings.append({"machine_path": path_at, "whole_saved_assignment": source_result,
                                       "RAX_write": shift_step["register_writes"][0],
                                       "qword_store": store_step["memory_writes"][0],
                                       "checked_count_lemma": lemma})
            else:
                need(path["kind"] == "trap" and path["trace"][-1]["offset"] == trap_at,
                     "unreached shift is the exact preserved UD2 outcome")
            observations.append({"machine_path": path_at, "CF_writer": cmp_at, "CF_consumer": branch_at,
                                 "normal_shift_reached": reached})
        need(observations == join["saved_guard_paths"] and len(observations) > 0,
             "every complete original guard path, not a summary count")
        all_observations += len(observations)
        checked.append({"block": block, "result": name, "source_count_name": count,
                        "count_cell": slots[count], "result_cell": slots[name],
                        "CMP": cmp_at, "JB": branch_at, "UD2": trap_at, "shift": shift_at,
                        "whole_six_raw_records": data_identity(expected_rows),
                        "all_saved_guard_paths": observations, "normal_result_bindings": store_bindings,
                        "saved_trap_condition": source_trap["condition"],
                        "saved_pre_trap_assignments": data_identity(source_trap["assigned"]),
                        "full_RCX": count_value, "entry_range": [low, high]})
    return {"six_complete_sites": checked, "guard_path_observations": all_observations,
            "normal_result_assignment_and_store_joins": normal_assignments,
            "upper_count_is_n_not_n_minus_one": True,
            "raw_instruction_or_source_expression_execution": 0}

def range_exclusions(report, proof, blocks):
    entry = proof["entry_relation"]
    paths = entry["entry_to_terminal_paths"]
    need([x["kind"] for x in paths] == ["ret", "trap", "trap", "trap", "ret", "atomic_boundary"],
         "all six original entry outcomes retained")
    traps = [x for x in paths if x["kind"] == "trap"]
    need({x["machine_trap_offset"] for x in traps} == {18996, 19062, 19094},
         "all three original variable-count entry trap outcomes")
    records = report["three_variable_entry_exclusions"]
    need(type(records) is list and len(records) == 3
         and len({x["UD2"] for x in records}) == 3, "three complete variable exclusions")
    count, depart, chosen = (variable("f11.entry." + x) for x in ("count", "depart", "chosen"))
    facts = [expression("not", expression("eq", count, scalar_constant(0))),
             expression("le", count, scalar_constant(32)),
             expression("lt", depart, count), expression("lt", chosen, count)]
    specs = ((18996, "upper", "n", count, [1, 32]),
             (19062, "depbit", "dep", depart, [0, 31]),
             (19094, "selbit", "sel", chosen, [0, 31]))
    joins = []
    for at, name, local_name, entry_count, bounds in specs:
        p = one(traps, lambda x: x["machine_trap_offset"] == at, "one complete original entry trap")
        r = one(records, lambda x: x["UD2"] == at, "one original variable exclusion record")
        need(p["source_and_machine_equal"] is True and p["exception_handler_effects_outside_model"] is True
             and p["atomic_operations"] == 0 and p["callee_calls"] == 0
             and p["source_block"] == "decode" and p["source_shift"] == name
             and p["route"] == ["start", "decode"], "preserved original conditional source-machine trap")
        last = p["relations"][-1]
        need(last["block"] == "decode"
             and last["parameter_bindings"]["f11.decode.n"] == count
             and last["parameter_bindings"]["f11.decode.dep"] == depart
             and last["parameter_bindings"]["f11.decode.sel"] == chosen,
             "actual complete phi bindings preserve all three entry counts")
        local_count = variable("f11.decode." + local_name)
        need(substitute_saved(local_count, last["parameter_bindings"], [0]) == entry_count,
             "structural variable substitution preserves full u64 count")
        bad_count = expression("not", expression("lt", entry_count, scalar_constant(64)))
        atoms = positive_atoms(p["condition"])
        need(all(x in atoms for x in facts) and bad_count in atoms,
             "all positive original range conjuncts and contradictory exact count>=64 outcome")
        source_path = blocks["decode"]["source_paths"][last["source_path"]]
        machine_path = blocks["decode"]["machine_paths"][last["machine_path"]]
        need(source_path["kind"] == machine_path["kind"] == "trap"
             and source_path["source_shift"] == name and machine_path["trace"][-1]["offset"] == at,
             "entry outcome refers to the original local trap, not a new evaluation")
        need(r["source_shift"] == name and r["route"] == p["route"] and r["entry_count"] == entry_count
             and r["range"] == bounds and r["entry_range_facts"] == facts
             and r["complete_entry_condition"] == p["condition"]
             and r["last_parameter_bindings"] == last["parameter_bindings"]
             and r["unreachable_under_original_premises"] is True,
             "whole original exclusion record equals actual entry evidence")
        need(0 <= bounds[0] <= bounds[1] < 64, "elementary integer interval excludes count>=64")
        justification = ("For a u64 count, count!=0 and count<=32 imply 1<=count<=32<64."
                         if name == "upper" else
                         "For a u64 index, index<count and count<=32 imply 0<=index<=31<64.")
        joins.append({"UD2": at, "source_shift": name, "entry_count": entry_count, "range": bounds,
                      "exact_positive_facts": facts, "excluded_condition": bad_count,
                      "original_complete_condition": data_identity(p["condition"]),
                      "actual_phi_bindings": last["parameter_bindings"],
                      "integer_reason": justification, "exception_delivery_modelled": False})
    constants = entry["constant_excluded_paths"]
    need(constants == report["three_constant_excluded_instances"] and len(constants) == 3
         and [x["route"] for x in constants] == [["start", "decode"],
             ["start", "decode", "compensate"], ["start", "decode", "compensate"]],
         "three complete original literal-false instances and their exact route multiplicities")
    for record in constants:
        need(record["kind"] == "trap" and record["condition"] == [scalar_constant(0)]
             and type(record["reason"]) is str, "literal false remains an exact original record")
    constant_sites = []
    for block, name, count_name, cmp_at, branch_at, trap_at, shift_at, low, high in SHIFT_TABLE:
        if count_name not in ("shift", "sh"):
            continue
        local = one(blocks[block]["source_paths"], lambda x: x.get("source_shift") == name,
                    "one literal-count source trap path")
        need(local["kind"] == "trap" and local["condition"] == [scalar_constant(0)],
             "the original local literal-32 guard failure is false")
        constant_sites.append({"block": block, "result": name, "count": 32, "CMP": cmp_at, "UD2": trap_at,
                               "integer_fact": "32 < 64", "original_local_false_condition": local["condition"]})
    need(len(constant_sites) == 3, "all three distinct literal-count sites")
    return {"variable_entry_exclusions": joins, "three_constant_sites": constant_sites,
            "complete_original_constant_instances": constants,
            "anonymous_constant_instances_not_assigned_invented_per_site_identifiers": True,
            "all_original_trap_paths_remain_in_fixed_input": report["original_trap_paths_preserved_in_input"],
            "entry_values_or_machine_instructions_evaluated": 0}

def alignment_relation(report, proof, blocks, slots, index):
    r = report["separate_alignment"]
    local_address, entry_address = variable("f11.compensate.addr"), variable("f11.entry.slot")
    low_mask = expression("and64", local_address, scalar_constant(7), bits=3)
    local_zero = expression("eq", low_mask, scalar_constant(0))
    entry_zero = expression("eq", expression("and64", entry_address, scalar_constant(7), bits=3), scalar_constant(0))
    need(slots["addr"] == -816 and r["UD2"] == 19795 and r["not_a_source_checked_shift"] is True
         and r["local_mask_equality"] == local_zero and r["entry_mask_equality"] == entry_zero
         and r["full_address"] == entry_address, "separate exact alignment condition and preserved full address")
    rows = [index[x] for x in (19783, 19790, 19793, 19795)]
    need(r["actual_raw_rows"] == rows
         and [x["raw_hex"] for x in rows] == ["488b95d0fcffff", "f6c207", "7402", "0f0b"],
         "all four complete alignment raw records and bytes")
    load, test, branch, trap = rows
    need(load["operands"][0]["name"] == "rdx" and load["operands"][0]["width"] == 64
         and load["operands"][1]["base"] == "rbp" and load["operands"][1]["displacement"] == -816
         and load["operands"][1]["width"] == 64, "complete RDX address qword load")
    need(test["mnemonic"] == "test" and test["encoding"]["rex"] is None
         and test["encoding"]["legacy_prefixes"] == []
         and test["encoding"]["modrm"]["mode"] == 3 and test["encoding"]["modrm"]["reg"] == 0
         and test["encoding"]["modrm"]["rm"] == 2
         and test["operands"][0]["name"] == "dl" and test["operands"][0]["parent"] == "rdx"
         and test["operands"][0]["width"] == 8 and test["operands"][0]["bit_offset"] == 0
         and test["operands"][0]["access"] == "read", "exact low DL encoding, no high-eight ambiguity")
    need(test["operands"][1]["encoded_width"] == test["operands"][1]["operation_width"] == 8
         and test["operands"][1]["effective_value"] == test["operands"][1]["unsigned_value"] == 7
         and test["operands"][1]["raw_hex"] == "07"
         and test["flags"]["constant"] == {"CF": 0, "OF": 0}
         and test["flags"]["undefined"] == ["AF"]
         and branch["mnemonic"] == "je" and branch["flags"]["read"] == ["ZF"]
         and branch["control"]["target"] == 19797 and branch["control"]["fallthrough"] == 19795
         and trap["control"]["kind"] == "trap", "low-byte TEST and both exact fresh-ZF branch outcomes")
    observations, low8_records = [], []
    b = blocks["compensate"]
    for path_at, path in enumerate(b["machine_paths"]):
        tr = trace_rows(path, index)
        if 19790 not in tr:
            continue
        need(19783 in tr and 19793 in tr, "complete saved alignment writer and consumer")
        a, t, j = tr[19783], tr[19790], tr[19793]
        need(a["memory_reads"] == [{"address": frame_cell(-816), "width": 64, "value": local_address}]
             and a["register_writes"] == [{"register": "rdx", "operand_width": 64, "value": local_address}],
             "actual saved full RDX before low-byte TEST")
        lemma = t["low8_alignment_lemma"]
        need(lemma["full_address"] == local_address and lemma["mask"] == scalar_constant(7)
             and lemma["full_width_masked"] == lemma["masked"] == low_mask
             and lemma["low_byte"] == {"k": "low", "a": [local_address], "b": 8, "n": 8},
             "all fields of the exact low8 projection, not just its width label")
        need(t["flags_source"] == 19790 and t["flags_written"]["ZF"] == local_zero
             and t["flags_written"]["CF"] == scalar_constant(0)
             and t["memory_reads"] == t["memory_writes"] == t["register_writes"] == []
             and j["flags_read"] == [{"flag": "ZF", "writer": 19790, "value": local_zero}],
             "TEST reads no memory or GPR destination and supplies the actual branch ZF")
        if path["kind"] == "trap":
            need(path["trace"][-1]["offset"] == 19795 and path["condition"] == [scalar_constant(0)],
                 "original local alignment-failure path remains a saved literal false")
        else:
            need(path["kind"] == "atomic_boundary" and path["trace"][-1]["offset"] == 19811
                 and path["trace"][-1]["atomic_preinstruction_boundary"]["LOCK_instruction_transferred"] is False
                 and path["trace"][-1]["atomic_preinstruction_boundary"]["target_memory_read_or_written"] is False,
                 "normal alignment branch stops before LOCK, without a target memory access")
        observations.append({"machine_path": path_at, "kind": path["kind"], "test": 19790, "branch": 19793, "ZF": local_zero})
        low8_records.append({"machine_path": path_at, "original_low8_projection": lemma})
    need(observations == r["saved_flag_paths"] and len(observations) == 2, "all saved alignment paths and actual fresh writer")
    extra = b["extra_architectural_paths"]
    need(len(extra) == 1 and extra[0]["kind"] == "alignment_trap"
         and extra[0]["offset"] == 19795 and extra[0]["machine_path"] == 2
         and extra[0]["condition"] == [scalar_constant(0)]
         and extra[0]["required_entry_premise"] == local_zero
         and extra[0]["global_entry_discharge_required"] is True,
         "additional architectural trap is distinct from all six source checked-shift traps")
    event = one(proof["entry_relation"]["entry_to_terminal_paths"],
                lambda x: x["kind"] == "atomic_boundary", "one original entry boundary path")
    need(event["offset"] == 19811 and event["route"] == ["start", "decode", "compensate"]
         and event["source_and_machine_equal"] is True and event["entry_address_is_unchanged"] is True
         and event["atomic_operations_transferred"] == 0 and event["target_memory_accessed"] is False
         and event["mapping_or_permission_established"] is False and event["callee_calls"] == 0,
         "unchanged source-entry-to-boundary scope")
    last = event["relations"][-1]
    need(last["block"] == "compensate" and last["parameter_bindings"]["f11.compensate.addr"] == entry_address,
         "actual phi binds complete address to entry slot")
    need(substitute_saved(local_zero, last["parameter_bindings"], [0]) == entry_zero,
         "full-address mask invariant under recorded structural phi substitution")
    atoms = positive_atoms(event["condition"])
    need(entry_zero in atoms
         and expression("not", expression("eq", entry_address, scalar_constant(0))) in atoms
         and expression("lt", entry_address, scalar_constant(1 << 47)) in atoms,
         "positive aligned, nonzero and lower-canonical numerical source guards")
    derived = proof["entry_relation"]["derived_block_invariants"]
    need(len(derived) == 1 and derived[0] == r["original_derived_invariant"]
         and derived[0]["block"] == "compensate" and derived[0]["route"] == event["route"]
         and derived[0]["extra_architectural_paths"] == extra
         and derived[0]["proofs"] == last["entry_invariant_discharge"]
         and len(derived[0]["proofs"]) == 1, "whole saved derived invariant and entry discharge record")
    invariant = derived[0]["proofs"][0]
    d = invariant["derivation"]
    need(invariant["local"] == local_zero and invariant["entry_expression"] == entry_zero
         and d["rule"] == "positive_conjunct" and d["derived"] == entry_zero
         and event["alignment_guard_derived"] == d, "exact original derived positive mask condition")
    route = d["route"]
    need(type(route) is list and 1 <= len(route) <= 80 and all(type(x) is int for x in route)
         and 0 <= route[0] < len(event["condition"]), "first route index selects original condition array")
    node = event["condition"][route[0]]
    need(node == d["condition"], "original root condition selected before bool_and traversal")
    for child in route[1:]:
        need(type(node) is dict and set(node) == {"k", "a", "b"}
             and node["k"] == "bool_and" and node["b"] == 1 and len(node["a"]) == 2
             and child in (0, 1), "remaining route steps traverse positive binary bool_and children only")
        node = node["a"][child]
    need(node == entry_zero, "whole route reaches the exact entry address mask equality")
    span = r["numeric_qword_span"]
    need(span["start_lower"] == 8 and span["start_upper"] == str((1 << 47) - 8)
         and span["last_byte_upper"] == str((1 << 47) - 1)
         and (1 << 47) - 8 + 7 == (1 << 47) - 1 < (1 << 64)
         and r["physical_mapping_access_authority_alias_or_memory_type_proved"] is False,
         "bounded numerical span does not supply a memory access premise")
    return {"alignment_UD2": 19795, "source_checked_shift_trap": False,
            "whole_four_raw_records": data_identity(rows), "all_saved_flag_paths": observations,
            "complete_low8_projection_records": low8_records, "actual_entry_address": entry_address,
            "complete_original_phi_bindings": last["parameter_bindings"],
            "original_positive_conjunct_route": route,
            "route_first_step_is_condition_array_index": True,
            "remaining_route_steps_are_only_positive_bool_and": True,
            "complete_original_invariant": derived[0],
            "integer_reason": "For any u64 a=256q+r with 0<=r<256, 256q is divisible by8; hence low8(a)&7=a&7.",
            "numeric_qword_span": span, "physical_mapping_or_access_or_nonalias_or_memory_type_qualified": False}

def review_saved(raw):
    report = parse(raw["author_report"])
    proof = parse(raw["proof"])
    decoder = parse(raw["decoder"])
    paper = parse(raw["paper"])
    need(report["schema"] == "heptakernel.f11-six-shift-and-alignment-saved-join.v1"
         and report["status"] == "F11_SIX_SHIFT_AND_ALIGNMENT_EXCLUSIONS_JOINED_UNDER_UNCHANGED_PREMISES",
         "whole original author result schema and conditional status")
    need(proof["status"] == "CONDITIONAL_FIXED_F11_PRE_ATOMIC_REFINEMENT_PASS"
         and proof["full_decoded_instruction_count"] == 334 and proof["full_function_bytes"] == 1919
         and proof["selected_instruction_count"] == 307 and proof["transferred_instruction_count"] == 306
         and proof["HIA_blocks"] == 4 and proof["CFG_edge_count"] == 316
         and proof["all_entry_to_atomic_return_or_source_trap_relations_equal"] is True,
         "fixed saved producer scope, not an independent rerun")
    need(paper["schema"] == "heptakernel.ready-f11-shift-and-alignment-source-argument.v1"
         and paper["status"] == "WRITTEN_SOURCE_ARGUMENT_MACHINE_REFINEMENT_PENDING"
         and trio(paper["whole_source"]) == trio(PINS["source"])
         and paper["future_machine_join"]["machine_block_relation_observed"] is False,
         "source-only argument retains its historical pre-observation status")
    out = {"schema": "heptakernel.f11-six-shift-independent-saved-review.v1", "status": STATUS}
    out["original_custody"] = custody(raw, report, proof, decoder)
    PHASES.append("complete_original_custody")
    blocks, slots, raw_ops, index, premises, whole_source = source_and_raw(raw, report, proof, decoder)
    out["whole_source_and_raw_binding"] = whole_source
    PHASES.append("complete_source_70_declarations_and_334_raw_rows")
    out["six_shift_paths"] = six_shift_relations(report, proof, blocks, slots, raw_ops, index, paper)
    need(out["six_shift_paths"]["guard_path_observations"] == 25
         and out["six_shift_paths"]["normal_result_assignment_and_store_joins"] == 19,
         "complete six-site saved-path coverage")
    PHASES.append("six_whole_guards_25_saved_observations_19_full_result_stores")
    out["entry_ranges"] = range_exclusions(report, proof, blocks)
    PHASES.append("three_variable_and_three_literal_32_exclusions")
    out["separate_alignment"] = alignment_relation(report, proof, blocks, slots, index)
    PHASES.append("low8_alignment_and_exact_positive_route")
    controls = report["data_refusal_controls"]
    expected_controls = (
        ("guard_branch_to_nonboundary", "both guard branch targets"),
        ("count_loaded_from_wrong_frame_cell", "exact count qword"),
        ("guard_CF_writer_mismatch", "fresh complete CF writer/read"),
        ("entry_count_upper_bound_missing", "all positive entry range conjuncts"),
        ("alignment_projection_wrong_width", "exact low8 projection"),
    )
    need(len(controls) == 5 and [(x["name"], x["reason"]) for x in controls] == list(expected_controls)
         and all(x["status"] == "REJECT" and x["scope"] == "new synthetic saved-data metadata mutation" for x in controls),
         "all five original refusal records retained without rerunning any control")
    out["five_original_refusals_read_only"] = controls
    out["new_refusal_control_invocations"] = 0
    out["unchanged_eleven_preproof_preconditions"] = premises
    out["original_scope"] = report["scope"]
    scope = {"CPU_emulation": 0, "IRQ_or_SMP_qualified": False,
             "atomic_or_fence_effects_qualified": False, "author_proof_calls": 0,
             "compiler_calls": 0, "full_caller_or_kernel_qualified": False,
             "guest_calls": 0, "old_decoder_calls": 0,
             "physical_mapping_or_alias_qualified": False, "ref_updates": 0,
             "saved_data_join_only": True, "target_calls": 0}
    need(report["scope"] == scope and report["original_trap_paths_preserved_in_input"] is True,
         "complete unchanged original scope and retained input traps")
    out["scope"] = {"new_independent_saved_review": True, "author_or_prior_reviewer_calls": 0,
                    "source_or_machine_semantic_engine_calls": 0, "old_decoder_calls": 0,
                    "flags_solver_calls": 0, "target_calls": 0, "compiler_calls": 0,
                    "guest_calls": 0, "loader_or_owner_calls": 0, "ref_updates": 0,
                    "runtime_or_atomic_or_fence_or_SMP_or_full_kernel_qualified": False,
                    "physical_mapping_or_access_or_nonalias_qualified": False,
                    "original_premises_weakened": False}
    out["conclusion"] = ("The fixed original saved rows and path records support the stated six count exclusions "
                         "and separate alignment exclusion under all eleven unchanged sufficient premises. "
                         "This review compares complete saved evidence and elementary integer intervals; it "
                         "does not execute, re-derive by a semantic engine, or qualify the target.")
    out["completed_phases"] = list(PHASES)
    return out

def bounded_runtime():
    need(sys.platform == "linux" and sys.implementation.name == "cpython"
         and sys.flags.isolated == 1 and sys.flags.no_site == 1
         and sys.dont_write_bytecode and sys.flags.optimize == 0, "isolated ordinary CPython -I -S -B without optimization")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (45, 45))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, 60.0)

def main():
    global DEADLINE
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-bytes", type=int, required=True)
    ap.add_argument("--source-sha256", required=True)
    ap.add_argument("--source-git-blob", required=True)
    args = ap.parse_args()
    bounded_runtime()
    DEADLINE = time.monotonic() + 50.0
    before, after, data, after_failures = {}, {}, {}, []
    owned = False
    success_report_written = False
    method_path = BASE / "review-six-shift-saved-data-v2.py"
    method_pin = {"bytes": args.source_bytes, "sha256": args.source_sha256, "git_blob": args.source_git_blob}
    fixed = {"method": {"path": str(method_path), **trio(method_pin)}, **PINS}
    try:
        need(Path(__file__).absolute() == method_path, "only fixed new reviewer source path")
        parents(BASE)
        need(stat.S_ISDIR(BASE.lstat().st_mode) and stat.S_IMODE(BASE.lstat().st_mode) == 0o700,
             "dedicated private new scene")
        need(len(PINS) == 29 and sum(v["bytes"] for v in PINS.values()) == 6382909
             and 0 < args.source_bytes <= 128 * 1024
             and sum(v["bytes"] for v in fixed.values()) <= MAX_TOTAL,
             "whole bounded thirty-file input set")
        need(not OUT.exists() and not OUT.is_symlink(), "fresh output absent before this unique observation")
        OUT.mkdir(mode=0o700)
        owned = True
        for role, pin in fixed.items():
            content, receipt = read_file(pin["path"], pin)
            before[role] = receipt
            if role != "method":
                data[role] = content
        need(len(before) == 30, "all thirty source and input whole reads before any review")
        PHASES.append("all_thirty_before_reads")
        result = review_saved(data)
        for role, pin in fixed.items():
            _, receipt = read_file(pin["path"], pin)
            after[role] = receipt
            need(receipt == before[role], "whole afterread and stat unchanged: " + role)
        need(len(after) == 30, "all thirty complete afterreads")
        PHASES.append("all_thirty_after_reads")
        result["method"] = trio(before["method"])
        result["fixed_input_identities"] = {role: trio(pin) for role, pin in PINS.items()}
        result["complete_thirty_afterreads_equal"] = True
        result["whole_before_and_after_receipts"] = after
        result["completed_phases"] = list(PHASES)
        result["handoff_requires"] = ["original outer exit zero", "complete stdout and stderr",
                                      "whole report identity", "no independent-review-failure.json",
                                      "all thirty complete afterreads"]
        output = encode(result)
        report_identity = write_new(OUT / "saved-review.json", output)
        success_report_written = True
        need(sorted(p.name for p in OUT.iterdir()) == ["saved-review.json"], "only complete new success artifact")
        tick()
        print(json.dumps({"schema": "heptakernel.f11-six-shift-independent-saved-terminal.v1",
                          "status": STATUS, "report": report_identity, "input_files": 29,
                          "complete_afterreads": 30, "raw_rows": 334, "raw_function_bytes": 1919,
                          "six_guards": 6, "guard_path_observations": 25, "normal_result_stores": 19,
                          "variable_exclusions": 3, "constant32_exclusions": 3, "alignment_UD2": 19795,
                          "original_refusals_preserved": 5, "author_or_decoder_or_target_calls": 0,
                          "runtime_qualified": False}, sort_keys=True), flush=True)
        return 0
    except BaseException as exc:
        first_trace = traceback.format_exc()
        try:
            sys.stderr.write(first_trace)
            sys.stderr.flush()
        except BaseException:
            pass
        if owned:
            for role, pin in fixed.items():
                if role in after:
                    continue
                try:
                    _, receipt = read_file(pin["path"], pin, False)
                    after[role] = receipt
                except BaseException as read_error:
                    after_failures.append({"role": role, "error_type": type(read_error).__name__,
                                           "message": str(read_error)[:256]})
            failure = {"schema": "heptakernel.f11-six-shift-independent-saved-failure.v1", "status": "FAIL",
                       "first_error_type": type(exc).__name__, "first_message": str(exc)[:1024],
                       "first_trace": first_trace[:32768], "completed_phases": list(PHASES),
                       "success_report_may_exist_but_is_invalid": success_report_written or (OUT / "saved-review.json").exists(),
                       "before_read_count": len(before), "after_read_count": len(after),
                       "whole_before_receipts": before, "whole_after_receipts": after,
                       "afterread_failures": after_failures,
                       "all_thirty_afterreads_equal": len(before) == len(after) == 30 and before == after,
                       "author_or_decoder_or_target_calls": 0}
            try:
                write_new(OUT / "independent-review-failure.json", encode(failure))
            except BaseException as preserve_error:
                try:
                    sys.stderr.write("Independent failure artifact could not be completed: "
                                     + type(preserve_error).__name__ + ": " + str(preserve_error)[:256] + "\n")
                    sys.stderr.flush()
                except BaseException:
                    pass
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
