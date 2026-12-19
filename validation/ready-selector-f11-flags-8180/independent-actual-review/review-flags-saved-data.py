# SPDX-License-Identifier: GPL-2.0-only
"""One new read-only review of fixed saved f11 flag-origin evidence.
No author module, original method, decoder, compiler, object or target is invoked.
This checks saved finite equations/certificates; it does not rerun a worklist solver.
"""
from __future__ import annotations
import base64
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
from decimal import Decimal

ROOT = Path("/tmp/heptakernel-8180-f11-flags-peer-l-01")
SELF = ROOT / "review-flags-saved-data.py"
OUT = ROOT / "data-01"
MAX_FILE = 2 * 1024 * 1024
MAX_OUTPUT = 2 * 1024 * 1024
STARTED = time.monotonic()
WORK_SECONDS = 50
HARD_SECONDS = 60
FLAGS = ("CF", "ZF")
ALL_FLAGS = ["CF", "PF", "AF", "ZF", "SF", "OF"]
START, END = 18083, 20002
RETURNS = [19921, 19961, 20001]
TRAPS = [18940, 18996, 19062, 19094, 19691, 19723, 19795]
SHIFTS = [18942, 18998, 19064, 19096, 19693, 19725]
READS = {"setb": ["CF"], "setbe": ["CF", "ZF"], "sete": ["ZF"],
         "setne": ["ZF"], "jb": ["CF"], "je": ["ZF"]}
ARITH = {"cmp", "sub", "add"}
LOGIC = {"and", "or", "xor", "test"}
PRESERVE = {"push", "mov", "movabs", "movzbl", "leave", "setb",
            "setbe", "sete", "setne", "jb", "je", "jmp", "mfence"}
TERMINAL = {"ret", "ud2"}
FRAGMENT = {"bytes": 1919,
 "sha256": "23bd392902baed5b883f7a2aa84a5eceaaedfaf07efda19ec08ea581d430c8ae",
 "git_blob": "718253bff54b6e6c2c86ab7cad76ffe5ea3b00d0"}
EXPECTED_COUNTS = {"instructions": 334, "function_bytes": 1919,
 "all_CFG_edges": 344, "normal_internal_edges": 334, "RET_endpoints": 3,
 "UD2_endpoints": 7, "consumer_sites": 23, "CF_ZF_read_pairs": 25,
 "consumer_failures": 0, "shifts": 6, "CAS_normal_fallthroughs": 1,
 "finite_refusal_controls": 7}
PREMISES = [
 "Control enters f11 at 18083 with arbitrary flags; no external jump into an intermediate row is admitted.",
 "The fixed code and admitted opcode flag rules remain applicable, and each modeled nonterminal instruction completes normally.",
 "No asynchronous handler, debugger, signal, interrupt, exception or other actor changes the modeled flags/control path between these steps.",
 "The CAS fallthrough is conditional on normal primitive completion; its memory effects, ordering and physical admission are outside this relation.",
 "The MFENCE fallthrough likewise assumes normal completion and grants no physical ordering qualification.",
 "RET and UD2 are architectural endpoints; no complete caller, scheduler, SMP or kernel result follows.",
]
SCOPE = {"saved_data_only": True, "author_method_calls": 0,
 "author_refusal_controls_reexecuted": 0, "old_proof_or_decoder_calls": 0,
 "iterative_origin_solver_calls": 0, "instruction_or_HIA_value_evaluations": 0,
 "compiler_or_target_or_guest_calls": 0, "archive_decompression": 0,
 "archive_member_execution": 0, "ref_writes": 0,
 "branch_feasibility_or_flag_values_proved": False,
 "physical_atomicity_or_fence_ordering_proved": False,
 "unconditional_caller_or_kernel_qualified": False}

INPUT_LIST = json.loads(r'''[
  {
    "role": "original",
    "file": "packet-original.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/original-execution.json",
    "bytes": 21187,
    "sha256": "e05aa5b52da60ecd96343e105456ffa52b520a3d4e53c0bd135dfb263fdd2a76",
    "git_blob": "ed618754c20a7a717007dd353ebf04a0ccf9e1d0"
  },
  {
    "role": "actual_summary",
    "file": "packet-actual_summary.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/actual-summary.json",
    "bytes": 3092,
    "sha256": "053c5aa13ce422088883cd92115461d23201b6b046cb35a9fb0845dd93c2af47",
    "git_blob": "f0a6e802c5b8a9e7d2f4f5080ea239375f615596"
  },
  {
    "role": "report",
    "file": "packet-report.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/flags-report.json",
    "bytes": 431519,
    "sha256": "fce5680ba072d25e1fff16d59969ebeabddc2541be4e478f95b8c7bd7b54420d",
    "git_blob": "8bf0cd9dbf53a626ad70973cf3d527f12a661db0"
  },
  {
    "role": "stdout",
    "file": "packet-stdout.stdout",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/flags-01.stdout",
    "bytes": 1013,
    "sha256": "9cb7cf598d7f8438888474660f63cba36c480760edf0699e46db54f3aa18dd0a",
    "git_blob": "94b04fb6206b7cbc55d3bbc1ce861876d5fe2110"
  },
  {
    "role": "stderr",
    "file": "packet-stderr.stderr",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/flags-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "role": "recipe",
    "file": "packet-recipe.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/unchanged-frozen-recipe.json",
    "bytes": 6063,
    "sha256": "47568a811ee97f581f36a79a3eb7cab37fde02f4eb2418a1f9010834d7ffdee2",
    "git_blob": "1c66699053508b9425a89147c7a616aef67ebcc6"
  },
  {
    "role": "raw_read_transports",
    "file": "packet-raw_read_transports.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/raw-report-read-transports.json",
    "bytes": 6359,
    "sha256": "ce1c5d85103f11251d10b47f33bd6631fab45984927d06dea496f900c9c7ce7c",
    "git_blob": "1c762ba10717c5a111c82c56cf9d6e08482a27cb"
  },
  {
    "role": "archive_method",
    "file": "packet-archive_method.py.txt",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/archive-method.py",
    "bytes": 8820,
    "sha256": "d0d91fc4c203c5030a4d00038d4a50dae22f65b87007929e5138dfa01f32e1e2",
    "git_blob": "9937a07e11eed51bbb396fd5c8a338e1022b3e6f"
  },
  {
    "role": "archive_plan",
    "file": "packet-archive_plan.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/archive-plan.json",
    "bytes": 5646,
    "sha256": "33b0311445963e7a42d0e14e631437bb543f8c0f7aae33e2bb61d5dba0ac6763",
    "git_blob": "16466dd35a4dfdd4afd35e1e303c7cef62c03279"
  },
  {
    "role": "archive_launch",
    "file": "packet-archive_launch.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/frozen-archive-launch.json",
    "bytes": 975,
    "sha256": "c082a9bf2b94bab67480cd18c5682010f596e409354ed49265d3ad2f04f36dea",
    "git_blob": "c47885bb2fb8c14cdfcea35dca84844395b49a6a"
  },
  {
    "role": "archive_manifest",
    "file": "packet-archive_manifest.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/archive-manifest.json",
    "bytes": 14707,
    "sha256": "6f51893a5b3815a39b3ce733c31d0b3d35ec994b1757b3f5a7dbd3f57a17674c",
    "git_blob": "6d18bff0f791fa111d0832364f09d96903ef8b08"
  },
  {
    "role": "archive_original",
    "file": "packet-archive_original.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/archive-original-execution.json",
    "bytes": 3626,
    "sha256": "fb6052b9c139a2d7c8c3e7a19f57a8a8752f315376604920f0d7f243d322a4e1",
    "git_blob": "447565551295cc4207fbee161d5ae09a12ef0444"
  },
  {
    "role": "archive_stdout",
    "file": "packet-archive_stdout.stdout",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/archive.stdout",
    "bytes": 651,
    "sha256": "b8dad859c350635ab29c49cbfe3ef6659d77f1a2646265cc6419d4eefc904997",
    "git_blob": "20d229166c63ba8af43660827024d8c363b69091"
  },
  {
    "role": "archive_stderr",
    "file": "packet-archive_stderr.stderr",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/archive.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "role": "archive_saved_read",
    "file": "packet-archive_saved_read.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/archive-saved-read.json",
    "bytes": 24280,
    "sha256": "4a9656de9c959df7dade07adaff849cbc7aaa8261f28348bed7877b151119f72",
    "git_blob": "68104a26049e5052d53f946ea9eb2a54c98ed848"
  },
  {
    "role": "part_read_transports",
    "file": "packet-part_read_transports.json",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/part-read-transports.json",
    "bytes": 4518,
    "sha256": "8a02edeff53b601ca7aa0961c1008c3022f81ba2716763cfc7f3142fa1872ec8",
    "git_blob": "4d832ec1cfaa29b5b1fb1c97aa769670b38548f0"
  },
  {
    "role": "README",
    "file": "packet-README.md",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/README.md",
    "bytes": 4566,
    "sha256": "5537afdab2de42ddce26efd1c320c6ac9f67b711c3e7f904ef67abf9775b1988",
    "git_blob": "0f6bfa640bb9a7e48c799cccfc3d9ff9d988fe1c"
  },
  {
    "role": "part_1",
    "file": "packet-part_1.b64",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/original-flags-data.tar.gz.part-0001.b64",
    "bytes": 65537,
    "sha256": "7bda0f4c03cdc683b5332af73e89c19a30c3154b82b5c28fe0a5dcbad09ab317",
    "git_blob": "3e4dd0a441e0e31c4d26d1a620197deb91e9a876"
  },
  {
    "role": "part_2",
    "file": "packet-part_2.b64",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/original-flags-data.tar.gz.part-0002.b64",
    "bytes": 65537,
    "sha256": "7571d3560dda8994e2d2e2ade299a0afa328c89091463a52470e1cfa4b7cf6f4",
    "git_blob": "363cb08ee116e39926ec0948ce596e666c890db0"
  },
  {
    "role": "part_3",
    "file": "packet-part_3.b64",
    "repository_path": "validation/ready-selector-f11-flags-8180/actual-01/custody/original-flags-data.tar.gz.part-0003.b64",
    "bytes": 9333,
    "sha256": "1429a15fe28e6f4c7cf75b71ddbb5f70dc3714512e3b0af78cf59e5ebd262ff8",
    "git_blob": "0ef18dc10258fadfd22853aea6bc8a01d8d7bec9"
  },
  {
    "role": "prior_decoder",
    "file": "prior-decoder.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  {
    "role": "prior_execution",
    "file": "prior-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  {
    "role": "prior_stdout",
    "file": "prior-stdout.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  {
    "role": "prior_stderr",
    "file": "prior-stderr.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "role": "prior_launch",
    "file": "prior-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  {
    "role": "prior_decoder_source",
    "file": "prior-decoder_source.py.txt",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  {
    "role": "checker",
    "file": "author-checker.mjs.txt",
    "bytes": 39098,
    "sha256": "8d744e2805d371b2f6e863b7a947b88fd400d85133a04af975f47057cea5f830",
    "git_blob": "6118ffa9f7062842333d5415e585ad342abad82f"
  },
  {
    "role": "observer",
    "file": "author-observer.mjs.txt",
    "bytes": 10226,
    "sha256": "76f8ba5c07d7939528c3baab0c52a01dd9549c19d15a9a569a634fb9a15a7549",
    "git_blob": "34bd86a3cbf45a10251f9d0391896c986ad3c803"
  },
  {
    "role": "READY",
    "file": "author-READY.json",
    "bytes": 8752,
    "sha256": "4add96986749ed748198d619e41a4f9162db8780eab0edb7de5e1dc635d04123",
    "git_blob": "1579cc6f598428d0cf4ef73c78fee220d7884dbf"
  },
  {
    "role": "cold_preparation_original",
    "file": "cold-preparation-original.json",
    "bytes": 4979,
    "sha256": "ff97ce0f4e0fe7a4aad0b4154e14042e88d66ab0186258799238a003361666de",
    "git_blob": "49a924dd536f4a4355dbdd923fef7e9c7b2e2fb2"
  },
  {
    "role": "cold_preparation_report",
    "file": "cold-preparation-report.json",
    "bytes": 24641,
    "sha256": "70ac9cb48fb434df6c7c150e81c6f20abf7310ff5f0c5c52dd1560fb4e6b06c9",
    "git_blob": "3157f178d755fabd9682a1126f6c5d5a60087163"
  }
]''')
INPUT_MAP = {row["role"]: row for row in INPUT_LIST}

class ReviewFailure(Exception):
    pass

def need(ok, message):
    if not ok:
        raise ReviewFailure(message)

def tick():
    need(time.monotonic() - STARTED < WORK_SECONDS, "cooperative work deadline")

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def trio(value):
    need(type(value) is dict, "identity envelope is an object")
    ans = {key: value[key] for key in ("bytes", "sha256", "git_blob")}
    need(type(ans["bytes"]) is int and 0 <= ans["bytes"] <= 16 * 1024 * 1024,
         "bounded exact identity byte count")
    need(type(ans["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", ans["sha256"]),
         "SHA256 field")
    need(type(ans["git_blob"]) is str and re.fullmatch(r"[0-9a-f]{40}", ans["git_blob"]),
         "Git blob field")
    return ans

def bounded_int(value, low, high, label):
    need(type(value) is int and low <= value <= high, "bounded exact integer: " + label)
    return value

def unique_object(pairs):
    answer = {}
    for key, value in pairs:
        need(key not in answer, "duplicate JSON key: " + key)
        answer[key] = value
    return answer

def reject_constant(value):
    raise ReviewFailure("nonfinite JSON token: " + value)

def strict_json(raw):
    need(type(raw) is bytes and len(raw) <= MAX_FILE, "bounded complete JSON")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object,
                       parse_int=int, parse_float=Decimal, parse_constant=reject_constant)
    stack, count = [(value, 0)], 0
    while stack:
        item, depth = stack.pop()
        count += 1
        need(count <= 500000 and depth <= 80, "bounded JSON structure")
        if type(item) is dict:
            stack.extend((x, depth + 1) for x in item.values())
        elif type(item) is list:
            stack.extend((x, depth + 1) for x in item)
        elif isinstance(item, Decimal):
            need(item.is_finite(), "finite exact decimal metadata")
    return value

def exact_metadata(value):
    """Normalizes only explicit lossless-number markers, for metadata comparison."""
    if type(value) is dict:
        if set(value) == {"$exact_decimal"}:
            text = value["$exact_decimal"]
            need(type(text) is str and len(text) <= 128 and
                 re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", text),
                 "exact decimal marker spelling")
            result = Decimal(text)
            need(result.is_finite(), "finite decimal marker")
            return result
        if set(value) == {"$exact_integer"}:
            text = value["$exact_integer"]
            need(type(text) is str and len(text) <= 128 and
                 re.fullmatch(r"-?(?:0|[1-9][0-9]*)", text), "exact integer marker")
            return int(text)
        return {key: exact_metadata(item) for key, item in value.items()}
    if type(value) is list:
        return [exact_metadata(item) for item in value]
    return value

def stamp(s):
    return {key: getattr(s, key) for key in
            ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}

def regular_path(path, directory=False):
    s = os.lstat(path)
    need(not stat.S_ISLNK(s.st_mode), "symlink refused: " + str(path))
    if directory:
        need(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o700,
             "private mode0700 directory: " + str(path))
    else:
        need(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1,
             "regular mode0600 single-link data: " + str(path))
    return s

def whole(path, pin=None):
    before_name = regular_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stamp(before) == stamp(before_name), "path/open identity: " + str(path))
        need(0 <= before.st_size <= MAX_FILE, "bounded file")
        if pin is not None:
            need(before.st_size == pin["bytes"], "exact whole input size")
        parts, remaining = [], before.st_size
        while remaining:
            block = os.read(fd, min(65536, remaining))
            need(block, "short input read")
            parts.append(block)
            remaining -= len(block)
        need(os.read(fd, 1) == b"", "input grew during whole read")
        raw = b"".join(parts)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    need(stamp(before) == stamp(after) == stamp(regular_path(path)), "stable whole input")
    actual = identity(raw)
    if pin is not None:
        need(actual == trio(pin), "complete size/SHA/Git input: " + str(path))
    return raw, {"path": str(path), **actual, "stat": stamp(after)}

def checked_stdout(record, raw, label):
    need(trio(record) == identity(raw) and record.get("text") == raw.decode("ascii"),
         "complete original stream: " + label)

def successful_terminal(initial, terminal, chunk):
    need(type(initial) is dict and initial == terminal, "one synchronous original tool return")
    need(terminal.get("chunk_id") == chunk and terminal.get("exit_code") == 0
         and terminal.get("output") == "" and "session_id" not in terminal,
         "original successful terminal: " + chunk)

def json_bytes(value):
    # No Decimal-to-float fallback: an unexpected Decimal in output is refused.
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")

def write_new(name, raw):
    need(type(raw) is bytes and len(raw) <= MAX_OUTPUT and "/" not in name, "bounded output")
    path = OUT / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:])
            need(count > 0, "output write progress")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)
    back, record = whole(path, identity(raw))
    need(back == raw, "complete output readback")
    return trio(record)

def full_stream(fd, raw):
    cursor = 0
    while cursor < len(raw):
        done = os.write(fd, raw[cursor:])
        need(done > 0, "full stream progress")
        cursor += done

def hard_stop(_signum, _frame):
    os._exit(124)

def install_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (45, 45))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, hard_stop)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, HARD_SECONDS - (time.monotonic() - STARTED)))

def pin(role):
    return trio(INPUT_MAP[role])

def review_originals(raw, data):
    p, o, recipe = data["report"], data["original"], data["recipe"]
    d, old, old_launch = data["prior_decoder"], data["prior_execution"], data["prior_launch"]
    terminal_text = data["stdout"]
    need(o["schema"] == "heptakernel.ready-f11-CF-ZF-flags-original-execution.v1"
         and o["status"] == "UNIQUE_FIRST_DATA_ANALYSIS_ORIGINAL_EXIT_ZERO",
         "actual flags original schema")
    successful_terminal(o["original_initial"], o["original_terminal"], "f8827f")
    need(o["session"] is None and o["initial_and_terminal_same_tool_return"] is True
         and o["unique_new_flags_invocations"] == 1, "unique original flags observation")
    for role in ("checker", "observer", "recipe", "report"):
        need(trio(o[role]) == pin(role), "whole author identity: " + role)
    for role in ("stdout", "stderr"):
        checked_stdout(o[role], raw[role], role)
    need(raw["stderr"] == b"" and o["failure_marker_absent_after_terminal"] is True
         and o["complete_raw_report_standalone_Git_uploaded_and_read_back"] is True,
         "original failure absence and whole report custody")
    need(o["invocation"] == {"cmd": recipe["command"], **recipe["exec_options"]},
         "original command equals frozen recipe without invocation")
    need(recipe["status"] == "SOURCE_ONLY_NOT_PREPARED_OR_RUN",
         "historical recipe state is retained")
    need(trio(recipe["checker"]) == pin("checker") and trio(recipe["observer"]) == pin("observer"),
         "recipe complete sources")
    need(p["schema"] == "heptakernel.ready-f11-CF-ZF-flags-reaching-definitions.v1"
         and p["status"] == "ALL_COMPLETE_F11_CF_ZF_READS_MUST_DEFINED"
         and p["passed"] is True
         and p["requires_original_successful_terminal_complete_streams_and_no_failure_marker"] is True,
         "complete flags result schema and process gate")
    need(p["counts"] == o["counts"] == terminal_text["counts"] == EXPECTED_COUNTS,
         "all exact observed counts")
    need(terminal_text["schema"] == "heptakernel.ready-f11-CF-ZF-flags-terminal.v1"
         and terminal_text["status"] == p["status"] and terminal_text["passed"] is True
         and terminal_text["exit_code"] == 0 and terminal_text["requires_original_exit_zero_and_no_failure_marker"] is True
         and trio(terminal_text["report"]) == pin("report"), "complete author stdout")
    expected = {role: pin("prior_" + role) for role in
                ("decoder", "execution", "stdout", "stderr", "launch", "decoder_source")}
    need(p["fixed_inputs"] == expected, "six complete author inputs")
    listed = recipe["original_inputs"]
    need(len(listed) == 6 and len({x["role"] for x in listed}) == 6
         and {x["role"]: trio(x) for x in listed} == expected, "complete recipe input roles")
    obs = p["observer"]
    need(trio(obs["identity"]) == pin("observer") and trio(obs["checker"]) == pin("checker")
         and obs["original_inputs"] == expected, "whole observer and core binding")
    need(obs["original_input_and_source_files"] == 8 and obs["whole_postreads_equal"] is True
         and o["complete_postreads_equal"] is True and terminal_text["whole_postreads_equal"] is True,
         "original complete source/input afterreads")
    need(obs["whole_postreads"] == o["complete_postreads"] and len(o["complete_postreads"]) == 8,
         "whole eight original afterread records")
    after_roles = {**expected, "checker": pin("checker"), "observer": pin("observer")}
    paths = {x["role"]: x["path"] for x in listed}
    paths.update({"checker": recipe["checker"]["path"], "observer": recipe["observer"]["path"]})
    seen = set()
    for row in obs["whole_postreads"]:
        role = row["role"]
        need(role not in seen and role in after_roles, "unique complete afterread role")
        seen.add(role)
        need(trio(row) == after_roles[role] and row["path"] == paths[role], "exact original afterread")
        st = row["stat"]
        need(set(st) == {"dev", "ino", "size", "mode", "mtime_ns", "ctime_ns"}
             and all(type(x) is str and re.fullmatch(r"[0-9]+", x) for x in st.values())
             and int(st["size"]) == row["bytes"] and int(st["mode"]) == stat.S_IFREG | 0o600,
             "exact stat strings in original afterread")
    need(seen == set(after_roles), "all eight roles present")
    need(obs["captured_checker_bytes_imported"] is True
         and obs["project_or_original_method_imports"] == 0
         and obs["requires_original_successful_process_terminal_and_complete_stderr"] is True
         and trio(obs["complete_raw_fragment_hash_join"]) == FRAGMENT
         and terminal_text["complete_raw_fragment_identity"] == FRAGMENT,
         "captured author method and whole fragment join")
    expected_scope = {"new_data_checker_invocations": 1, "new_module_import_started": True,
                      "old_decoder_or_flags_calls": 0, "compiler_calls": 0,
                      "target_or_CPU_calls": 0, "guest_calls": 0, "git_ref_updates": 0}
    need(obs["scope"] == terminal_text["scope"] == expected_scope, "original one-call data scope")
    need(o["scope"] == {"new_flags_analysis_calls": 1, "new_proof_calls": 0,
         "old_decoder_or_flags_calls": 0, "compiler_calls": 0, "target_or_CPU_calls": 0,
         "guest_calls": 0, "ref_updates": 0}, "original fixed no-subject scope")

    need(old["schema"] == "heptakernel.ready-f11-full-decode-original-execution.v1"
         and old["status"] == "ONE_NEW_FIXED_DATA_DECODE_COMPLETED", "prior decoder original schema")
    successful_terminal(old["original_initial"], old["original_terminal"], "2198e4")
    need(old["session"] is None and old["new_decoder_invocations"] == 1
         and old["successful_original_exit"] is True
         and old["failure_marker_absent_after_terminal"] is True, "prior decoder success record")
    need(trio(old["source"]) == pin("prior_decoder_source") and trio(old["report"]) == pin("prior_decoder")
         and old["report"]["standalone_git_blob_created_and_complete_readback_equal"] is True,
         "prior identity envelope and separate positive custody field")
    checked_stdout(old["stdout"], raw["prior_stdout"], "prior decoder stdout")
    checked_stdout(old["stderr"], raw["prior_stderr"], "prior decoder stderr")
    need(raw["prior_stderr"] == b"", "complete prior stderr")
    ps = data["prior_stdout"]
    need(trio(ps["report"]) == pin("prior_decoder") and ps["postreads_equal"] is True
         and ps["requires_original_exit_zero_and_no_failure_marker"] is True, "prior terminal report binding")
    need(old["frozen_launch_git_blob"] == pin("prior_launch")["git_blob"]
         and old["launch"] == {"cmd": old_launch["command"], **old_launch["exec_options"]},
         "prior frozen launch original command")
    need(old_launch["status"] == "PREPARED_NOT_INVOKED" and
         trio(old_launch["method"]) == pin("prior_decoder_source"), "prior preparation remains historical")
    launch_rows = old_launch["input_rows"]
    need(len(launch_rows) == 6 and len({x["role"] for x in launch_rows}) == 6,
         "prior full launch input rows")
    need({x["role"]: trio(x) for x in launch_rows} ==
         {**d["inputs"], "method": pin("prior_decoder_source")}, "prior whole fixed identities")
    need(d["schema"] == "heptakernel.ready-selector-f11-full-data-decode.v1"
         and d["status"] == "FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"
         and d["complete_postreads_equal"] is True and d["requires_successful_original_terminal"] is True,
         "fixed original complete decode report")
    need(trio(d["method"]) == pin("prior_decoder_source"), "original complete decoder source")
    provenance = p["original_data_provenance"]
    need(set(provenance) == {"decoder", "original_execution", "original_terminal",
         "original_stdout", "original_stderr", "original_frozen_launch",
         "whole_original_decoder_source_read_as_data", "original_method_reexecuted"},
         "complete provenance schema")
    pairs = {"decoder": "prior_decoder", "original_execution": "prior_execution",
             "original_stdout": "prior_stdout", "original_stderr": "prior_stderr",
             "original_frozen_launch": "prior_launch",
             "whole_original_decoder_source_read_as_data": "prior_decoder_source"}
    for field, role in pairs.items():
        need(trio(provenance[field]) == pin(role), "whole prior provenance: " + field)
    need(exact_metadata(provenance["original_terminal"]) == old["original_terminal"]
         and provenance["original_method_reexecuted"] is False,
         "exact lossless original terminal metadata without a replay")
    need(p["normal_flow_premises"] == PREMISES, "all six original normal-flow premises")
    wanted_scope = {"saved_data_only": True, "target_execution": False, "CPU_emulation": False,
         "decoder_or_old_method_invoked": False, "compiler_invoked": False, "guest_invoked": False,
         "flag_values_computed": False, "branch_feasibility_proved": False,
         "HIA_value_equivalence_proved": False, "physical_atomicity_or_fence_ordering_proved": False,
         "memory_or_return_validity_proved": False, "full_caller_or_kernel_qualified": False}
    need(p["scope"] == wanted_scope, "all original qualification limits")
    summary = data["actual_summary"]
    need(summary["schema"] == "heptakernel.ready-f11-CF-ZF-actual-summary.v1"
         and summary["status"] == p["status"] and summary["passed"] is True
         and summary["counts"] == EXPECTED_COUNTS and summary["scope"] == wanted_scope
         and summary["normal_flow_premises"] == PREMISES, "full published actual summary")
    for field, role in (("checker", "checker"), ("observer", "observer"),
                        ("original_execution", "original"), ("report", "report")):
        need(trio(summary[field]) == pin(role), "summary whole identity")
    need(summary["original_terminal"] == {"chunk_id": "f8827f", "exit_code": 0, "session": None}
         and summary["whole_postread_files"] == 8 and summary["whole_postreads_equal"] is True,
         "summary complete original observation")
    cold = o["cold_preparation"]
    need(trio(cold["original_execution"]) == pin("cold_preparation_original")
         and trio(cold["report"]) == pin("cold_preparation_report"), "whole saved cold preparation")
    return {"original_flags_terminal": "f8827f", "prior_decoder_terminal": "2198e4",
            "original_flags_invocations": 1, "original_afterread_records": 8,
            "full_original_identities": {k: pin(k) for k in ("checker", "observer", "recipe",
                 "report", "original", "stdout", "stderr", "prior_decoder", "prior_execution")},
            "normal_flow_premises_retained": list(PREMISES),
            "lossless_decimal_marker_compared_exactly": True, "author_rerun": False}

def review_packet(raw, data):
    ready, am = data["READY"], data["archive_manifest"]
    need(ready["schema"] == "heptakernel.ready-f11-flags-actual-ready.v1"
         and ready["status"] == data["report"]["status"] and ready["passed"] is True,
         "complete published actual READY")
    leaves = ready["leaves"]
    supplied = {v["repository_path"]: v for v in INPUT_LIST if "repository_path" in v}
    need(len(leaves) == len(supplied) == ready["leaf_count"] == 20
         and len({x["path"] for x in leaves}) == 20
         and sum(x["bytes"] for x in leaves) == ready["leaf_bytes"] == 677429,
         "all twenty original published leaves")
    for leaf in leaves:
        need(leaf["path"] in supplied and trio(leaf) == trio(supplied[leaf["path"]])
             and leaf["mode"] == "100644", "complete published leaf")
    need(ready["original_analysis"]["terminal"] == "f8827f"
         and ready["original_analysis"]["exit_code"] == 0
         and ready["original_analysis"]["unique_first_calls"] == 1
         and ready["actual_counts"] == EXPECTED_COUNTS
         and ready["independent_saved_data_review_pending"] is True,
         "frozen author READY predates this independent review")
    need(am["schema"] == "heptakernel.f11-flags-original-data-custody.v1"
         and am["status"] == "COMPLETE_NEW_DATA_ARCHIVE_VERIFIED"
         and am["requires_original_successful_terminal"] is True
         and am["all_original_postreads_equal"] is True
         and am["all_members_verified_before_first_archive_write"] is True
         and am["full_gzip_tar_member_and_part_roundtrips_equal"] is True,
         "original archive claims kept separate from this reader")
    member_roles = {
      "inputs/f11-decoded-report.json": "prior_decoder",
      "inputs/f11-decoder-original-execution.json": "prior_execution",
      "inputs/f11-decoder.stdout": "prior_stdout",
      "inputs/f11-decoder.stderr": "prior_stderr",
      "inputs/f11-decoder-frozen-launch.json": "prior_launch",
      "inputs/f11-decoder-source.py.txt": "prior_decoder_source",
      "check-f11-flags.mjs": "checker", "observe-f11-flags.mjs": "observer",
      "data-01/flags-report.json": "report", "flags-01.stdout": "stdout",
      "flags-01.stderr": "stderr", "original-execution.json": "original",
      "unchanged-frozen-recipe.json": "recipe",
      "cold-preparation/original-execution.json": "cold_preparation_original",
      "cold-preparation/preparation-report.json": "cold_preparation_report",
    }
    members, files = am["members"], data["archive_plan"]["files"]
    need(len(members) == len(files) == am["files"] == 15
         and len({x["archive_member"] for x in members}) == 15
         and sum(x["bytes"] for x in members) == am["original_bytes"] == 1739473,
         "complete fifteen original payload records")
    planned = {x["archive_member"]: x for x in files}
    need(set(planned) == set(member_roles), "exact original payload names")
    postreads = am["original_postreads"]
    need(len(postreads) == 15 and len({x["path"] for x in postreads}) == 15,
         "all original custody afterreads")
    after = {x["path"]: x for x in postreads}
    for row in members:
        name = row["archive_member"]
        need(name in member_roles and trio(row) == pin(member_roles[name])
             and row["archive_mode"] == "0600" and row["original_mode"] in ("0600", "0644"),
             "current whole payload equals original member identity")
        plan = planned[name]
        need(trio(plan) == trio(row) and plan["path"] in after
             and trio(after[plan["path"]]) == trio(row)
             and after[plan["path"]]["original_mode"] == row["original_mode"],
             "planned payload and original whole afterread")
    need(trio(am["method"]) == pin("archive_method")
         and trio(am["plan"]) == pin("archive_plan"), "whole original custody sources")
    original = data["archive_original"]
    need(original["schema"] == "heptakernel.ready-f11-flags-archive-original-execution.v1"
         and original["status"] == "NEW_ORIGINAL_DATA_ARCHIVE_EXIT_ZERO",
         "original custody execution schema")
    successful_terminal(original["original_initial"], original["original_terminal"], "31afb5")
    need(original["unique_new_archive_calls"] == 1 and original["whole_roundtrips"] is True
         and original["failure_marker_absent"] is True
         and original["complete_original_files"] == 15 and original["complete_original_bytes"] == 1739473,
         "one original custody observation")
    for field, role in (("method", "archive_method"), ("plan", "archive_plan"),
                        ("frozen_launch", "archive_launch"), ("manifest", "archive_manifest")):
        need(trio(original[field]) == pin(role), "whole original archive field: " + field)
    need(original["invocation"] == data["archive_launch"]["invocation"],
         "original frozen archive command, read without invoking")
    for role in ("archive_stdout", "archive_stderr"):
        field = role.removeprefix("archive_")
        checked_stdout(original[field], raw[role], role)
    need(raw["archive_stderr"] == b"", "original custody stderr empty")
    archive_stdout = data["archive_stdout"]
    need(trio(archive_stdout["manifest"]) == pin("archive_manifest")
         and archive_stdout["files"] == 15 and archive_stdout["original_bytes"] == 1739473
         and archive_stdout["parts"] == 3 and archive_stdout["flags_calls"] == 0
         and archive_stdout["proof_calls"] == 0, "complete original custody stdout")

    need(len(am["parts"]) == 3, "exact three custody parts")
    compressed = []
    for index, row in enumerate(am["parts"], 1):
        role = "part_" + str(index)
        text = raw[role]
        need(trio(row) == pin(role) and row["name"] ==
             "original-flags-data.tar.gz.part-%04d.b64" % index,
             "whole part identity/order")
        need(text.endswith(b"\n") and text.count(b"\n") == 1 and b"\r" not in text,
             "canonical single-line base64 part")
        part = base64.b64decode(text[:-1], validate=True)
        need(base64.b64encode(part) + b"\n" == text, "whole canonical base64")
        compressed.append(part)
    gzip_raw = b"".join(compressed)
    need(len(gzip_raw) == 105301 and identity(gzip_raw) == trio(am["gzip"])
         and trio(archive_stdout["gzip"]) == trio(am["gzip"]), "whole compressed transport, no decompression")
    ready_gzip = ready["custody"]["gzip"]
    need({"bytes": ready_gzip["bytes"], "sha256": ready_gzip["sha256"],
          "git_blob": ready_gzip["git_content_identity"]} == identity(gzip_raw),
         "READY compressed content identity envelope")
    parts_record = data["part_read_transports"]
    need(parts_record["schema"] == "heptakernel.f11-flags-archive-part-transfer-originals.v1"
         and parts_record["all_whole_part_Git_readbacks_equal"] is True
         and parts_record["flags_calls"] == 0 and len(parts_record["records"]) == 3,
         "whole original part read records")
    for index, row in enumerate(parts_record["records"], 1):
        need(row["original_tool_fields_except_output"]["exit_code"] == 0
             and row["separate_output_is_exact_original_tool_output"] is True
             and trio(row["complete_original_output"]) == pin("part_" + str(index)),
             "whole saved part output identity")
    sr = data["archive_saved_read"]
    need(sr["schema"] == "heptakernel.f11-flags-archive-saved-read-original.v1"
         and sr["original"]["chunk_id"] == "0c8ef4" and sr["original"]["exit_code"] == 0,
         "whole original archive saved read")
    saved = strict_json(sr["original"]["output"].encode("ascii"))
    need(saved["failure_marker_absent"] is True and saved["proof_calls"] == 0 and saved["flags_calls"] == 0,
         "original saved custody scope")
    for field, role in (("manifest", "archive_manifest"), ("stdout", "archive_stdout"),
                        ("stderr", "archive_stderr")):
        checked_stdout(saved["files"][field], raw[role], "saved custody " + field)
    transports = data["raw_read_transports"]
    need(transports["schema"] == "heptakernel.f11-flags-raw-report-transfer-originals.v1"
         and trio(transports["complete_report"]) == pin("report")
         and transports["assembled_whole_identity_equal"] is True
         and transports["complete_Git_readback_equal"] is True
         and transports["flags_calls"] == 0 and len(transports["records"]) == 4,
         "complete original report transport")
    cursor = 0
    for row in transports["records"]:
        piece = row["complete_original_output"]
        count = bounded_int(piece["bytes"], 1, 131072, "saved transport length")
        need(piece["raw_report_byte_offset"] == cursor
             and row["original_tool_fields_except_output"]["exit_code"] == 0
             and row["ASCII_raw_report_slice_is_exact_complete_output"] is True,
             "complete consecutive saved report slices")
        need(cursor + count <= len(raw["report"]), "saved report slice bound")
        cursor += count
    need(cursor == len(raw["report"]) == 431519, "all saved report transport bytes")
    return {"whole_published_leaves": 20, "whole_published_leaf_bytes": 677429,
            "whole_original_payloads_matched": 15, "original_payload_bytes": 1739473,
            "whole_compressed_identity": identity(gzip_raw), "base64_parts": 3,
            "new_archive_decompression": False, "original_custody_terminal": "31afb5",
            "new_original_custody_method_calls": 0,
            "original_report_transport_records": 4}

def expected_flags(op):
    ans = {"read": list(READS.get(op, [])), "defined": [], "constant": {},
           "undefined": [], "preserved": list(ALL_FLAGS), "conditional": None}
    if op in ARITH or op == "cmpxchg":
        ans.update(defined=list(ALL_FLAGS), preserved=[])
    elif op in LOGIC:
        ans.update(defined=["PF", "ZF", "SF"], constant={"CF": 0, "OF": 0},
                   undefined=["AF"], preserved=[])
    elif op in ("shl", "shr"):
        ans["preserved"] = []
        ans["conditional"] = {
          "effective_count": "CL & 63",
          "count_zero": {"preserved": list(ALL_FLAGS)},
          "count_nonzero": {"defined": ["CF", "PF", "ZF", "SF"], "undefined": ["AF"]},
          "count_one": {"OF": "MSB(result) xor CF" if op == "shl" else "MSB(original_operand)"},
          "count_gt_one": {"undefined": ["OF"]},
        }
    return ans

def check_rows_and_graph(d, function):
    rows = d["instructions"]
    need(len(rows) == d["instruction_count"] == function["instruction_count"] == 334,
         "all 334 instruction records")
    need(function["name"] == "f11" and function["interval"] == [START, END]
         and d["interval"]["start"] == START and d["interval"]["end"] == END
         and trio(d["interval"]["identity"]) == FRAGMENT
         and function["raw_identity_declared_in_fixed_decoder"] == FRAGMENT,
         "fixed complete function interval and hash")
    need(d["source_binding"]["source_calls"] == 0 and d["source_binding"]["saved_frame_allocation"] == 1712,
         "original no-CALL/frame scope")
    exact = {"push": {"55"}, "sub": {"4881ecb0060000"}, "cmp": {"4839c8", "4883f940"},
             "and": {"4821c8", "4883e001"}, "or": {"4809c8"}, "xor": {"4831c8"},
             "add": {"4801c8"}, "test": {"4885c0", "f6c207"}, "setb": {"0f92c0"},
             "setbe": {"0f96c0"}, "sete": {"0f94c0"}, "setne": {"0f95c0"},
             "movzbl": {"0fb6c0"}, "shl": {"48d3e0"}, "shr": {"48d3e8"},
             "cmpxchg": {"f0480fb10a"}, "mfence": {"0faef0"},
             "leave": {"c9"}, "ret": {"c3"}, "ud2": {"0f0b"}}
    allowed = ARITH | LOGIC | PRESERVE | TERMINAL | {"shl", "shr", "cmpxchg"}
    by, fragments, cursor = {}, [], START
    for row in rows:
        tick()
        at = bounded_int(row["text_offset"], START, END - 1, "raw offset")
        size = bounded_int(row["size"], 1, 15, "raw size")
        hx, op = row["raw_hex"], row["mnemonic"]
        need(row["function"] == "f11" and at == cursor and at not in by
             and row["next_offset"] == at + size and at + size <= END,
             "whole contiguous unique raw records")
        need(type(hx) is str and re.fullmatch(r"(?:[0-9a-f]{2}){1,15}", hx),
             "canonical bounded raw bytes")
        code = bytes.fromhex(hx)
        need(len(code) == size and op in allowed and row["flags"] == expected_flags(op),
             "independent raw/flag profile")
        if op in exact:
            need(hx in exact[op], "fixed opcode form: " + op)
        elif op == "mov":
            need(code[:2] in (b"\x48\x89", b"\x48\x8b") and size in (3, 4, 7)
                 and row["operand_width"] == 64, "flag-preserving MOV opcode")
        elif op == "movabs":
            need(code[:2] == b"\x48\xb8" and size == 10 and row["operand_width"] == 64,
                 "flag-preserving MOVABS opcode; immediate not evaluated")
        else:
            need(op in ("je", "jb", "jmp"), "only explicit branch forms remain")
        if op in ARITH | LOGIC | {"shl", "shr", "cmpxchg"}:
            width = 8 if hx == "f6c207" else 64
            need(row["operand_width"] == width, "flag-generator width")
        if op in READS:
            need(type(row["condition"]) is dict and row["condition"]["flags_read"] == READS[op],
                 "all explicit CF/ZF reads")
        else:
            need(row["condition"] is None, "no hidden flag consumer")
        if op in ("shl", "shr"):
            left, right = row["operands"]
            need(left["kind"] == right["kind"] == "register"
                 and left["name"] == left["parent"] == "rax" and left["width"] == 64
                 and left["access"] == "conditional_read_write"
                 and right["name"] == "cl" and right["parent"] == "rcx" and right["width"] == 8
                 and right["bit_offset"] == 0 and right["access"] == "read", "64-bit CL shift classes")
        if hx == "f6c207":
            need(at == 19790 and row["operands"][0]["name"] == "dl"
                 and row["operands"][0]["bit_offset"] == 0
                 and row["operands"][1]["raw_hex"] == "07", "low byte TEST with unsigned immediate")
        by[at] = row
        fragments.append(code)
        cursor += size
    full = b"".join(fragments)
    need(cursor == END and identity(full) == FRAGMENT
         and full.hex() == function["raw_hex"], "whole 1919-byte fragment equality")
    preds, succs, edges = {at: [] for at in by}, {at: [] for at in by}, []
    def add(at, target, kind):
        internal = type(target) is int
        if internal:
            need(target in by and target > at, "this fixed graph is strictly forward")
            preds[target].append(at)
            succs[at].append(target)
        edges.append({"from": at, "to": target, "kind": kind, "normal_internal": internal})
    for at, row in by.items():
        op, nxt, code = row["mnemonic"], row["next_offset"], bytes.fromhex(row["raw_hex"])
        target = None
        if op in ("je", "jb", "jmp"):
            if op == "jmp":
                need(len(code) == 5 and code[0] == 0xe9, "JMP rel32")
                start, width = 1, 4
            elif op == "jb":
                need(len(code) == 2 and code[0] == 0x72, "JB rel8")
                start, width = 1, 1
            elif len(code) == 2:
                need(code[0] == 0x74, "JE rel8")
                start, width = 1, 1
            else:
                need(len(code) == 6 and code[:2] == b"\x0f\x84", "JE rel32")
                start, width = 2, 4
            disp = int.from_bytes(code[start:], "little", signed=True)
            target = nxt + disp
            need(len(row["operands"]) == 1 and row["operands"][0]["kind"] == "relative_target"
                 and row["operands"][0]["text_offset"] == target, "raw relative target")
            enc = row["operands"][0]["encoding"]
            need(enc["raw_hex"] == code[start:].hex() and enc["signed_value"] == disp
                 and enc["unsigned_value"] == int.from_bytes(code[start:], "little")
                 and enc["encoded_width"] == 8 * width and enc["operation_width"] == 64
                 and enc["interpretation"] == "sign_extend", "lossless rel8/rel32 metadata")
        control = {"kind": "fallthrough", "target": None, "fallthrough": nxt, "trap": None,
                   "call_fallthrough_requires_normal_return": False}
        if op == "ret":
            control.update(kind="return", fallthrough=None)
            add(at, "return_to_caller", "return")
        elif op == "ud2":
            control.update(kind="trap", fallthrough=None, trap="#UD")
            add(at, "#UD", "trap")
        elif op == "jmp":
            control.update(kind="direct_jump", target=target, fallthrough=None)
            add(at, target, "direct_jump")
        elif op in ("je", "jb"):
            control.update(kind="conditional_branch", target=target)
            add(at, target, "conditional_branch")
            add(at, nxt, "fallthrough")
        else:
            add(at, nxt, "fallthrough")
        need(row["control"] == control, "complete control metadata from saved raw bytes")

    need(len(edges) == 344 and sum(e["normal_internal"] for e in edges) == 334,
         "whole exact 344-edge partition")
    keys = [(e["from"], e["to"], e["kind"]) for e in edges]
    need(len(set(keys)) == 344, "no duplicate graph edge")
    graph = d["graph"]
    saved_keys = []
    for edge in graph["edges"]:
        if type(edge["to"]) is int:
            need(edge["coverage"] == "within_full_function" and edge["target_decoded_here"] is True,
                 "saved complete internal edge")
        else:
            need(edge["target_decoded_here"] is False, "saved architectural endpoint")
            if edge["to"] == "return_to_caller":
                need(edge["kind"] == "return" and edge["coverage"] == "architectural_return_boundary"
                     and edge["return_address_and_CET_validity_proved"] is False,
                     "RET remains unqualified")
            else:
                need(edge["to"] == "#UD" and edge["kind"] == "trap"
                     and edge["coverage"] == "architectural_trap_boundary", "UD2 remains an endpoint")
        saved_keys.append((edge["from"], edge["to"], edge["kind"]))
    need(len(saved_keys) == len(set(saved_keys)) == 344 and set(saved_keys) == set(keys)
         and function["all_reconstructed_edges"] == edges, "every original and flags-saved edge")
    need(graph["entry"] == function["entry"] == START
         and graph["edge_count"] == 344 and graph["normal_internal_edge_count"] == 334
         and graph["terminal_edge_count"] == 10 and graph["machine_calls"] == 0
         and function["normal_internal_edges"] == 334, "entry and full graph counts")
    need([at for at, r in by.items() if r["mnemonic"] == "ret"] == graph["returns"] == RETURNS
         and [at for at, r in by.items() if r["mnemonic"] == "ud2"] == graph["traps"] == TRAPS,
         "complete three RET and seven UD2 records")
    need(set(graph["predecessors"]) == {str(at) for at in by}, "whole predecessor table")
    for at in by:
        need(len(preds[at]) == len(set(preds[at])) and len(succs[at]) == len(set(succs[at]))
             and graph["predecessors"][str(at)] == sorted(preds[at]),
             "complete node predecessor/successor relation")
        need(not preds[at] if at == START else bool(preds[at]),
             "unique root and reachable forward-DAG induction")
    need(graph["entry_has_no_internal_predecessor"] is True
         and graph["syntactically_reachable_instruction_count"] == 334
         and function["structurally_reachable_offsets"] == list(by),
         "all 334 structural nodes with no path-feasibility filtering")
    return by, preds, succs, {
      "whole_raw_identity": FRAGMENT, "instructions": 334, "CFG_edges": 344,
      "normal_internal_edges": 334, "returns": list(RETURNS), "UD2": list(TRAPS),
      "strictly_forward_saved_CFG": True, "normal_instruction_completion_assumed": True,
      "raw_bytes_redecoded_as_general_ISA": False,
    }

def expected_origin(at, flag, kind, condition, constant=None):
    where = "entry" if at is None else str(at)
    return {"token": "f11:" + where + ":" + flag + ":" + kind + ":" + condition,
            "function": "f11", "flag": flag, "writer_offset": at, "kind": kind,
            "condition": condition, "constant_value": constant,
            "is_defined": kind in ("DEFINED", "CONSTANT")}

def classify_origins(by):
    """Declarative certificate rules, not an iterative analysis or value evaluator."""
    catalog, rules, seed = {}, {}, {}
    def add(at, flag, kind, condition, constant=None):
        record = expected_origin(at, flag, kind, condition, constant)
        token = record["token"]
        need(token not in catalog, "unique origin descriptor")
        catalog[token] = record
        return token
    for flag in FLAGS:
        seed[flag] = {add(None, flag, "UNKNOWN_ENTRY", "entry")}
    for at, row in by.items():
        op = row["mnemonic"]
        if op in TERMINAL:
            rules[at] = None
            continue
        rule = {}
        for flag in FLAGS:
            generated, preserve = set(), False
            if op == "cmpxchg":
                generated.add(add(at, flag, "UNKNOWN_CAS_FALLTHROUGH", "normal_completion"))
            elif op in ARITH:
                generated.add(add(at, flag, "DEFINED", "normal"))
            elif op in LOGIC:
                generated.add(add(at, flag, "CONSTANT" if flag == "CF" else "DEFINED",
                                  "normal", 0 if flag == "CF" else None))
            elif op in ("shl", "shr"):
                preserve = True
                generated.add(add(at, flag, "DEFINED", "effective_count_1"))
                generated.add(add(at, flag, "DEFINED", "effective_count_2_to_63"))
            else:
                need(op in PRESERVE, "explicit preserving operation")
                preserve = True
            rule[flag] = (preserve, generated)
        rules[at] = rule
    return catalog, rules, seed

def token_state(value, catalog, label):
    if value is None:
        return None
    need(type(value) is dict and set(value) == set(FLAGS), "two tracked flags: " + label)
    out = {}
    for flag in FLAGS:
        items = value[flag]
        need(type(items) is list and items == sorted(set(items)) and items,
             "nonempty canonical origin set: " + label)
        need(all(token in catalog and catalog[token]["flag"] == flag for token in items),
             "valid catalog origin: " + label)
        out[flag] = set(items)
    return out

def all_defined(tokens, catalog):
    need(tokens, "nonempty definedness query")
    return all(catalog[token]["is_defined"] is True for token in tokens)

def review_saved_states(function, by, preds, succs):
    catalog, rules, seed = classify_origins(by)
    need(len(catalog) == 136 and function["origin_catalog"] ==
         [catalog[k] for k in sorted(catalog)], "complete independently specified 136-origin catalog")
    need(function["tracked_flags"] == list(FLAGS) and function["untracked_flags"] == ["PF", "AF", "SF", "OF"],
         "two-flag theorem boundary")
    need(token_state(function["entry_tracked_flags_unknown"], catalog, "entry") == seed,
         "arbitrary entry flags retained")
    rows = function["states"]
    need(len(rows) == 334 and [x["offset"] for x in rows] == list(by), "all 334 saved states")
    saved = {}
    for s in rows:
        at = s["offset"]
        r = by[at]
        need(s["mnemonic"] == r["mnemonic"] and s["size"] == r["size"] and s["raw_hex"] == r["raw_hex"]
             and s["structurally_reachable"] is True
             and s["predecessors"] == preds[at] and s["successors"] == succs[at],
             "whole saved state ownership/edges")
        before = token_state(s["incoming_origins"], catalog, "incoming")
        after = token_state(s["outgoing_origins"], catalog, "outgoing")
        need(before is not None, "all fixed nodes structurally reachable")
        saved[at] = (before, after, s)
    equations = []
    for at, row in by.items():
        tick()
        before, after, s = saved[at]
        joined = {flag: set(seed[flag]) if at == START else set() for flag in FLAGS}
        for parent in preds[at]:
            parent_out = saved[parent][1]
            need(parent_out is not None, "no propagation from architectural terminal")
            for flag in FLAGS:
                joined[flag].update(parent_out[flag])
        need(before == joined, "whole saved may-union equation at " + str(at))
        must_before = {flag: all_defined(before[flag], catalog) for flag in FLAGS}
        for flag in FLAGS:
            contributors = [all_defined(saved[parent][1][flag], catalog) for parent in preds[at]]
            if at == START:
                contributors.append(all_defined(seed[flag], catalog))
            need(contributors and must_before[flag] == all(contributors),
                 "must-defined over every predecessor and entry")
        need(type(s["incoming_must_defined"]) is dict
             and all(type(s["incoming_must_defined"].get(f)) is bool for f in FLAGS)
             and s["incoming_must_defined"] == must_before, "saved incoming must bits")
        if rules[at] is None:
            need(after is None and s["outgoing_must_defined"] is None and not succs[at],
                 "RET/UD2 stops every outgoing state")
        else:
            expected = {}
            for flag in FLAGS:
                preserve, generated = rules[at][flag]
                expected[flag] = generated | (before[flag] if preserve else set())
            need(after == expected, "saved local kill/gen/preserve equation at " + str(at))
            wanted = {flag: all_defined(after[flag], catalog) for flag in FLAGS}
            need(type(s["outgoing_must_defined"]) is dict
                 and all(type(s["outgoing_must_defined"].get(f)) is bool for f in FLAGS)
                 and s["outgoing_must_defined"] == wanted, "saved outgoing must bits")
        equations.append({"offset": at, "incoming_origin_counts": {f: len(before[f]) for f in FLAGS},
                          "outgoing_origin_counts": None if after is None else {f: len(after[f]) for f in FLAGS},
                          "may_union_and_transfer_equal": True, "all_predecessor_must_equal": True})
    expected_pairs = [(at, flag) for at, row in by.items() for flag in READS.get(row["mnemonic"], [])]
    consumers = function["consumers"]
    need(len(consumers) == len(expected_pairs) == 25 and len({at for at, _ in expected_pairs}) == 23
         and [(c["offset"], c["flag"]) for c in consumers] == expected_pairs,
         "all exact 23 consuming sites and 25 flag reads")
    certificates = []
    for c in consumers:
        at, flag = c["offset"], c["flag"]
        before, _, s = saved[at]
        need(c["function"] == "f11" and c["mnemonic"] == by[at]["mnemonic"]
             and c["status"] == "MUST_DEFINED" and c["must_defined"] is True
             and s["incoming_must_defined"][flag] is True, "every saved consumer is must-defined")
        tokens = sorted(before[flag])
        need(c["origins"] == [catalog[t] for t in tokens] and len(tokens) == 1,
             "whole unique actual consuming origin")
        need(len(preds[at]) == 1, "fixed corpus consumer has one complete predecessor")
        writer = preds[at][0]
        preserve, generated = rules[writer][flag]
        need(not preserve and generated == set(tokens) and by[writer]["next_offset"] == at
             and by[writer]["mnemonic"] in {"cmp", "test"},
             "actual adjacent CMP/TEST kills earlier sources")
        need(c["exact_writer_offsets"] == [writer]
             and c["all_predecessor_origin_sets"] == [{"offset": writer, "origins": sorted(saved[writer][1][flag])}],
             "all predecessor origins independently accounted for")
        # The complete backward certificate is one node here: its sole predecessor
        # kills earlier origins and generates precisely the saved singleton.
        need(c["backward_search_equals_forward"] is True and c["backward_nodes"] == [at],
             "exact saved backward kill/gen certificate without replaying the search")
        need(c["witnesses"] == [{"origin": tokens[0], "offsets": [writer, at],
              "interpretation": "Conservative origin-preserving graph path only, not an input-feasible CPU trace."}],
             "complete two-node saved origin witness")
        need(at in succs[writer] and c["flag_value_or_branch_feasibility_proved"] is False,
             "saved witness is only a CFG path")
        certificates.append({"site": at, "mnemonic": by[at]["mnemonic"], "flag": flag,
                             "writer": writer, "writer_raw_hex": by[writer]["raw_hex"],
                             "consumer_raw_hex": by[at]["raw_hex"], "origin": tokens[0],
                             "backward_certificate_nodes": [at], "witness": [writer, at]})
    need(function["failures"] == [] and function["every_fixed_point_equation_checked"] is True
         and function["backward_origin_checks"] == 25, "saved fixed-point and consumer result")
    bounded_int(function["dataflow_work_steps"], 334, 200000, "original solver work metadata")
    return catalog, rules, saved, {
      "complete_state_equations": equations, "state_count": 334, "origin_catalog_count": 136,
      "consumer_sites": 23, "CF_ZF_reads": 25, "complete_consumer_certificates": certificates,
      "saved_backward_certificate_nodes_checked": 25,
      "new_worklist_or_backward_search_calls": 0,
      "least_fixed_point_reexecution": False,
      "argument": "The saved strictly forward CFG and exact entry/merge/transfer equations determine each saved state in offset order; each actual consumer additionally has a complete one-node backward certificate and an adjacent kill/gen writer.",
    }

def review_boundaries(p, by, saved, rules, catalog):
    fn = p["function"]
    need([at for at, r in by.items() if r["mnemonic"] in ("shl", "shr")] == SHIFTS,
         "all six actual 64-bit shifts")
    shifts = fn["shifts"]
    need(len(shifts) == 6 and [r["offset"] for r in shifts] == SHIFTS, "all saved shift records")
    checked_shifts = []
    for row in shifts:
        at = row["offset"]
        before, after, s = saved[at]
        need(row["mnemonic"] == by[at]["mnemonic"] and row["operand_width"] == 64
             and row["effective_count"] == "CL & 63"
             and row["kept_classes"] == {"zero": [0], "one": [1], "many_inclusive": [2, 63]}
             and row["CF_ZF_zero"] == "preserve every incoming origin"
             and row["CF_ZF_nonzero"] == "new defined origins for both one and 2..63 classes"
             and row["all_nonzero_effective_counts_below_operand_width"] is True
             and row["value_guard_filtering"] is False
             and row["untracked_flags_note"] ==
             "PF/AF/SF/OF are outside this theorem; no conclusion about their values or definition is exported.",
             "complete count-zero/one/many scope")
        need(row["incoming"] == s["incoming_origins"] and row["outgoing"] == s["outgoing_origins"],
             "whole saved shift states")
        for flag in FLAGS:
            preserve, generated = rules[at][flag]
            need(preserve and len(generated) == 2 and after[flag] == before[flag] | generated
                 and {catalog[t]["condition"] for t in generated} ==
                 {"effective_count_1", "effective_count_2_to_63"},
                 "zero preserves complete incoming set and neither nonzero class is dropped")
        checked_shifts.append({"offset": at, "raw_hex": by[at]["raw_hex"],
             "count_classes": row["kept_classes"], "all_origins_preserved_for_count_zero": True,
             "nonzero_CF_ZF_defined": True, "PF_AF_SF_OF_not_in_theorem": True})
    need(len(fn["CAS_boundaries"]) == 1, "one saved CAS boundary")
    cas = fn["CAS_boundaries"][0]
    need(by[19811]["raw_hex"] == "f0480fb10a" and by[19811]["mnemonic"] == "cmpxchg"
         and by[19811]["next_offset"] == 19816 and cas["offset"] == 19811
         and cas["normal_fallthrough"] == 19816 and cas["all_six_arithmetic_flags_assumed"] == "UNKNOWN"
         and cas["tracked_flags"] == list(FLAGS) and cas["untracked_flags"] == ["PF", "AF", "SF", "OF"]
         and cas["atomic_effects_or_normal_completion_proved"] is False,
         "conditional normal CAS, all flag values forgotten")
    need(cas["incoming"] == saved[19811][2]["incoming_origins"]
         and cas["outgoing"] == saved[19811][2]["outgoing_origins"], "whole CAS states")
    after_cas = saved[19811][1]
    for flag in FLAGS:
        need(len(after_cas[flag]) == 1 and not rules[19811][flag][0]
             and all(catalog[t]["kind"] == "UNKNOWN_CAS_FALLTHROUGH"
                     and catalog[t]["is_defined"] is False for t in after_cas[flag])
             and after_cas[flag].isdisjoint(saved[19811][0][flag]),
             "tracked CAS origins are fresh unknown, not preserved")
    untouched = [at for at in by if 19816 <= at <= 19837]
    need(untouched == [19816, 19823, 19830, 19837]
         and all(saved[at][0] == after_cas for at in untouched),
         "unknown CAS flags survive the three moves until the fresh comparison")
    need(by[19837]["mnemonic"] == "cmp" and by[19860]["mnemonic"] == "test"
         and saved[19840][2]["incoming_must_defined"]["ZF"] is True
         and saved[19863][2]["incoming_must_defined"]["ZF"] is True,
         "fresh post-CAS ZF for SETE and JE")
    need(by[19879]["raw_hex"] == "0faef0" and by[19879]["mnemonic"] == "mfence"
         and saved[19879][0] == saved[19879][1], "normal MFENCE preserves modeled origins")
    terminals = fn["terminals"]
    expected_offsets = sorted(RETURNS + TRAPS)
    need(len(terminals) == 10 and [r["offset"] for r in terminals] == expected_offsets,
         "all architectural endpoints")
    for row in terminals:
        at = row["offset"]
        need(row["mnemonic"] == by[at]["mnemonic"] and row["incoming"] == saved[at][2]["incoming_origins"]
             and row["outgoing"] is None and row["normal_successors"] == []
             and row["actual_return_validity_or_trap_unreachability_proved"] is False,
             "terminal flags are saved but no successor or return validity is inferred")
    cases = p["data_controls"]["cases"]
    wanted = [
      ("CMP metadata omits CF definition", "independent flag annotation"),
      ("shift metadata drops zero-count preservation", "independent flag annotation"),
      ("SETBE metadata hides its CF read", "independent flag annotation"),
      ("short JE metadata enters a non-boundary byte", "complete raw-reconstructed control record"),
      ("defined-plus-unknown join is not must-defined", "unknown origin cannot satisfy must-defined"),
      ("unknown zero-count shift remains possible", "unknown origin cannot satisfy must-defined"),
      ("CAS followed by a flag read needs a fresh writer", "unknown origin cannot satisfy must-defined"),
    ]
    need(p["data_controls"]["count"] == 7 and len(cases) == 7
         and [(x["name"], x["reason"]) for x in cases] == wanted
         and all(x["result"] == "REJECT" for x in cases), "seven saved refusal outcomes, not rerun")
    return {"shifts": checked_shifts, "normal_CAS": {
        "offset": 19811, "raw_hex": "f0480fb10a", "normal_fallthrough": 19816,
        "all_six_flags_assumed_unknown": True, "tracked_flag_equations_checked": ["CF", "ZF"],
        "unknown_until_fresh_CMP": untouched, "new_ZF_writer_reads": [[19837, 19840], [19860, 19863]],
        "atomic_memory_effects_or_normal_completion_proved": False},
      "normal_MFENCE_offset": 19879, "normal_MFENCE_preserves_tracked_origins": True,
      "all_terminals_checked": expected_offsets, "saved_refusal_records": cases,
      "new_refusal_control_invocations": 0}

def main():
    install_limits()
    phase, created, completed = "preflight", False, []
    try:
        need(sys.platform == "linux" and sys.implementation.name == "cpython"
             and sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode
             and sys.flags.optimize == 0 and __debug__, "fixed isolated CPython invocation")
        need(len(sys.argv) == 1 and sys.argv[0] == str(SELF) and Path(__file__) == SELF,
             "fixed new reader path and no arguments")
        need(set(os.environ) == {"PATH", "LC_ALL"}
             and os.environ["PATH"] == "/usr/local/bin:/usr/bin:/bin"
             and os.environ["LC_ALL"] == "C", "cleared fixed environment")
        need(os.umask(0o077) == 0o077, "restrictive inherited umask")
        for parent in (Path("/"), Path("/tmp")):
            st = os.lstat(parent)
            need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), "fixed real parent directories")
        regular_path(ROOT, directory=True)
        regular_path(ROOT / "inputs", directory=True)
        need(not os.path.lexists(OUT), "fresh unique review output directory")
        os.mkdir(OUT, 0o700)
        created = True
        regular_path(OUT, directory=True)
        own_raw, own_before = whole(SELF)
        need(len(INPUT_LIST) == 31 and len(INPUT_MAP) == 31
             and len({x["file"] for x in INPUT_LIST}) == 31, "fixed complete input set")
        raw, before, data = {}, {}, {}
        phase = "whole_inputs"
        for entry in INPUT_LIST:
            tick()
            role, file = entry["role"], entry["file"]
            need(re.fullmatch(r"[A-Za-z0-9_.-]+", file) is not None, "fixed single-component input path")
            payload, record = whole(ROOT / "inputs" / file, entry)
            need(all(x < 128 for x in payload), "whole fixed ASCII inputs")
            raw[role], before[role] = payload, record
            if file.endswith(".json") or role in ("stdout", "prior_stdout", "archive_stdout"):
                data[role] = strict_json(payload)
        need(sum(len(x) for x in raw.values()) == 1965872, "whole fixed input byte sum")
        completed.append("31_complete_input_identities")
        phase = "originals"
        originals = review_originals(raw, data)
        completed.append("whole_original_flags_decoder_receipts_and_streams")
        phase = "packet_and_custody"
        packet = review_packet(raw, data)
        completed.append("whole_20_leaf_packet_15_payload_and_gzip_transport_identities")
        phase = "raw_graph"
        function = data["report"]["function"]
        by, preds, succs, graph_result = check_rows_and_graph(data["prior_decoder"], function)
        completed.append("all_334_raw_rows_and_344_edges")
        phase = "saved_equations_and_certificates"
        catalog, rules, saved, equations = review_saved_states(function, by, preds, succs)
        completed.append("all_334_saved_equations_and_25_consumer_certificates")
        phase = "shift_CAS_terminal_boundaries"
        boundaries = review_boundaries(data["report"], by, saved, rules, catalog)
        completed.append("six_shifts_CAS_and_ten_architectural_endpoints")
        phase = "whole_afterreads"
        after = []
        for entry in INPUT_LIST:
            tick()
            payload, record = whole(ROOT / "inputs" / entry["file"], entry)
            need(payload == raw[entry["role"]] and record == before[entry["role"]],
                 "complete current input before/after equality")
            after.append({"role": entry["role"], **record})
        source_after, own_after = whole(SELF, trio(own_before))
        need(source_after == own_raw and own_after == own_before, "complete reader source afterread")
        after.append({"role": "reviewer_source", **own_after})
        need(len(after) == 32, "all 31 fixed files plus own source afterread")
        completed.append("32_complete_afterreads")
        phase = "report"
        report = {
          "schema": "heptakernel.f11-flags-independent-saved-review.v1",
          "status": "COMPLETE_SAVED_ORIGIN_EQUATIONS_AND_ORIGINAL_CUSTODY_VERIFIED",
          "passed": True, "requires_original_successful_terminal_and_empty_stderr_and_no_failure_marker": True,
          "method": trio(own_before), "fixed_inputs": {r: pin(r) for r in INPUT_MAP},
          "originals": originals, "packet": packet, "raw_graph": graph_result,
          "saved_equations": equations, "boundaries": boundaries,
          "original_analysis_work_steps_metadata": function["dataflow_work_steps"],
          "normal_flow_premises": list(PREMISES),
          "whole_input_files": 31, "whole_input_bytes": 1965872,
          "whole_afterread_files": 32, "whole_postreads": after, "whole_postreads_equal": True,
          "completed_stages": completed, "scope": SCOPE,
        }
        output_id = write_new("review-report.json", json_bytes(report))
        need(not os.path.lexists(OUT / "failure.json"), "no independent failure marker")
        phase = "terminal_stdout"
        summary = {"schema": "heptakernel.f11-flags-independent-saved-terminal.v1",
                   "status": report["status"], "report": output_id,
                   "counts": {"rows": 334, "bytes": 1919, "edges": 344, "catalog": 136,
                              "saved_states": 334, "sites": 23, "reads": 25, "shifts": 6,
                              "CAS": 1, "terminals": 10, "author_refusal_records": 7},
                   "whole_afterreads": 32, "scope": SCOPE,
                   "requires_original_exit_zero_and_empty_stderr_and_no_failure": True}
        full_stream(1, json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n")
        return 0
    except BaseException as error:
        first = {"schema": "heptakernel.f11-flags-independent-saved-failure.v1", "status": "FAIL",
                 "phase": phase, "error_type": type(error).__name__, "message": str(error)[:2048],
                 "complete_message_identity": identity(str(error).encode("utf-8")),
                 "traceback": traceback.format_exc()[:16384], "completed_stages": completed,
                 "any_existing_success_report_is_not_authoritative": True, "scope": SCOPE}
        try:
            if not created:
                os.mkdir(OUT, 0o700)
                created = True
            write_new("failure.json", json_bytes(first))
        except BaseException as retention:
            try:
                full_stream(2, ("failure-retention-error: " + str(retention)[:2048] + "\n").encode("utf-8"))
            except BaseException:
                pass
        try:
            full_stream(2, (first["traceback"] + "\n").encode("utf-8"))
        except BaseException:
            pass
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
