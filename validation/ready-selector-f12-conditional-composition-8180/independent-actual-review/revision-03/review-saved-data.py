# SPDX-License-Identifier: MIT
"""New bounded saved-data review; no author, decoder, proof or target is invoked."""
import base64
from decimal import Decimal
import hashlib
import json
import os
import re
import resource
import shlex
import stat
import struct
import sys
import traceback
from pathlib import Path

ROOT = Path("/tmp/heptakernel-8180-f12-composition-peer-l-01")
OUT = ROOT / "data-03"
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 16 * 1024 * 1024
PINS = json.loads(r'''{
  "pre": {
    "file": "inputs/pre",
    "bytes": 3831708,
    "sha256": "42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe",
    "git_blob": "5aa552d0407f5ffc3aa12d108b6d393dceac3c9f"
  },
  "pre_execution": {
    "file": "inputs/pre_execution",
    "bytes": 47118,
    "sha256": "8a2801e2221969b4709717e949d0068de68b68e5b0ae0a2a649893b23c42a5ac",
    "git_blob": "66c73843a036e3987ce728c925ca4729816c0b82"
  },
  "boundary": {
    "file": "inputs/boundary",
    "bytes": 98566,
    "sha256": "3ebab30e9882f064361cc6d62f049970ecfd197035f9cef6969b10dfdbf42127",
    "git_blob": "d184176c8cf1925673b484e03de719756b36c0b6"
  },
  "boundary_execution": {
    "file": "inputs/boundary_execution",
    "bytes": 120269,
    "sha256": "933989c782cb0badeafc46ac6e5d15bee950c9b746fefda92e988fa696c16911",
    "git_blob": "d36f849e40902f1b692fe60f904a128d6fc4f352"
  },
  "sixshift": {
    "file": "inputs/sixshift",
    "bytes": 85260,
    "sha256": "5306b91ac1990b45a2bbf04d7b27c8668aa7fec765b2104c6e49738f5756c5cf",
    "git_blob": "a460cc1680c01c3caf8c2a716f1733cd60d3762d"
  },
  "sixshift_execution": {
    "file": "inputs/sixshift_execution",
    "bytes": 62247,
    "sha256": "50ea00baf2e62fb5c8b78f7bb5c0259506a4a6939be65f97ac880d7a09cf7f6e",
    "git_blob": "6371ba0e2570d7aaedd4a9faa52cd1dc214b9ac5"
  },
  "sixshift_guards": {
    "file": "inputs/sixshift_guards",
    "bytes": 93119,
    "sha256": "c6500592244f19535fa5fcc97bb1a6b0172fd0705acbdef0514ba803fc99d4b4",
    "git_blob": "f323b1872a9c7f4ae7e4266153f2b53667e51eea"
  },
  "source": {
    "file": "inputs/source",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "file": "inputs/object",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "prefix": {
    "file": "inputs/prefix",
    "bytes": 2384272,
    "sha256": "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "git_blob": "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  },
  "suffix": {
    "file": "inputs/suffix",
    "bytes": 780468,
    "sha256": "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
    "git_blob": "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
  },
  "pre_checker": {
    "file": "inputs/pre_checker",
    "bytes": 79892,
    "sha256": "e56039ffd962ab3cf654ea18a4b2914195f598644a43ec663b09a8417035b6b0",
    "git_blob": "96e5d49200d6e4ab34aa667693a0a68fcaa3c5e2"
  },
  "pre_observer": {
    "file": "inputs/pre_observer",
    "bytes": 24271,
    "sha256": "5e28470b28a24df2f9fa73af4b737dbb7cef7d2820f55d12a55ef3e6581c2532",
    "git_blob": "4717903655ee9823e6758738176a8eb7890d6c0d"
  },
  "boundary_source": {
    "file": "inputs/boundary_source",
    "bytes": 19391,
    "sha256": "7b158cb4d54da6e84ff74df57e6381b4ffb90c2797ca3a36fa2f28320d48067a",
    "git_blob": "935589e1a755220dc5eb64f0ceb027b9bab12a43"
  },
  "sixshift_source": {
    "file": "inputs/sixshift_source",
    "bytes": 17570,
    "sha256": "4da25184c4dd4eee95852459ea4227ef50dfe421667686ea92497c8556b27620",
    "git_blob": "902de56aaa3e02a789eb247712cd92b18552d51c"
  },
  "sixshift_paper": {
    "file": "inputs/sixshift_paper",
    "bytes": 9266,
    "sha256": "dc0167f124b1622af65ae50866bd15423650a91ea5ae8db308cf008636a39bed",
    "git_blob": "a7db5d238b35ee80704be63e3bfe684b2abb3e4f"
  },
  "tail": {
    "file": "inputs/tail",
    "bytes": 136276,
    "sha256": "29a41ae374869d84586ac6545c29cc356518cae5d5477ee0879e6673a869e07a",
    "git_blob": "b1026932c2a4bd447191c7f9217ba13bfc9b5d36"
  },
  "tail_execution": {
    "file": "inputs/tail_execution",
    "bytes": 9456,
    "sha256": "25822bda2360594528ebb95aeca6d36d1d4c011b4a823125ce35f922c0a920bb",
    "git_blob": "224380175c38253f55e1028e82613c6e6c270f2b"
  },
  "tail_source": {
    "file": "inputs/tail_source",
    "bytes": 55185,
    "sha256": "24f411c275ee6e3512cfecf1886638a35e7a53ecfe0c93cd5779e81d14e60154",
    "git_blob": "3d9d5f57236b183f8df47764485b3e2c41935919"
  },
  "primitive": {
    "file": "inputs/primitive",
    "bytes": 8815,
    "sha256": "e084de60c2762414d8f5165bb5aa3b29bfd09af58ade17b8830e1635575a1dcf",
    "git_blob": "522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65"
  },
  "packet:README.md": {
    "file": "packet/README.md",
    "bytes": 5008,
    "sha256": "af45f12cc8680c47bb3dbb78c504e4fb1df72d65561f6ee7fbbbb0fc2c493670",
    "git_blob": "e112a2fd03a21900ee14165269a254f967a6e239"
  },
  "packet:executed-source.py.txt": {
    "file": "packet/executed-source.py.txt",
    "bytes": 77294,
    "sha256": "8fabec01a0aaa150f1556379c514fd52230821331688bbc98ec82abbb9f95d08",
    "git_blob": "6fd415302dee9af02968a5c1d72ee5764579e5e1"
  },
  "packet:frozen-recipe.json": {
    "file": "packet/frozen-recipe.json",
    "bytes": 12801,
    "sha256": "5115ce18a35bb7562743c79089de86e5c2520738871ae21c5483f085aeb3f673",
    "git_blob": "badfd006f341692ba45444218bf510bd1a58e7d1"
  },
  "packet:conditional-composition-report.json": {
    "file": "packet/conditional-composition-report.json",
    "bytes": 400513,
    "sha256": "6f8683de2bac3d850ebba08b16b97a8a86f1b96b8e8504fe55f8781d686a2c26",
    "git_blob": "fa0d83228c193bc43ef337f42e63f390ec4c32aa"
  },
  "packet:original-execution.json": {
    "file": "packet/original-execution.json",
    "bytes": 74049,
    "sha256": "98413ff9fd6121d09fac5f08fca75304888dad4544abf0d93eafc6a282fd849a",
    "git_blob": "c64cfd4eb002a441523137cf02912b697bc7f153"
  },
  "packet:original.stdout": {
    "file": "packet/original.stdout",
    "bytes": 1174,
    "sha256": "fccec49f223f9beae17e38d885fc19b2f936566827868879f99012768f6e6877",
    "git_blob": "9cec6ced8daca03048cf39dba6d1cb4844f0502d"
  },
  "packet:original.stderr": {
    "file": "packet/original.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "packet:retain-original-data.py.txt": {
    "file": "packet/retain-original-data.py.txt",
    "bytes": 11216,
    "sha256": "8a54978b03b0f2b43ba2c2808b38357e6cf6188d8df54349d71ef7c7dd97b9cf",
    "git_blob": "d1075f5ce322703b88d87a33dd203336e5946d40"
  },
  "packet:custody-report.json": {
    "file": "packet/custody-report.json",
    "bytes": 36528,
    "sha256": "b839c5aa0fb5637a9f0d4b981b4bcb6ec3af53e304270d478a2a926e0061b048",
    "git_blob": "94d75acbc2248591581d1f356e5856d26efeb58c"
  },
  "packet:retention.stdout": {
    "file": "packet/retention.stdout",
    "bytes": 483,
    "sha256": "fdf3eaf2a43c9a890c5fd622f24682cbfd166ac82c954b8179d217183db892b7",
    "git_blob": "333981c4e0c1a7a8a5bbcbd55de4872836928efb"
  },
  "packet:retention.stderr": {
    "file": "packet/retention.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "packet:originals.tar.gz.base64.part0001": {
    "file": "packet/originals.tar.gz.base64.part0001",
    "bytes": 524289,
    "sha256": "bd941ecd8f5cfcbca78360c883594c5043f7aae79f8cdef4cc7dc750b7d2acf4",
    "git_blob": "0c4e6580e513fcbf21e6d53454964a1c082c2a89"
  },
  "packet:originals.tar.gz.base64.part0002": {
    "file": "packet/originals.tar.gz.base64.part0002",
    "bytes": 55513,
    "sha256": "df7d749981d120e4cc0741055e3ccc856c6d5987be010238aa049f4d41aa6517",
    "git_blob": "9278650b6ab171686f1f249ee233c7dc697a32b7"
  },
  "packet:archive-remote-readback.json": {
    "file": "packet/archive-remote-readback.json",
    "bytes": 1098,
    "sha256": "0ab6cdea9146f626c9d28f1728373f7bb1c07cd22923b86e247b7b6ad232bddf",
    "git_blob": "1f4905a0bab080b6bc539d6d6aabf2f399085942"
  },
  "actual_READY": {
    "file": "packet/READY.json",
    "bytes": 9209,
    "sha256": "fa5ad5e4dc13ca9c67b3f59bc5f0dbc01ed32861c043f43cd654eddc2735f380",
    "git_blob": "693419b7c272b5b7105fb5b20d0fe46eaebc4723"
  },
  "prior_v1_original": {
    "file": "history/prior-v1-original.json",
    "bytes": 13051,
    "sha256": "c88496be1fc6e7e825abf9133543c5d6c1d946aa7f4935056b894c029139c121",
    "git_blob": "b67e9c50f02d480a7134cb1b8dda8198b4d716d7"
  }
}''')
AUTHOR_ROLES = ["pre","pre_execution","boundary","boundary_execution","sixshift","sixshift_execution","sixshift_guards","source","object","prefix","suffix","pre_checker","pre_observer","boundary_source","sixshift_source","sixshift_paper","tail","tail_execution","tail_source","primitive"]
SCOPE = {
    "saved_data_only": True,
    "author_method_calls": 0,
    "prior_proof_or_decoder_calls": 0,
    "instruction_or_expression_evaluations": 0,
    "author_refusal_controls_reexecuted": 0,
    "target_or_compiler_or_guest_calls": 0,
    "archive_member_execution": 0,
    "archive_decompression": 0,
    "ref_writes": 0,
    "hardware_atomicity_mapping_or_SMP_qualified": False,
    "unconditional_or_whole_kernel_qualified": False
}
STATUS = "INDEPENDENT_COMPLETE_F12_V2_SAVED_DATA_REVIEW_PASS"

def demand(value, label):
    if not value:
        raise ValueError(label)

def exact(a, b, label):
    demand(a == b, label)

def ident(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def trio(record):
    demand(type(record) is dict, "identity envelope must be object")
    v = {k: record[k] for k in ("bytes", "sha256", "git_blob")}
    demand(type(v["bytes"]) is int and v["bytes"] >= 0, "identity byte count")
    demand(type(v["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", v["sha256"]), "SHA256")
    demand(type(v["git_blob"]) is str and re.fullmatch("[0-9a-f]{40}", v["git_blob"]), "Git blob")
    return v

def pin(role):
    return trio(PINS[role])

def no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        demand(key not in out, "duplicate JSON key")
        out[key] = value
    return out

def no_nonfinite(value):
    raise ValueError("nonfinite JSON number")

def parsed(raw):
    # Integers and decimal timing values stay exact; equivalent JSON number spellings compare equal.
    return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates,
                      parse_float=Decimal, parse_constant=no_nonfinite)

def stable(path, wanted=None):
    path = Path(path)
    demand(path.is_absolute(), "absolute read path")
    for item in reversed((path,) + tuple(path.parents)):
        state = os.lstat(item)
        demand(not stat.S_ISLNK(state.st_mode), "no symlink path component")
    before = os.lstat(path)
    demand(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
           and stat.S_IMODE(before.st_mode) == 0o600, "ordinary single-link 0600 data")
    demand(0 <= before.st_size <= MAX_FILE, "bounded complete file")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        data = bytearray()
        while len(data) <= before.st_size:
            part = os.read(fd, min(65536, before.st_size + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        after_fd = os.fstat(fd)
    finally:
        os.close(fd)
    after = os.lstat(path)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    fingerprints = [tuple(getattr(x, k) for k in fields) for x in (before, opened, after_fd, after)]
    demand(len(set(fingerprints)) == 1 and len(data) == before.st_size, "stable whole read")
    raw = bytes(data)
    if wanted is not None:
        exact(ident(raw), trio(wanted), "whole file identity " + path.name)
    return raw

def one(items, predicate, label):
    selected = [x for x in items if predicate(x)]
    demand(len(selected) == 1, label)
    return selected[0]

def graph_edges(records):
    out = set()
    for edge in records:
        demand(type(edge) is dict and type(edge["from"]) is int
               and 0 <= edge["from"] < 100000, "bounded saved edge origin")
        target = edge["to"]
        if type(target) is int:
            demand(0 <= target < 100000, "bounded saved edge target")
        else:
            demand(type(target) is str and target in
                   ("#UD", "return", "return_to_caller", "pre_LOCK_boundary"), "finite boundary token")
            if target == "return_to_caller":
                demand(edge["from"] in (24992, 25032, 25072)
                       and edge.get("kind") == "return"
                       and edge.get("return_address_and_CET_validity_proved") is False,
                       "only original three unqualified architectural RET boundary aliases")
                target = "return"
        pair = (edge["from"], target)
        demand(pair not in out, "no duplicate normalized saved edge")
        out.add(pair)
    return out

def row_edges(row):
    at, c = row["text_offset"], row["control"]
    kind = c["kind"]
    if kind == "fallthrough":
        exact(c["fallthrough"], row["next_offset"], "fallthrough endpoint")
        return {(at, row["next_offset"])}
    if kind in ("conditional_branch", "direct_call"):
        exact(c["fallthrough"], row["next_offset"], "branch/call continuation")
        demand(type(c["target"]) is int, "integer target")
        if kind == "direct_call":
            demand(c["call_fallthrough_requires_normal_return"] is True, "normal callee premise")
        return {(at, c["target"]), (at, row["next_offset"])}
    if kind == "direct_jump":
        demand(type(c["target"]) is int and c["fallthrough"] is None, "direct jump")
        return {(at, c["target"])}
    if kind == "return":
        demand(c["fallthrough"] is None, "return boundary")
        return {(at, "return")}
    demand(kind == "trap" and c["trap"] == "#UD" and c["fallthrough"] is None, "trap boundary")
    return {(at, "#UD")}

def stream(record, key, content_key):
    value = record[key]
    text = value[content_key]
    demand(type(text) is str, "complete embedded stream")
    exact(ident(text.encode("utf-8")), trio(value), "whole embedded stream identity")
    return text

def terminal(value, chunk, code=0):
    demand(value["chunk_id"] == chunk and type(value["exit_code"]) is int
           and value["exit_code"] == code and "session_id" not in value, "original terminal")
    demand(type(value["output"]) is str, "complete original tool output")
    return {"chunk_id": chunk, "exit_code": code,
            "complete_tool_output_identity": ident(value["output"].encode("utf-8"))}

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()

def new_file(path, raw):
    demand(len(raw) <= MAX_FILE, "bounded output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        pos = 0
        while pos < len(raw):
            count = os.write(fd, raw[pos:])
            demand(count > 0, "complete output write")
            pos += count
        os.fsync(fd)
    finally:
        os.close(fd)
    exact(stable(path), raw, "whole new output readback")
    return ident(raw)


def packet_key(name):
    return "packet:" + name

def check_packet_and_originals(raw, data):
    ready = data["actual_READY"]
    report = data[packet_key("conditional-composition-report.json")]
    original = data[packet_key("original-execution.json")]
    recipe = data[packet_key("frozen-recipe.json")]
    old = data["prior_v1_original"]
    members = {x["path"].rsplit("/", 1)[1]: x for x in ready["leaves"]}
    demand(len(members) == len(ready["leaves"]) == 14, "fourteen whole published leaves")
    exact(ready["leaf_count"], 14, "published leaf count")
    exact(ready["leaf_bytes"], sum(x["bytes"] for x in members.values()), "published leaf bytes")
    for name, item in members.items():
        exact(item["mode"], "100644", "published data mode")
        exact(trio(item), pin(packet_key(name)), "every whole READY leaf")
        exact(ident(raw[packet_key(name)]), trio(item), "actual complete published leaf")
    for key, name in (("source", "executed-source.py.txt"), ("recipe", "frozen-recipe.json"),
                      ("original_execution", "original-execution.json"),
                      ("complete_result", "conditional-composition-report.json"),
                      ("complete_stdout", "original.stdout"), ("complete_stderr", "original.stderr")):
        exact(trio(ready[key]), pin(packet_key(name)), "READY complete original binding")
    demand(ready["all_full_Git_readbacks_equal"] is True and ready["failure_marker_absent"] is True,
           "saved packet readback and absence statements")
    exact(original["schema"], "heptakernel.f12-v2-composition-original-execution.v1", "actual original schema")
    exact(original["status"], "ONE_NEW_V2_JOIN_ORIGINAL_EXIT_ZERO_FULL_DATA_RETAINED", "actual original status")
    term = terminal(original["original_terminal"], "6cce20")
    exact(original["original_initial"], original["original_terminal"], "one synchronous original terminal")
    demand(original["initial_and_terminal_same_tool_return"] is True
           and original["session"] is None and original["unique_v2_join_invocations"] == 1
           and original["same_source_retry"] is False and original["failure_marker_absent"] is True,
           "unique actual v2 invocation and marker statement")
    for name, target in (("source", "executed-source.py.txt"), ("recipe", "frozen-recipe.json"),
                         ("complete_report", "conditional-composition-report.json")):
        exact(trio(original[name]), pin(packet_key(target)), "original whole source/result")
    for name in ("stdout", "stderr"):
        text = stream(original, name, "complete_text")
        exact(text.encode("utf-8"), raw[packet_key("original." + name)], "whole external stream")
    exact(raw[packet_key("original.stderr")], b"", "empty complete actual stderr")
    summary = parsed(raw[packet_key("original.stdout")])
    exact(summary["report"], pin(packet_key("conditional-composition-report.json")), "stdout complete result")
    exact(summary["status"], report["status"], "stdout saved status")
    expected_counts = {"CFG_edges": 520, "bytes": 3060, "data_refusal_controls": 8,
                       "event_partitions_per_route": 2, "instructions": 505, "invalid_routes": 5,
                       "original_preproof_preconditions_retained": 11, "pre_event_routes": 2,
                       "pre_transferred": 477, "tail_transferred": 27, "untransferred_LOCK": 1}
    for key, value in expected_counts.items():
        demand(type(summary[key]) is int and summary[key] == value, "original summary count " + key)
    demand(summary["complete_postreads_equal"] is True
           and original["reported_twenty_input_and_method_postreads"] is True
           and report["complete_twenty_input_and_method_postreads_equal"] is True,
           "original twenty-one complete postread statements")
    exact(summary["scope"], report["scope"], "summary scope unchanged")
    exact(trio(report["method"]), pin(packet_key("executed-source.py.txt")), "reported executed method")
    exact(trio(recipe["source"]), pin(packet_key("executed-source.py.txt")), "frozen recipe source")
    exact({x["role"]: trio(x) for x in recipe["whole_inputs"]},
          {r: pin(r) for r in AUTHOR_ROLES}, "frozen twenty whole original inputs")
    exact(report["inputs"], {r: pin(r) for r in AUTHOR_ROLES}, "actual twenty whole input map")
    demand(recipe["input_count"] == 20 and recipe["total_input_bytes"] == 8021882,
           "frozen original input boundary")
    demand(recipe["revision"]["new_first_observation_authorized"] is False,
           "prepared recipe flag is not rewritten into retrospective authority")
    invocation = original["original_begin_record"]["invocation"]
    demand(invocation["shell"] == "/bin/bash" and invocation["login"] is False,
           "actual shell envelope")
    cmd = invocation["cmd"]
    prefix = "umask 077\nset -o noclobber\nexec "
    demand(cmd.startswith(prefix), "actual exclusive stdout shell prefix")
    body, redirects = cmd[len(prefix):].split(" > ", 1)
    exact(shlex.split(body), recipe["wrapped_argv"], "actual command is frozen wrapped argv")
    exact(shlex.split(redirects),
          [recipe["outputs"]["stdout"], "2>", recipe["outputs"]["stderr"]], "actual exact stream paths")
    exact(invocation["workdir"], str(Path(recipe["outputs"]["fresh_directory"]).parent), "actual cwd")
    demand(len(original["complete_report_transports"]) == 3, "complete saved transport partition")
    cursor = 0
    for item in original["complete_report_transports"]:
        need_id = item["output_definition"]
        demand(item["complete_original_output_reconstructible"] is True
               and item["original_tool_metadata_without_output"]["exit_code"] == 0,
               "complete original read transport")
        exact(need_id["artifact"], pin(packet_key("conditional-composition-report.json")), "transport artifact")
        demand(need_id["start"] == cursor and need_id["end"] > cursor, "contiguous transport")
        piece = raw[packet_key("conditional-composition-report.json")][cursor:need_id["end"]]
        exact(ident(piece), need_id["complete_output_identity"], "complete original read slice")
        cursor = need_id["end"]
    exact(cursor, 400513, "all actual report transport bytes")
    demand(old["status"] == "FAILED_NO_SUCCESS_REPORT" and old["attempt"] == 1,
           "first v1 failure remains failure")
    terminal(old["original_terminal"], "cfc258", 1)
    exact(old["original_initial"], old["original_terminal"], "v1 one original terminal")
    demand(old["checker_same_version_reruns"] == 0 and old["originals"]["report"]["present"] is False,
           "no invented v1 report or retry")
    exact(old["launch"]["source"], "983301bc5b8bc27bc039519e49d769c7684ec7b8", "unchanged failed source")
    for name in ("stdout", "stderr", "failure"):
        record = old["originals"][name]
        demand(record["present"] is True, "preserved original failed bytes")
        exact(ident(record["text"].encode("utf-8")), trio(record), "complete prior failure bytes")
    demand(old["originals"]["stdout"]["text"] == ""
           and old["originals"]["stderr"]["bytes"] == 930
           and old["post_failure_input_readback"]["status"] == "NOT_OBSERVED_EXECUTOR_TRANSPORT_UNAVAILABLE",
           "failed-version unread postreads not promoted")
    first_failure = parsed(old["originals"]["failure"]["text"].encode())
    demand(first_failure["status"] == "FAIL"
           and first_failure["error"] == "same full-u64 helper contract retained", "exact prior schema failure")
    history = original["retained_history"]["original_v1_failure"]
    demand(history["terminal"] == "cfc258" and history["exit_code"] == 1 and history["rerun"] is False,
           "actual original retains failed predecessor")
    exact(history["record"], pin("prior_v1_original")["git_blob"], "prior original identity")
    return {"original_terminal": term, "original_author_calls": 1, "original_postread_file_count": 21,
            "original_full_stdout_identity": pin(packet_key("original.stdout")),
            "original_full_stderr_identity": pin(packet_key("original.stderr")),
            "prior_failure_terminal": "cfc258", "prior_failure_still_failed": True,
            "prior_failure_postreads_not_observed": True, "packet_whole_leaves": 14,
            "packet_whole_leaf_bytes": ready["leaf_bytes"], "whole_report_transport_bytes": cursor}


def check_retention(raw, data):
    c = data[packet_key("custody-report.json")]
    original = data[packet_key("original-execution.json")]
    remote = data[packet_key("archive-remote-readback.json")]
    demand(c["status"] == "WHOLE25_ORIGINAL_DATA_FILES_AND_RESULT_RETAINED"
           and c["original_files"] == 25 and c["original_payload_bytes"] == 8513664,
           "complete original retention inventory")
    demand(c["complete_postreads_equal"] is True and c["original_failure_marker_absent"] is True
           and c["unique_v2_original_terminal_reference"] == "6cce20", "retention completion statements")
    source_roles = {"input:" + r: r for r in AUTHOR_ROLES}
    source_roles.update({"checker": packet_key("executed-source.py.txt"),
                         "recipe": packet_key("frozen-recipe.json"),
                         "report": packet_key("conditional-composition-report.json"),
                         "stdout": packet_key("original.stdout"), "stderr": packet_key("original.stderr")})
    before = {x["role"]: x for x in c["inventory"]}
    after = {x["role"]: x for x in c["complete_original_file_postreads"]}
    demand(len(before) == len(c["inventory"]) == len(after) == 25
           and set(before) == set(after) == set(source_roles), "twenty-five unique retained roles")
    members = set()
    for key, role in source_roles.items():
        b, a = before[key], after[key]
        exact(trio(b), pin(role), "retained member whole identity")
        exact(trio(a), pin(role), "original retention postread identity")
        demand(b["mode"] == a["mode"] == "0600" and a["complete_postread_equal"] is True,
               "retained member data mode/postread")
        exact(a["member"], b["member"], "member stable")
        demand(b["member"] not in members, "unique retained member name")
        members.add(b["member"])
    exact(sum(x["bytes"] for x in before.values()), 8513664, "all original payload bytes")
    retention = original["independent_retention"]
    terminal(retention["original_terminal"], "a8877c")
    exact(retention["original_initial"], retention["original_terminal"], "one retention terminal")
    exact(trio(retention["report"]), pin(packet_key("custody-report.json")), "whole retention report")
    for name in ("stdout", "stderr"):
        text = stream(retention, name, "complete_text")
        exact(text.encode(), raw[packet_key("retention." + name)], "retention complete stream")
    demand(raw[packet_key("retention.stderr")] == b"", "empty retention stderr")
    exact(parsed(raw[packet_key("retention.stdout")])["report"],
          pin(packet_key("custody-report.json")), "retention terminal summary")
    exact(trio(c["new_archiver"]), pin(packet_key("retain-original-data.py.txt")), "archiver data identity")
    encoded = b""
    demand(len(c["base64_parts"]) == 2, "exact two transport parts")
    for i, p in enumerate(c["base64_parts"], 1):
        key = packet_key("originals.tar.gz.base64.part%04d" % i)
        value = raw[key]
        demand(value.endswith(b"\n") and b"\n" not in value[:-1], "one terminal LF in base64 part")
        exact(trio(p), pin(key), "whole part provenance")
        exact(p["index"], i, "ordered base64 parts")
        exact(len(value) - 1, p["base64_characters"], "part encoded size")
        encoded += value[:-1]
    binary = base64.b64decode(encoded, validate=True)
    exact(base64.b64encode(binary), encoded, "canonical full base64")
    exact(ident(binary), trio(c["archive"]["gzip"]), "complete retained gzip bytes only")
    exact(ident(binary), remote["binary_archive"], "remote retained gzip identity")
    demand(c["archive"]["all25_tar_member_identities_verified"] is True
           and c["archive"]["single_gzip_stream_CRC_and_whole_bytes_verified"] is True,
           "original archive checks retained distinctly")
    return {"complete_current_original_files_matched_to_saved_retention": 25,
            "whole_original_payload_bytes": 8513664, "gzip_identity": ident(binary),
            "gzip_decompressed_here": False,
            "original_gzip_CRC_and_member_checks_bound_to_a8877c_not_reexecuted": True}


def check_prior_observations(data):
    actual = data[packet_key("conditional-composition-report.json")]["original_successful_observations"]
    checked = {}
    for role, chunk, stream_key, result_key in (
            ("pre", "5e3dbb", "complete_text", "output"),
            ("boundary", "5c9ffa", "complete_text", "result"),
            ("tail", "f73273", "text", "report")):
        record, result = data[role + "_execution"], data[role]
        t = terminal(record["original_terminal"], chunk)
        out = stream(record, "stdout", stream_key)
        err = stream(record, "stderr", stream_key)
        demand(err == "", "whole prior stderr empty")
        summary = parsed(out.encode())
        exact(trio(summary[result_key]), pin(role), "prior stdout complete result")
        exact(summary["status"], result["status"], "prior stdout status")
        demand(summary["complete_postreads_equal"] is True, "prior whole postread statement")
        expected = {"terminal": t,
                    "streams": {"stdout": trio(record["stdout"]), "stderr": trio(record["stderr"])},
                    "result_identity": pin(role), "original_execution_identity": pin(role + "_execution")}
        exact(actual[role], expected, "complete joined original observation")
        checked[role] = expected
    p, pe = data["pre"], data["pre_execution"]
    demand(pe["schema"] == "heptakernel.ready-f12-pre-atomic-original-execution.v1"
           and pe["new_author_observations"] == 1 and pe["successful_original_exit"] is True
           and pe["failure_json_absent_after_terminal"] is True, "unique successful original preproof")
    demand(pe["original_initial"]["chunk_id"] == "21b5c0"
           and pe["original_initial"]["session_id"] == pe["session"] == 34689, "preproof original session")
    for name, role in (("checker", "pre_checker"), ("observer", "pre_observer"), ("result", "pre")):
        exact(trio(pe[name]), pin(role), "preproof whole source/result custody")
    oi = p["observer"]["inputs"]
    pp = {x["role"]: x for x in pe["fixed_input_postreads"]}
    demand(len(oi) == len(pp) == len(pe["fixed_input_postreads"]) == 22, "prior twenty-two distinct postreads")
    for role, item in oi.items():
        demand(item["complete_postread_equal"] is True and pp[role]["complete_postread_equal"] is True,
               "prior observer and original record whole postreads")
        exact(trio(item), trio(pp[role]), "prior per-role whole read join")
    for name, role in (("checker", "pre_checker"), ("self", "pre_observer"), ("source", "source"),
                       ("object", "object"), ("prefix", "prefix"), ("suffix", "suffix")):
        exact(trio(oi[name]), pin(role), "prior fixed closure")
    observer = p["observer"]
    demand(observer["complete_postreads_equal"] is True
           and observer["complete_prior_stdout_and_stderr_bound"] is True
           and observer["all_whole_inputs_and_used_instruction_bytes_bound"] is True, "pre observer complete flags")
    b, be = data["boundary"], data["boundary_execution"]
    demand(be["schema"] == "heptakernel.f12-saved-boundary-original-execution.v1"
           and be["new_join_invocations"] == 1 and be["failure_marker_absent"] is True, "boundary original scope")
    exact(trio(be["source"]), pin("boundary_source"), "boundary method provenance")
    exact(trio(be["result"]), pin("boundary"), "boundary result provenance")
    exact(trio(b["method"]), pin("boundary_source"), "boundary actual method")
    exact(b["original_terminal"], pe["original_terminal"], "boundary original pre terminal")
    for name in ("stdout", "stderr"):
        exact(b["complete_original_streams"][name], pe[name], "boundary original pre stream")
    for name, role in (("result", "pre"), ("execution", "pre_execution"), ("checker", "pre_checker"),
                       ("observer", "pre_observer"), ("source", "source"), ("object", "object"), ("suffix", "suffix")):
        exact(trio(b["inputs"][name]), pin(role), "boundary original whole closure")
    demand(b["complete_input_and_method_postreads_equal"] is True, "boundary complete postreads")
    s, se = data["sixshift"], data["sixshift_execution"]
    demand(se["status"] == "SECOND_VERSION_PASS_FIRST_VERSION_FAILURE_PRESERVED", "shift revision history")
    terminal(se["first"]["original_terminal"], "56168d", 1)
    second = se["second"]
    exact(trio(second["source"]), pin("sixshift_source"), "shift actual method")
    exact(trio(second["result"]), pin("sixshift"), "shift actual result")
    t = terminal(second["original_terminal"], "e6a1c1")
    exact(second["original_initial"], second["original_terminal"], "shift single terminal")
    combined = parsed(second["original_terminal"]["output"].encode())
    exact(trio(combined["report"]), pin("sixshift"), "shift complete original combined stream")
    demand(combined["author_or_target_calls"] == 0 and s["all_review_input_postreads_equal"] is True,
           "shift saved-data scope and postreads")
    exact(combined["status"], s["status"], "shift original result status")
    exact(actual["sixshift"], {"terminal": t, "prior_failed_terminal": "56168d",
         "stdout_and_stderr_separate_capture_claimed": False, "complete_combined_tool_stream_bound": True,
         "result_identity": pin("sixshift"), "original_execution_identity": pin("sixshift_execution")},
         "shift complete original observation")
    checked["sixshift"] = actual["sixshift"]
    for name, role in (("proof", "pre"), ("execution", "pre_execution"), ("checker", "pre_checker"),
                       ("observer", "pre_observer"), ("guards", "sixshift_guards"), ("paper", "sixshift_paper")):
        exact(trio(s["fixed_primary_inputs"][name]), pin(role), "sixshift complete original closure")
    exact(s["original_terminal"], pe["original_terminal"], "shift joins original pre terminal")
    exact(s["original_initial"], pe["original_initial"], "shift joins original pre initial")
    tail, te = data["tail"], data["tail_execution"]
    demand(te["schema"] == "heptakernel.ready-selector-f12-post-cas-tail-original-execution.v1"
           and te["new_checker_invocations"] == 1 and te["old_method_invocations"] == te["target_invocations"] == 0,
           "tail original data scope")
    demand(te["successful_original_exit"] is True and te["failure_marker_absent_in_readback"] is True
           and tail["complete_input_and_source_postreads_equal"] is True, "tail original completion")
    exact(te["original_initial"], te["original_terminal"], "tail unique synchronous observation")
    exact(trio(te["launch"]["source"]), pin("tail_source"), "tail source provenance")
    exact(trio(te["report"]), pin("tail"), "tail result provenance")
    exact(trio(tail["method"]), pin("tail_source"), "tail actual method")
    for name, role in (("source", "source"), ("object", "object"), ("decoder", "suffix"), ("primitive", "primitive")):
        exact(trio(tail["inputs"][name]), pin(role), "tail same full input")
    return {"whole_original_observations": checked, "preproof_original_postread_records": 22,
            "new_calls_of_any_prior_method": 0}


def check_rows_graph_traces(raw, data):
    r = data[packet_key("conditional-composition-report.json")]
    pre, tail = data["pre"], data["tail"]
    source = raw["source"]
    demand(source.count(b"\nfn f12(") == 1 and source.find(b"fn f12(") == 27355, "fixed whole f12 declaration")
    end = source.index(b"\nend\n", 27355) + 5
    fun = source[27355:end]
    exact(ident(fun), r["function"]["source"], "whole HIA function identity")
    exact(ident(fun), pre["observer"]["complete_source_function_identities"]["f12"], "pre complete HIA function")
    exact(tail["source"]["full_function_text"].encode(), fun, "tail preserved whole HIA function")
    obj = raw["object"]
    demand(obj[:6] == b"\x7fELF\x02\x01" and len(obj) == 73120, "fixed ELF data")
    text = obj[64:64 + 72470]
    exact(ident(text), pre["observer"]["text_identity"], "whole fixed text identity")
    exact(ident(text), tail["text"]["identity"], "same tail text identity")
    exact(ident(text[22013:25073]), pre["observer"]["complete_function_identity"], "complete 3060-byte function")
    prefix = [x for x in data["prefix"]["instructions"] if x["prefix"] == "f12"]
    suffix = data["suffix"]["instructions"]
    demand(len(prefix) == 274 and len(suffix) == 231, "two exact saved intervals")
    rows = prefix + suffix
    by_at, cursor = {}, 22013
    for row in rows:
        at, size = row["text_offset"], row["size"]
        demand(type(at) is int and at == cursor and at not in by_at
               and type(size) is int and 1 <= size <= 15, "contiguous unique instruction records")
        exact(row["next_offset"], at + size, "whole instruction endpoint")
        code = bytes.fromhex(row["raw_hex"])
        demand(len(row["raw_hex"]) == 2 * size and len(code) == size, "canonical complete raw row")
        exact(code, text[at:at + size], "raw row equals whole object data")
        by_at[at] = row
        cursor += size
    demand(len(rows) == 505 and cursor == 25073
           and prefix[-1]["next_offset"] == suffix[0]["text_offset"] == 23664, "full function coverage")
    for role in ("prefix", "suffix"):
        for name in ("source", "object"):
            exact(trio(data[role]["inputs"][name]), pin(name), "saved decoder whole source/object")
    tail_rows = [x for x in rows if 24887 <= x["text_offset"] < 24993 or 25033 <= x["text_offset"] < 25073]
    tail_set = {x["text_offset"] for x in tail_rows}
    trans = set(by_at) - tail_set - {24882}
    exact(tail_rows, tail["instructions"], "all saved tail rich records")
    exact(pre["control"]["selected_instruction_offsets"], sorted(trans | {24882}), "pre exact selected rows")
    exact(pre["control"]["excluded_post_atomic_instruction_offsets"], sorted(tail_set), "pre exact exclusions")
    part = r["complete_instruction_partition"]
    exact(part["pre_transferred"], {"count":477, "bytes":2909, "offsets":sorted(trans)}, "477 pre rows")
    exact(part["saved_tail_transferred"], {"count":27, "bytes":146, "offsets":sorted(tail_set)}, "27 tail rows")
    exact(part["untransferred_LOCK"], {"count":1, "bytes":5, "offset":24882, "raw_hex":"f0480fb10a"}, "single cut")
    demand(part["all_rows_disjoint_and_complete"] is True and part["new_instruction_transfers"] == 0,
           "declared saved-only partition")
    exact(by_at[24882]["raw_hex"], "f0480fb10a", "fixed LOCK bytes")
    exact(by_at[24950]["raw_hex"], "0faef0", "fixed MFENCE bytes")
    exact(sum(by_at[i]["size"] for i in trans), 2909, "all pre raw bytes")
    exact(sum(by_at[i]["size"] for i in tail_set), 146, "all tail raw bytes")
    edges = set().union(*(row_edges(x) for x in rows))
    pg = one(data["prefix"]["graph"]["prefixes"], lambda x:x["name"]=="f12", "one full prefix graph")
    exact(edges, graph_edges(pg["edges"]) | graph_edges(data["suffix"]["graph"]["edges"]), "both complete decoder graphs")
    selected = graph_edges(pre["complete_selected_CFG_edges"])
    tails = graph_edges(tail["complete_CFG_edges"])
    demand(len(edges)==520 and len(selected)==492 and len(tails)==28, "three exact graph sizes")
    demand((24882,"pre_LOCK_boundary") in selected and (24882,24887) not in selected, "pre stops at event")
    replaced = (selected - {(24882,"pre_LOCK_boundary")}) | {(24882,24887)}
    exact(replaced | tails, edges, "normal conditional cut joins full graph")
    demand(not selected & tails, "disjoint origin ownership")
    exact({a for a,b in selected}, trans | {24882}, "pre owns all and only selected origins")
    exact({a for a,b in tails}, tail_set, "tail owns all and only tail origins")
    cg = r["complete_CFG_join"]
    exact(graph_edges(cg["raw_edges"]), edges, "all 520 published edges")
    exact(cg["pre_cut_replaced_only_conditionally"],
          {"from":24882,"normal_primitive_to":24887,"saved_to":"pre_LOCK_boundary"}, "explicit normal-event bridge")
    demand(cg["pre_saved_edge_count"]==492 and cg["tail_saved_edge_count"]==28
           and cg["raw_CFG_edge_count"]==520 and cg["three_RET_and_seven_UD2_boundaries_retained"] is True,
           "joined edge counts/boundaries")
    exact({(a,b) for a,b in edges if type(b) is int and b not in by_at}, {(23659,70373)}, "only helper external edge")
    exact({a for a,b in edges if b=="#UD"}, {22911,23184,23311,24490,24762,24794,24866}, "all trap boundaries")
    exact({a for a,b in edges if b=="return"}, {24992,25032,25072}, "all return boundaries")
    exact({(a,b) for a,b in edges if a not in tail_set and b in tail_set}, {(24882,24887)}, "sole tail entry")
    blocks = {b["name"]:b for b in pre["blocks"]}
    demand(len(blocks)==9, "nine saved pre blocks")
    groups = [("entry",pre["entry"]["trace"],"goto","start")]
    matches_count = 0
    for b in pre["blocks"]:
        for m in b["all_matches"]:
            sp, mp = b["source_paths"][m["source_path"]], b["machine_paths"][m["machine_path"]]
            exact(sp["kind"],mp["kind"],"source/machine matched path kind")
            demand(m["kind"]==sp["kind"] and m["all_assignment_values_equal"] is True
                   and m["all_edge_arguments_return_or_atomic_arguments_equal"] is True, "saved full local relation")
            matches_count += 1
        for i,p in enumerate(b["machine_paths"]):
            groups.append((b["name"]+":"+str(i),p["trace"],p["kind"],p.get("target")))
    covered, used, coverage = set(), set(), []
    for label, trace, kind, target in groups:
        offsets=[t["offset"] for t in trace]
        demand(offsets and len(offsets)==len(set(offsets)), "finite complete saved pre trace")
        for t in trace:
            row=by_at[t["offset"]]
            exact(t["end"],row["next_offset"],"every saved trace endpoint")
            demand(t["offset"] in trans | {24882}, "saved trace owned by pre")
            if t["offset"] != 24882:
                covered.add(t["offset"])
            if row["control"]["kind"]=="direct_call":
                used.add((t["offset"],row["control"]["target"]))
        path_edges=set(zip(offsets,offsets[1:]))
        demand(path_edges <= selected, "every trace adjacency in saved graph")
        used |= path_edges
        if kind=="goto":
            exit_edge=(offsets[-1],blocks[target]["start"])
        elif kind=="trap":
            exit_edge=(offsets[-1],"#UD")
        elif kind=="ret":
            exit_edge=(offsets[-1],"return")
        else:
            demand(kind=="atomic_boundary" and offsets[-1]==24882,"known terminal cut")
            exit_edge=(24882,"pre_LOCK_boundary")
        demand(exit_edge in selected,"complete trace exit")
        used.add(exit_edge)
        coverage.append({"saved_path":label,"kind":kind,"instruction_offsets":offsets,
                         "edges_bound_without_reexecuting_trace":True})
    exact(coverage,r["all_saved_pre_trace_coverage"],"all published pre trace records")
    exact(covered,trans,"all 477 rows covered by saved traces")
    exact(used,selected,"all 492 cut graph edges covered by saved traces")
    for path in pre["entry_relation"]["entry_to_terminal_paths"]:
        demand(path["source_and_machine_equal"] is True,"saved entry relation")
        exact([x["block"] for x in path["relations"]],path["route"],"complete source route")
        for m in path["relations"]:
            one(blocks[m["block"]]["all_matches"],lambda x:x["source_path"]==m["source_path"]
                and x["machine_path"]==m["machine_path"],"entry relation references a saved local match")
    return by_at, {"instructions":505,"whole_function_bytes":3060,"CFG_edges":520,
                   "pre_transferred":477,"untransferred_LOCK":1,"tail_transferred":27,
                   "pre_saved_paths":len(coverage),"saved_pre_local_matches":matches_count,
                   "whole_pre_edges":492,"whole_tail_edges":28,"raw_data_redecoded":False}


def check_shifts(data, by_at):
    r=data[packet_key("conditional-composition-report.json")]
    pre,saved,guards,paper=data["pre"],data["sixshift"],data["sixshift_guards"],data["sixshift_paper"]
    actual=r["six_shift_and_alignment_saved_join"]
    blocks={b["name"]:b for b in pre["blocks"]}
    exact(saved["unchanged_original_preconditions"],pre["preconditions"],"all shift premises unchanged")
    demand(guards["complete_f12_raw_rows_joined"]==505 and guards["postreads_equal"] is True,
           "original whole guard coverage")
    for name in ("source","object","prefix","suffix"):
        exact(trio(guards["inputs"][name]),pin(name),"whole guard data binding")
    rows_fields=("text_offset","size","next_offset","raw_hex","mnemonic","encoding",
                 "operands","implicit_operands","control","flags")
    sites=saved["six_local_guard_joins"]
    demand(len(sites)==len(guards["windows"])==len(paper["ranges"])==len(actual["six_sites"])==6,
           "six saved complete guard sites")
    exact({x["UD2"] for x in sites},{22911,23184,23311,24490,24762,24794},"exact six checked shifts")
    reviewed=[]
    for item in sites:
        trap=item["UD2"]
        w=one(guards["windows"],lambda x:x["UD2"]==trap,"one saved guard window")
        demand(len(w["complete_saved_rows"])==7,"seven whole raw rows per guard")
        for row in w["complete_saved_rows"]:
            exact({k:row[k] for k in rows_fields},{k:by_at[row["text_offset"]][k] for k in rows_fields},
                  "every complete guard operand/flags/control record")
        b=blocks[item["block"]]
        sp,mp=b["source_paths"][item["source_path"]],b["machine_paths"][item["machine_path"]]
        m=one(b["all_matches"],lambda x:x["source_path"]==item["source_path"]
              and x["machine_path"]==item["machine_path"],"whole saved local guard relation")
        demand(m["all_assignment_values_equal"] is True and m["all_edge_arguments_return_or_atomic_arguments_equal"] is True,
               "guard saved relation flags")
        demand(item["local_match_complete"] is True and sp["kind"]==mp["kind"]=="trap"
               and mp["trace"][-1]["offset"]==trap,"exact local trap")
        exact(item["local_trap_condition"],sp["condition"],"saved source trap predicate")
        exact(sp["condition"],mp["condition"],"saved machine trap predicate")
        exact(item["source_assignments_before_trap"],sp["assigned"],"complete saved source assignments")
        exact(sp["assigned"],mp["assigned"],"complete saved machine assignments")
        op=one(b["source_operations"],lambda x:x["name"]==item["source_result"],"actual source checked shift")
        exact(item["source_operation"],op,"fixed source operation")
        domain=one(paper["ranges"],lambda x:x["source"]==item["block"]+"."+item["source_result"],"written domain")
        exact(item["range"],domain["domain"],"written domain retained")
        demand(type(item["range"][0]) is int and type(item["range"][1]) is int
               and 0<=item["range"][0]<=item["range"][1]<64,"saved finite admissible shift range")
        reads=[]
        for i,p in enumerate(b["machine_paths"]):
            traces={t["offset"]:t for t in p["trace"]}
            if w["CMP"] not in traces:
                continue
            cmp=traces[w["CMP"]]
            exact(traces[w["CMP"]-7]["register_writes"],
                  [{"register":"rcx","operand_width":64,"value":item["RCX"]}],"whole count expression")
            exact(traces[w["JB"]]["flags_read"],
                  [{"flag":"CF","value":cmp["flags_written"]["CF"],"writer":w["CMP"]}],
                  "fresh saved CF writer/read expression")
            exact(cmp["flags_source"],w["CMP"],"fresh comparison writer")
            reads.append({"machine_path":i,"CF_writer":w["CMP"],"CF_read":w["JB"],
                          "normal_shift_reached":w["shift"] in traces})
        exact(reads,item["saved_path_reads"],"all guard path reads retained")
        output={"block":item["block"],"source_result":item["source_result"],"UD2":trap,
                "count_range":item["range"],"raw_window_offsets":[x["text_offset"] for x in w["complete_saved_rows"]],
                "saved_CF_path_reads":reads,"count_expression":item["RCX"],"written_reason":domain["reason"]}
        exact(output,one(actual["six_sites"],lambda x:x["UD2"]==trap,"one published site"),
              "all published guard fields")
        reviewed.append({"UD2":trap,"source":item["block"]+"."+item["source_result"],
                         "count_range":item["range"],"whole_rows":7,"saved_CF_reads":len(reads)})
    exact(actual["three_entry_exclusions"],saved["three_nonconstant_entry_exclusions"],
          "complete three saved entry exclusions")
    traps=[p for p in pre["entry_relation"]["entry_to_terminal_paths"] if p["kind"]=="trap"]
    demand(len(traps)==3,"three variable-count terminal paths")
    for item in actual["three_entry_exclusions"]:
        p=one(traps,lambda x:x["machine_trap_offset"]==item["UD2"],"exact entry trap")
        for left,right in (("route","route"),("complete_entry_condition","condition"),("source_shift","source_shift")):
            exact(item[left],p[right],"complete saved exclusion relation")
        exact(item["final_parameter_bindings"],p["relations"][-1]["parameter_bindings"],"all final phi bindings")
        demand(item["unreachable_under_original_premises"] is True and bool(item["independent_integer_argument"]),
               "written conditional exclusion preserved")
    exact(actual["five_constant_instances"],saved["five_constant_excluded_instances"],"five saved constant exclusions")
    exact(actual["five_constant_instances"],pre["entry_relation"]["constant_excluded_paths"],"original five exclusions")
    demand(len(actual["five_constant_instances"])==5,"five literal-false path records")
    for p in actual["five_constant_instances"]:
        demand(p["kind"]=="trap" and {"k":"const","v":"0","b":0} in p["condition"],"literal-false exclusion")
    exact(actual["separate_alignment_derivation"],saved["separate_alignment"],"separate alignment record")
    a=actual["separate_alignment_derivation"]
    demand(a["UD2"]==24866 and a["not_one_of_six_source_checked_shifts"] is True
           and a["independently_reproved_here"] is False,"alignment not a seventh source shift")
    exact(a["author_derived_entry_invariants"],pre["entry_relation"]["derived_block_invariants"],
          "complete two saved alignment derivations")
    demand(len(a["author_derived_entry_invariants"])==2 and actual["arithmetic_or_proof_reexecution"] is False,
           "saved argument join only")
    return {"six_guard_sites":reviewed,"raw_guard_rows":42,"variable_entry_exclusions":3,
            "constant_excluded_instances":5,"separate_alignment_UD2":24866,"new_range_proofs":0}


def cell_overlap(write, start, end):
    address=write["address"]
    demand(address["k"]=="ptr" and address["region"]=="frame" and type(address["offset"]) is int,
           "saved private-frame write shape")
    demand(type(write["width"]) is int and write["width"]==64,"whole saved qword write")
    return address["offset"] < end and start < address["offset"]+8

def check_boundary_and_premises(raw, data, by_at):
    r=data[packet_key("conditional-composition-report.json")]
    pre,bound,tail,primitive=data["pre"],data["boundary"],data["tail"],data["primitive"]
    glue=r["pre_to_normal_event_to_tail_glue"]
    demand(len(pre["preconditions"])==11,"eleven complete original strong premises")
    for sentences in (r["unchanged_original_preproof_preconditions_and_scope_sentences"],
                      bound["complete_preproof_preconditions_retained"],
                      data["sixshift"]["unchanged_original_preconditions"]):
        exact(sentences,pre["preconditions"],"every original premise/scope sentence unchanged")
    demand(r["all_original_strong_premises_retained"] is True,"all strong premises retained statement")
    contract=pre["callee_contract"]
    exact(r["source_control_assertion_binding"]["callee_contract"],contract,"whole full-u64 callee contract")
    exact(contract["selector_result_interval_not_strengthened"],["0","18446744073709551615"],"unrestricted u64 helper")
    demand(contract["result_type"]=="u64" and contract["result_bits"]==64
           and pre["selector_result_not_narrowed_below_u64"] is True,"no u32 narrowing")
    exact(contract["preserved_registers"],["rbp","rsp"],"only retained helper frame registers")
    exact(contract["footprint"]["only_parent_cell_written_by_helper"],[-1712,-1704],"helper output interval")
    control=r["source_control_assertion_binding"]
    exact(trio(control["assertion_source"]),pin("pre_checker"),"source-control assertion whole input")
    demand(raw["pre_checker"].decode().count(control["assertion_text"])==1
           and control["not_an_exported_preboundary_state_snapshot"] is True,
           "exact reviewed assertion text; no invented runtime snapshot")
    exact(glue["retained_control_interface"],bound["retained_control_interface"],"whole control interface")
    interface=glue["retained_control_interface"]
    for key,value in {"RBP":"P","RSP":"P-2224","frame[-8]":"saved output pointer",
                      "frame[0]":"saved caller BP","frame[8]":"original incoming return PC",
                      "complete_activation":[-4432,16]}.items():
        exact(interface[key],value,"complete saved activation/control")
    demand(interface["private_mapping_and_ownership_are_premises"] is True,"geometry not physical admission")
    exact(pre["complete_activation_memory"]["covered_span"],[-4432,16],"complete transitive activation")
    exact(glue["local_expected_cell"],bound["local_expected_cell"],"complete expected-qword provenance")
    local=glue["local_expected_cell"]
    demand(local["offset"]==-1552 and local["bytes"]==8 and local["defining_store"]==24823
           and local["RAX_reload"]==24868 and local["no_later_saved_write_before_cut"] is True,
           "actual expected cell")
    block=one(pre["blocks"],lambda b:b["name"]=="compensate","compensate block")
    path=one(block["machine_paths"],lambda p:p["kind"]=="atomic_boundary","one complete pre-LOCK trace")
    trace=path["trace"]; ts={t["offset"]:t for t in trace}
    demand(len(trace)==len(ts)==40 and trace[-1]["offset"]==24882,"forty saved boundary rows")
    fp={"k":"ptr","region":"frame","offset":-1552}
    st=one(ts[24823]["memory_writes"],lambda x:x["address"]==fp,"actual expected store")
    rd=one(ts[24868]["memory_reads"],lambda x:x["address"]==fp,"actual expected reload")
    rw=one(ts[24868]["register_writes"],lambda x:x["register"]=="rax","actual RAX reload")
    demand(st["width"]==rd["width"]==rw["operand_width"]==64,"whole saved expected qword")
    for value in (st["value"],rd["value"],rw["value"],path["args"][1]):
        exact(value,local["value"],"complete expected expression equals RAX")
    exact(bound["raw_trace_bindings"],[{"offset":t["offset"],"end":t["end"],"raw_hex":by_at[t["offset"]]["raw_hex"]}
                                      for t in trace],"all forty raw trace bindings")
    for t in trace:
        for w in t["memory_writes"]:
            demand(not any(cell_overlap(w,a,a+8) for a in (-8,0,8)),"no saved control-cell overwrite")
            if t["offset"]>24823:
                demand(not cell_overlap(w,-1552,-1544),"no later expected-cell overwrite")
        demand(not any(w["register"] in ("rbp","rsp") for w in t["register_writes"]),
               "compensate frame registers preserved")
    cut=ts[24882]
    exact(cut["atomic_preinstruction_boundary"]["argument_registers"],["rdx","rax","rcx"],"exact event registers")
    exact(cut["atomic_preinstruction_boundary"]["argument_values"],path["args"],"all local event arguments")
    demand(cut["memory_reads"]==cut["memory_writes"]==cut["register_writes"]==[]
           and cut["atomic_preinstruction_boundary"]["LOCK_instruction_transferred"] is False
           and cut["atomic_preinstruction_boundary"]["target_memory_read_or_written"] is False,
           "LOCK cut never transferred")
    routes=[x for x in pre["entry_relation"]["entry_to_terminal_paths"] if x["kind"]=="atomic_boundary"]
    demand(len(routes)==len(bound["routes"])==len(glue["complete_routes"])==2,"two complete saved event routes")
    for p in routes:
        kind=p["algebra"]["source_path"]
        b=one(bound["routes"],lambda x:x["kind"]==kind,"one boundary route")
        a=one(glue["complete_routes"],lambda x:x["kind"]==kind,"one composed route")
        for key in ("route","condition","source_arguments"):
            exact(a[key],p[key],"complete entry route field")
            exact(b[key],p[key],"original boundary route field")
        for key in ("expected_cell",):
            exact(a[key],b[key],"complete saved expected cell")
        exact(a["source_expected_assignment"],b["source_assignment"],"exact source expected assignment")
        exact(a["source_algebra"],p["algebra"],"saved source algebra remains data")
        exact(a["original_alignment_derivation"],p["alignment_guard_derived"],"original alignment derivation")
        exact(b["complete_saved_relation_indices"],p["relations"][-1],"full last relation custody")
        exact(a["expected_cell"]["value"],p["source_arguments"][1],"entry expected cell equals e")
        exact(p["source_arguments"],[p["machine_argument_registers"][k] for k in ("RDX","RAX","RCX")],
              "all original entry register values")
        demand(p["source_and_machine_equal"] is True and p["entry_address_is_unchanged"] is True
               and p["atomic_operations_transferred"]==0 and p["target_memory_accessed"] is False
               and p["mapping_or_permission_established"] is False,"saved source-only boundary scope")
    exact(glue["postprimitive_required_interface"],tail["explicit_premises"],"entire required postevent premise")
    demand(glue["before_to_after_memory_preservation_is_conditional"] is True
           and glue["pre_cut"]==24882 and glue["normal_primitive_continuation"]==24887,"conditional bridge only")
    ep=tail["explicit_premises"]
    demand(ep["entry_text_offset"]==24887 and ep["primitive_runtime_admission"] is False,"normal tail is conditional")
    exact(ep["complete_activation_half_open"],[-4432,16],"tail complete strong activation")
    exact({k:ep["registers"][k] for k in ("RAX","RBP","RSP")},{"RAX":"q","RBP":"P","RSP":"P-2224"},
          "tail requires full event value and frame")
    exact(ep["private_qwords"],[{"bytes":8,"offset":-1552,"value":"e"},
          {"bytes":8,"offset":-8,"value":"saved external result pointer"},
          {"bytes":8,"offset":0,"value":"saved caller BP"},
          {"bytes":8,"offset":8,"value":"original incoming return PC"}],"all tail private/control cells")
    event=r["normal_primitive_written_bridge"]
    exact(trio(event["contract"]),pin("primitive"),"whole written primitive")
    exact(event["event_relation"],primitive["normal_cmpxchg64"],"normal atomic relation retained verbatim")
    exact(event["written_environment_exact"],primitive["environment"],"entire written RAM/ownership/CET environment")
    exact(event["normal_MFENCE_contract_exact"],primitive["normal_mfence"],"whole normal MFENCE contract")
    demand(event["kind"]=="EXPLICIT_WRITTEN_NORMAL_ISA_ASSUMPTION"
           and event["contract_status_unchanged"]==primitive["status"]
           and primitive["scope"]["documentation_only"] is True,"paper primitive remains assumption")
    for key in ("no_runtime_observation_or_unconditional_qualification",
                "no_relaxation_to_the_wider_concurrency_language_of_the_contract",
                "shared_cell_at_return_unconstrained","later_fault_does_not_imply_normal_return_or_rollback"):
        demand(event[key] is True,"normal event limitation "+key)
    exact(event["private_frame_rule"]["retained_cells"],[-1552,-8,0,8],"all event-preserved private cells")
    exact(event["private_frame_rule"]["retained_registers"],["RBP","RSP"],"event-preserved frame registers")
    demand(event["private_frame_rule"]["numeric_address_guard_is_not_mapping_or_separation"] is True,
           "numeric guard not physical ownership")
    exact(tail["conditional_relation"]["CAS_flags_at_entry"],
          {f:"UNKNOWN" for f in ("CF","PF","AF","ZF","SF","OF")},"all CAS flags forgotten")
    demand(tail["conditional_relation"]["CAS_flags_consumed"] is False,"tail cannot use event flags")
    return {"complete_preproof_premises_retained":11,"helper_result_domain":["0","18446744073709551615"],
            "helper_not_narrowed":True,"whole_boundary_trace_rows":40,"two_event_routes":2,
            "expected_private_cell":-1552,"complete_activation":[-4432,16],
            "primitive_and_MFENCE_are_explicit_normal_assumptions":True,"new_symbolic_substitutions":0}


def check_tail_and_routes(data, by_at):
    r=data[packet_key("conditional-composition-report.json")]
    tail=data["tail"]; relation=tail["conditional_relation"]; actual=r["complete_tail_saved_join"]
    exact(relation["domain"],"All q,e in unsigned 64-bit bit patterns; two complementary equality classes.",
          "universal u64 domain, not samples")
    exact(relation["partition_exhaustiveness"],"q=e or q!=e; no numeric sample representatives are used.",
          "two complementary saved classes")
    exact(actual["source_tail"],relation["source_tail"],"whole source-tail contract")
    demand(actual["CAS_flags_consumed"] is False and actual["q_and_e_universal_u64_partitions"] is True
           and actual["normal_epilogue_and_ownership_premises_retained"] is True,"conditional tail scope")
    exact(relation["ZF_writer_relation"],[{"consumer":24911,"writer":24908},{"consumer":24934,"writer":24931}],
          "fresh ZF writers")
    q,e=["variable64","q"],["variable64","e"]
    expected_flags=[{"flag":"ZF","instruction":24911,"value":["eq64",q,e],"writer":24908},
                    {"flag":"ZF","instruction":24934,"value":["not",["eq64",q,e]],"writer":24931}]
    coverage,edges=set(),set()
    tails=graph_edges(tail["complete_CFG_edges"])
    joined=[]
    for partition, block, value, ret, fences, count in (
            ("q == e","success",0,24992,[24950],19),("q != e","stale",66,25072,[],18)):
        p=one(relation["routes"],lambda x:x["partition"]==partition,"one universal tail class")
        published=one(actual["routes"],lambda x:x["partition"]==partition,"one published tail class")
        trace=p["trace"]; offsets=[t["offset"] for t in trace]
        demand(p["source_block"]==block and p["source_return_constant"]==value
               and len(trace)==p["instructions_on_path"]==count,"complete actual class")
        demand(offsets[0]==24887 and offsets[-1]==ret and len(set(offsets))==len(offsets),"finite tail from entry to return")
        exact(p["flags_read"],expected_flags,"complete fresh tail flag-read expressions")
        exact(p["normal_fences"],fences,"success requires original normal MFENCE")
        demand(p["no_return_is_asserted_if_fence_or_epilogue_fails"] is True
               and p["no_shared_value_at_return_is_inferred"] is True,"tail normal-completion limitations")
        for i,t in enumerate(trace):
            row=by_at[t["offset"]]
            exact(t["raw_hex"],row["raw_hex"],"complete tail trace bytes")
            exact(t["op"],row["mnemonic"],"tail saved instruction annotation")
            nxt=offsets[i+1] if i+1<len(offsets) else "return"
            exact(t["next"],nxt,"complete saved tail successor")
            demand((t["offset"],nxt) in tails,"tail successor original edge")
            coverage.add(t["offset"]);edges.add((t["offset"],nxt))
            for w in t["memory_writes"]:
                demand(w["region"] in ("private_activation","external_result"),"tail writes no shared S")
                if w["region"]=="private_activation":
                    demand(not any(w["offset"]<a+8 and a<w["offset"]+w["bytes"] for a in (-1552,-8,0,8)),
                           "tail preserves all required cells")
        exact(trace[0]["register_reads"],[{"register":"rax","value":q}],"tail consumes full old value")
        exact(trace[0]["memory_writes"],[{"bytes":8,"offset":-1584,"region":"private_activation","value":q}],
              "full source seen qword")
        reload=one(trace,lambda t:t["offset"]==24901,"actual expected reload")
        exact(reload["memory_reads"],[{"bytes":8,"offset":-1552,"region":"private_activation","value":e,
                                      "writer":"preserved_postprimitive_premise"}],"complete e reload")
        controls=[v for t in trace for v in t["memory_reads"] if v["region"]=="control"]
        exact(controls,[{"bytes":8,"offset":0,"region":"control","value":["variable64","saved_caller_BP"],
                         "writer":"preserved_control_premise"},
                        {"bytes":8,"offset":8,"region":"control","value":["variable64","saved_return_PC"],
                         "writer":"preserved_control_premise"}],"both normal control reads")
        exact(p["output_write"]["value"],["constant",64,value],"complete output result")
        demand(p["output_write"]["bytes"]==8 and p["output_write"]["region"]=="external_result"
               and p["output_write"]["physical_nonaliasing_is_explicit_premise"] is True,"whole output contract")
        expected={"partition":partition,"source_block":block,"return_qword":value,"normal_RET":ret,
                  "requires_normal_fences":fences,"instruction_offsets":offsets,
                  "output":p["output_write"],"returned":p["returned"],"fresh_ZF_reads":p["flags_read"],
                  "conditional_result_only":True}
        exact(published,expected,"all published tail path fields")
        joined.append(expected)
    exact(coverage,set(relation["complete_instruction_coverage"]),"all 27 saved tail rows")
    exact(edges,tails,"all 28 saved tail edges")
    composition=r["conditional_entry_to_normal_return_composition"]
    prepaths=data["pre"]["entry_relation"]["entry_to_terminal_paths"]
    invalids=[p for p in prepaths if p["kind"]=="ret"]
    demand(len(invalids)==len(composition["five_invalid_routes"])==5,"five original invalid paths")
    expected_invalid=[]
    for p in invalids:
        exact(p["source_value"],{"k":"const","v":"65","b":7},"source invalid65")
        exact(p["machine_result_qword"],p["source_value"],"full invalid result qword")
        demand(p["source_block"]=="invalid" and p["route"][-1]=="invalid"
               and p["source_and_machine_equal"] is True
               and p["original_RBP_RSP_and_return_address_restored"] is True
               and p["atomic_operations"]==p["fence_operations"]==0,"normal invalid route with no event")
        expected_invalid.append({"route":p["route"],"condition":p["condition"],"result_qword":p["machine_result_qword"],
                                 "normal_RET":25032,"atomic_events":0,"source_fences":0,
                                 "controls_restored_under_original_premises":True})
    exact(composition["five_invalid_routes"],expected_invalid,"every invalid route condition/result")
    admitted=r["pre_to_normal_event_to_tail_glue"]["complete_routes"]
    four=composition["two_event_routes_with_two_tail_cases_each"]
    demand(len(four)==4 and {x["kind"] for x in admitted}=={"empty","claim"},"two event routes times two classes")
    for a in admitted:
        for t in joined:
            p=one(four,lambda x:x["source_route_kind"]==a["kind"] and x["event_partition"]==t["partition"],
                  "unique route/class product")
            for key,value in {"source_blocks_before_event":a["route"],"complete_pre_event_condition":a["condition"],
                              "pre_event_source_arguments":a["source_arguments"],"expected_private_qword":a["expected_cell"],
                              "normal_tail":t,"conditional_normal_source_and_result_qword":t["return_qword"]}.items():
                exact(p[key],value,"complete route/class product field")
            exact(p["event_destination_write"],"source_arguments[2]" if t["return_qword"]==0 else "q","event write case")
            exact(p["event_q_domain"],"arbitrary u64 read at the single admitted atomic event","event-read domain")
            for key in ("no_output_or_return_claim_if_event_fence_or_epilogue_faults",
                        "no_shared_cell_value_at_return_claim","requires_all_inherited_and_continuation_premises"):
                demand(p[key] is True,"full conditional route limitation")
    exact(composition["normal_result_set_under_all_premises"],[0,65,66],"conditional result set")
    demand(composition["each_invalid_route_has_zero_atomic_events"] is True
           and composition["each_normal_event_route_has_one_assumed_atomic_event"] is True
           and composition["all_result_statements_include_normal_result_store_LEAVE_RET"] is True,
           "event counts and complete normal epilogue conditions")
    return {"tail_rows":27,"tail_bytes":146,"tail_edges":28,"saved_trace_rows":37,
            "universal_tail_classes":2,"invalid_routes":5,"event_source_routes":2,"event_route_class_products":4,
            "success_requires_normal_MFENCE":True,"outputs_under_all_premises":[0,65,66],
            "new_arithmetic_or_machine_transfer":0}


def finish_scope(data):
    r=data[packet_key("conditional-composition-report.json")]
    expected={"SMP_or_scheduler_protocol_qualified":False,"actual_mapping_or_permission_verified":False,
              "atomic_instruction_execution_or_transfer":0,"compiler_calls":0,"git_ref_writes":0,"guest_boots":0,
              "hardware_atomicity_or_ordering_verified":False,"new_instruction_transfer_or_CPU_emulation":0,
              "object_loads":0,"prior_checker_decoder_or_proof_calls":0,"saved_data_join_only":True,
              "target_calls":0,"unconditional_caller_or_whole_kernel_qualified":False}
    exact(r["scope"],expected,"entire original conditional scope")
    demand(r["requires_successful_original_process_terminal_and_complete_stderr"] is True
           and r["failure_marker_overrides_any_success_report"] is True
           and r["original_invocation_terminal_is_external_evidence"] is True,"external completion boundary")
    expected_names={"missing_complete_tail_edge","preproof_falsely_crosses_LOCK","wrong_expected_cell_value",
                    "incoming_return_cell_relabelled_as_padding","one_strong_original_premise_removed",
                    "success_route_normal_fence_removed","guard_CF_writer_misbinding","tail_uses_primitive_flags"}
    refusals=r["data_refusal_controls"]
    demand(len(refusals)==8 and {x["name"] for x in refusals}==expected_names,"eight original refusal records")
    for item in refusals:
        demand(item["status"]=="REJECT" and item["scope"]=="synthetic saved-data metadata mutation"
               and type(item["reason"]) is str and bool(item["reason"]),"preserved observed rejection")
    demand(len(r["continuation_premises"])==6 and all(type(x) is str and x for x in r["continuation_premises"])
           and len(r["remaining_unproved"])==3,"complete continuation/scope prose retained")
    return {"original_refusal_records":refusals,"author_controls_reexecuted":0,
            "unchanged_eleven_preproof_sentences":r["unchanged_original_preproof_preconditions_and_scope_sentences"],
            "unchanged_six_continuation_premises":r["continuation_premises"],
            "unchanged_remaining_unproved":r["remaining_unproved"],"original_scope":r["scope"]}

def review(raw):
    json_roles = set(AUTHOR_ROLES) - {"source","object","pre_checker","pre_observer","boundary_source",
                                     "sixshift_source","tail_source"}
    json_roles |= {k for k in PINS if k.startswith("packet:") and k.endswith(".json")}
    json_roles |= {"actual_READY","prior_v1_original"}
    data={key:parsed(raw[key]) for key in json_roles}
    demand(all(type(v) is dict for v in data.values()),"complete JSON object inputs")
    saved=data[packet_key("conditional-composition-report.json")]
    demand(saved["schema"]=="heptakernel.ready-selector-f12-saved-conditional-composition.v1"
           and saved["status"]=="SAVED_CONDITIONAL_F12_COMPOSITION_JOIN_PASS","fixed actual report schema")
    originals=check_packet_and_originals(raw,data)
    retention=check_retention(raw,data)
    prior=check_prior_observations(data)
    by_at,coverage=check_rows_graph_traces(raw,data)
    shifts=check_shifts(data,by_at)
    boundary=check_boundary_and_premises(raw,data,by_at)
    tails=check_tail_and_routes(data,by_at)
    qualification=finish_scope(data)
    return {"schema":"heptakernel.f12-v2-independent-saved-review.v1","status":STATUS,
            "originals":originals,"retention":retention,"prior_observations":prior,
            "whole_rows_and_CFG":coverage,"six_shifts_and_separate_alignment":shifts,
            "complete_boundary_and_premises":boundary,"tail_and_complete_routes":tails,
            "qualification":qualification,"scope":SCOPE,
            "input_integer_precision":"CPython arbitrary integers and exact Decimal values; no binary float conversion",
            "identity_envelope_rule":"bytes/SHA256/Git projected explicitly; associated state flags checked separately",
            "original_author_postreads_bound_as_saved_evidence_not_reexecuted":True,
            "archive25_current_originals_and_full_gzip_identity_bound_without_decompression":True,
            "requires_own_original_exit_zero_complete_stderr_and_no_failure_marker":True}

def main():
    demand(sys.platform=="linux" and sys.implementation.name=="cpython"
           and sys.flags.isolated==sys.flags.ignore_environment==sys.flags.no_site==sys.flags.dont_write_bytecode==1
           and sys.flags.optimize==0 and __debug__,"isolated CPython -I -S -B")
    demand(len(sys.argv)==5 and sys.argv[1]=="--output" and sys.argv[2]==str(OUT)
           and sys.argv[3]=="--method-sha256" and re.fullmatch("[0-9a-f]{64}",sys.argv[4]),
           "exact fresh saved-review invocation")
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU,(45,45))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_FILE,MAX_FILE))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    demand(stat.S_IMODE(os.lstat(ROOT).st_mode)==0o700 and not ROOT.is_symlink(),"private fixed review root")
    own=stable(Path(__file__).absolute())
    own_id=ident(own)
    exact(own_id["sha256"],sys.argv[4],"frozen reviewer method")
    demand(len(PINS)==36 and sum(x["bytes"] for x in PINS.values())==9244108
           and sum(x["bytes"] for x in PINS.values())<MAX_TOTAL,"fixed bounded input inventory")
    os.mkdir(OUT,0o700)
    try:
        raw={k:stable(ROOT/v["file"],v) for k,v in PINS.items()}
        result=review(raw)
        post=[]
        for key,p in PINS.items():
            exact(stable(ROOT/p["file"],p),raw[key],"whole new reviewer postread")
            post.append({"role":key,**pin(key),"complete_postread_equal":True})
        exact(stable(Path(__file__).absolute()),own,"whole reviewer method postread")
        result["inputs"]={k:pin(k) for k in PINS}
        result["method"]=own_id
        result["all_36_input_and_method_postreads_equal"]=True
        result["complete_input_postreads"]=post
        result_id=new_file(OUT/"review-report.json",json_bytes(result))
        print(json.dumps({"schema":"heptakernel.f12-v2-independent-saved-review-terminal.v1",
              "status":STATUS,"report":result_id,"whole_inputs":36,"postreads_including_method":37,
              "raw_rows":505,"bytes":3060,"CFG_edges":520,"scope":SCOPE},sort_keys=True),flush=True)
    except BaseException as error:
        complete=traceback.format_exc()
        try:
            sys.stderr.write(complete);sys.stderr.flush()
        except BaseException:
            pass
        try:
            new_file(OUT/"failure.json",json_bytes({"schema":"heptakernel.f12-v2-independent-saved-review-failure.v1",
                "status":"FAIL","error_type":type(error).__name__,"error":str(error)[:1024],
                "complete_error_identity":ident(str(error).encode()),"traceback":complete[:32768],
                "complete_traceback_identity":ident(complete.encode()),
                "any_success_report_is_invalid":True,"scope":SCOPE}))
        except BaseException:
            pass
        raise

if __name__=="__main__":
    main()
