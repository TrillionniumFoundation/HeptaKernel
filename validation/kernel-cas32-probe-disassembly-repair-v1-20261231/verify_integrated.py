#!/usr/bin/env python3
"""Bind the integrated pure checker to saved data. Never load a code image."""
import ast
import difflib
import hashlib
import json
from pathlib import Path
import re
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("optimized Python is refused before creating output")

ROOT = Path(__file__).resolve().parent
R1 = Path("/tmp/heptakernel-a10c-cas32-native-r1/provider")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest())

original = (R1 / "inputs/tools/qualify_hia_kernel_cas32_v1.py").read_bytes()
current = (ROOT / "qualify_hia_kernel_cas32_v1.py").read_bytes()
candidate = (ROOT / "fixed_probe_check.py").read_bytes()
fixtures_raw = (ROOT / "data-controls-v1/fixtures.json").read_bytes()
data_report_raw = (ROOT / "data-controls-v1/report.json").read_bytes()
data_report = json.loads(data_report_raw)
require(identity(original)["sha256"] == "21df56b399a7dc7ff3d66c3cf49ef1932b3fe460973570545d851746e683bc7d", "original qualifier pin")
require(identity(candidate) == data_report["candidate"], "candidate identity")
require(identity(fixtures_raw) == data_report["fixture_file"], "fixture identity")
tree = ast.parse(current)
nodes = [n for n in tree.body if
         (isinstance(n, ast.FunctionDef) and n.name == "disassembly_check") or
         (isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
          and n.targets[0].id == "PROBE_TEXT")]
require(len(nodes) == 2, "exact new constant and function")
candidate_function = [n for n in ast.parse(candidate).body if isinstance(n, ast.FunctionDef) and n.name == "disassembly_check"]
current_function = [n for n in nodes if isinstance(n, ast.FunctionDef)]
require(len(candidate_function) == 1 and
        ast.dump(candidate_function[0], include_attributes=False) ==
        ast.dump(current_function[0], include_attributes=False), "tested function unchanged")
orig_text = original.decode("ascii")
candidate_text = candidate.decode("ascii")
start = orig_text.index("def disassembly_check(")
end = orig_text.index("\n\nclass Recorder:", start)
constant = candidate_text[candidate_text.index("PROBE_TEXT ="):candidate_text.index("\ndef require(")]
function = candidate_text[candidate_text.index("def disassembly_check("):].rstrip()
expected = orig_text[:start] + "# Exact one-operation qualification probe; not a general register liveness analyzer.\n" + constant + "\n" + function + orig_text[end:]
require(current == expected.encode("ascii"), "only checker and its fixed probe constant changed")
env = dict(re=re, require=require, OPCODE=bytes.fromhex("f00fb10a"), NORMALIZE=bytes.fromhex("89c0"))
exec(compile(ast.Module(body=nodes, type_ignores=[]), "<integrated-pure-checker>", "exec"), env)
results = []
for fixture in json.loads(fixtures_raw):
    try:
        value = env["disassembly_check"](fixture["objdump_ascii"].encode("ascii"), bytes.fromhex(fixture["text_hex"]))
    except ValueError as error:
        row = dict(label=fixture["label"], observed="REJECT", error=str(error))
    else:
        row = dict(label=fixture["label"], observed="ACCEPT", value=value)
    require(row["observed"] == fixture["expected"], "fixture outcome: " + fixture["label"])
    results.append(row)
for name, wanted in data_report["r1_inputs"].items():
    require(identity((R1 / name).read_bytes()) == wanted, "original r1 identity unchanged: " + name)
diff = "".join(difflib.unified_diff(orig_text.splitlines(keepends=True),
                                  current.decode("ascii").splitlines(keepends=True),
                                  fromfile="a/tools/qualify_hia_kernel_cas32_v1.py",
                                  tofile="b/tools/qualify_hia_kernel_cas32_v1.py"))
output = ROOT / "integration-data-readback-v1"
output.mkdir(mode=0o700, exist_ok=False)
diff_raw = diff.encode("ascii")
(output / "qualifier.patch").write_bytes(diff_raw)
report = dict(schema="heptakernel.cas32-fixed-probe-checker-integration.v1", status="PASS",
              original_qualifier=identity(original), revised_qualifier=identity(current),
              candidate=identity(candidate), fixtures=identity(fixtures_raw),
              original_data_report=identity(data_report_raw), patch=identity(diff_raw),
              pure_driver=identity(Path(__file__).read_bytes()),
              source_ast_valid=True, outside_checker_unchanged=True,
              tested_function_ast_unchanged=True, r1_original_files_unchanged=True,
              results=results, accepted=sum(x["observed"] == "ACCEPT" for x in results),
              rejected=sum(x["observed"] == "REJECT" for x in results),
              new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
              new_native_subject_calls=0, new_guest_executions=0,
              scope="Pure saved-data check only. Original r1 remains FAIL; provider/native qualification is pending.")
raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("ascii")
(output / "report.json").write_bytes(raw)
print(json.dumps(dict(status="PASS", accepted=report["accepted"], rejected=report["rejected"],
                     report=identity(raw), revised_qualifier=identity(current),
                     original_r1_files_unchanged=True, new_native_subject_calls=0), sort_keys=True))
