#!/usr/bin/env python3
"""Use saved r1 data and rejected synthetic data; never load a code image."""
import ast
import hashlib
import json
from pathlib import Path
import re
import struct
import types

ROOT = Path("/tmp/heptakernel-a10c-cas32-disassembly-repair-v1")
R1 = Path("/tmp/heptakernel-a10c-cas32-native-r1/provider")
OUTPUT = ROOT / "data-controls-v1"
OUTPUT.mkdir(mode=0o700, exist_ok=False)

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def require(condition, message):
    if not condition:
        raise ValueError(message)

inputs = {}
for name in ("qualification.json", "probe.o", "commands/probe-disassembly/stdout.bin",
             "inputs/tools/qualify_hia_kernel_cas32_v1.py",
             "commands/probe-1/stdout.bin", "commands/probe-2/stdout.bin"):
    inputs[name] = (R1 / name).read_bytes()
original_source = inputs["inputs/tools/qualify_hia_kernel_cas32_v1.py"]
assert identity(original_source)["sha256"] == "21df56b399a7dc7ff3d66c3cf49ef1932b3fe460973570545d851746e683bc7d"
report_r1 = json.loads(inputs["qualification.json"])
assert report_r1["status"] == "FAIL" and report_r1["phase"] == "independent-encoding-oracles"
assert report_r1["error"]["message"] == "additional target-register memory operation"
assert report_r1["process_counts"] == dict(compiler_started=42, compiler_completed=42,
    c_compiler_started=0, c_compiler_completed=0, observer_started=0, observer_completed=0)
obj = inputs["probe.o"]
assert obj == inputs["commands/probe-1/stdout.bin"] == inputs["commands/probe-2/stdout.bin"]
header = struct.unpack_from("<16sHHIQQQIHHHHHH", obj)
sections = [struct.unpack_from("<IIQQQQIIQQ", obj, header[6] + i * header[11])
            for i in range(header[12])]
strings = sections[header[13]]
names = obj[strings[4]:strings[4] + strings[5]]
texts = [s for s in sections if names[s[0]:].split(b"\0", 1)[0] == b".text"]
assert len(texts) == 1
section = texts[0]
machine = obj[section[4]:section[4] + section[5]]
assert identity(machine)["sha256"] == "6734e24ad22483f208c55525d48bc2f8d0ef4346017c0a5d24042ba8a7184f3c"
raw = inputs["commands/probe-disassembly/stdout.bin"]
assert identity(raw)["sha256"] == "59b006ea6d2e30e36e78f11fd7e4b0cbdd89b3a7ba9bbfde7f9e72cdeb29a78e"

node = [n for n in ast.parse(original_source).body
        if isinstance(n, ast.FunctionDef) and n.name == "disassembly_check"]
assert len(node) == 1
old = dict(re=re, require=require, OPCODE=bytes.fromhex("f00fb10a"), NORMALIZE=bytes.fromhex("89c0"))
exec(compile(ast.Module(body=node, type_ignores=[]), "retained-r1-disassembly-function", "exec"), old)
try:
    old["disassembly_check"](raw, machine)
except ValueError as error:
    assert str(error) == "additional target-register memory operation"
    old_rejection = str(error)
else:
    raise AssertionError("Original false positive not reproduced from retained data")

candidate_path = ROOT / "fixed_probe_check.py"
candidate_raw = candidate_path.read_bytes()
candidate = types.ModuleType("fixed_probe_data_reader")
exec(compile(candidate_raw, str(candidate_path), "exec"), candidate.__dict__)
assert candidate.PROBE_TEXT == machine

rows = []
for line in raw.decode().splitlines():
    match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(.*?)\s*$", line)
    if match:
        rows.append((int(match[1], 16), bytes.fromhex(match[2]), match[3]))

def rendered(items):
    return ("\n".join("%4x: %s\t%s" % (pos, binary.hex(" "), instruction)
                      for pos, binary, instruction in items) + "\n").encode()

def mutation(label, pos, binary_hex, instruction):
    changed = bytes.fromhex(binary_hex)
    items = list(rows)
    index = next(i for i, row in enumerate(items) if row[0] == pos)
    assert len(items[index][1]) == len(changed)
    data = bytearray(machine)
    data[pos:pos + len(changed)] = changed
    items[index] = (pos, changed, instruction)
    return dict(label=label, raw=rendered(items), machine=bytes(data), expected="REJECT")

fixtures = [
    dict(label="actual-r1-objdump", raw=raw, machine=machine, expected="ACCEPT"),
    dict(label="relocated-log-prefix", raw=raw.replace(str(R1).encode(), b"/retained/provider"),
         machine=machine, expected="ACCEPT"),
    mutation("extra-target-read-before-rebind", 0x69, "488b8200000000", "mov rax,QWORD PTR [rdx+0x0]"),
    mutation("extra-target-write-before-rebind", 0x62, "48898200000000", "mov QWORD PTR [rdx+0x0],rax"),
    mutation("target-reload-masquerades-as-result", 0x70, "488b95e0ffffff", "mov rdx,QWORD PTR [rbp-0x20]"),
    mutation("overwrite-saved-result-pointer", 0x62, "488985f8ffffff", "mov QWORD PTR [rbp-0x8],rax"),
    mutation("save-wrong-result-register", 0x0f, "488995f8ffffff", "mov QWORD PTR [rbp-0x8],rdx"),
    mutation("alias-target-read-before-alignment-guard", 0x1d, "488b8000000000", "mov rax,QWORD PTR [rax+0x0]"),
    dict(label="disassembly-byte-mismatch", raw=raw, machine=machine[:0x69] + b"\x90" + machine[0x6a:],
         expected="REJECT"),
    dict(label="omitted-instruction", raw=rendered([row for row in rows if row[0] != 0x69]),
         machine=machine, expected="REJECT"),
    dict(label="duplicate-instruction", raw=rendered(rows[:1] + rows), machine=machine, expected="REJECT"),
    dict(label="false-result-reload-description",
         raw=raw.replace(b"mov    rdx,QWORD PTR [rbp-0x8]", b"mov    rdx,QWORD PTR [rbp-0x20]"),
         machine=machine, expected="REJECT"),
]
results = []
for fixture in fixtures:
    result = dict(label=fixture["label"], expected=fixture["expected"],
                  objdump=identity(fixture["raw"]), text=identity(fixture["machine"]))
    try:
        value = candidate.disassembly_check(fixture["raw"], fixture["machine"])
    except ValueError as error:
        result.update(observed="REJECT", error=str(error))
    else:
        result.update(observed="ACCEPT", value=value)
    assert result["observed"] == result["expected"], result
    results.append(result)

for name, original in inputs.items():
    assert (R1 / name).read_bytes() == original
frozen_fixtures = [dict(label=f["label"], expected=f["expected"],
    objdump_ascii=f["raw"].decode("ascii"), text_hex=f["machine"].hex()) for f in fixtures]
fixture_raw = (json.dumps(frozen_fixtures, indent=2, sort_keys=True) + "\n").encode()
(OUTPUT / "fixtures.json").write_bytes(fixture_raw)
result = dict(schema="heptakernel.cas32-fixed-probe-disassembly-data-controls.v1", status="PASS",
    original_r1_failure_reproduced=old_rejection, r1_original_files_unchanged=True,
    r1_inputs={name: identity(value) for name, value in inputs.items()},
    candidate=identity(candidate_raw), fixture_file=identity(fixture_raw),
    accepted=sum(r["observed"] == "ACCEPT" for r in results),
    rejected=sum(r["observed"] == "REJECT" for r in results), results=results,
    new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
    new_native_subject_calls=0, new_guest_executions=0,
    proof_scope="The fixed one-operation qualification probe only; all controls are non-executed data")
raw_report = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
(OUTPUT / "report.json").write_bytes(raw_report)
print(json.dumps(dict(status="PASS", accepted=result["accepted"], rejected=result["rejected"],
    candidate=result["candidate"], report=identity(raw_report), original_r1_files_unchanged=True,
    new_hia_compiler_invocations=0, new_native_subject_calls=0), sort_keys=True))
