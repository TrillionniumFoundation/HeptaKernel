#!/usr/bin/env python3
"""Compare exact ordinary Core outputs and refusals; execute no subject code."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
HEADER = "hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n"
ENTRY = "fn entry(a:readbuf,b:mutbuf,c:mutbuf) -> (u32) effects() entry(start)\nblock start(a:readbuf,b:mutbuf,c:mutbuf)\n  result:u32 = const() {\"value\":0}\n  ret(result)\nend\n"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def function_capacity(count):
    return (HEADER + ENTRY + "".join(f"fn helper_{i}() -> (u32) effects() entry(start)\nblock start()\n  value:u32 = const() {{\"value\":{i}}}\n  ret(value)\nend\n" for i in range(count-1))).encode()


def block_capacity(count):
    pieces = [HEADER]
    function = 0
    while count:
        blocks = min(count, 256)
        params = "a:readbuf,b:mutbuf,c:mutbuf" if function == 0 else ""
        pieces.append(f"fn helper_{function}({params}) -> (u32) effects() entry(block_0)\n")
        for i in range(blocks):
            pieces.append(f"block block_{i}({params if i == 0 else ''})\n")
            if i + 1 < blocks:
                pieces.append(f"  jump block_{i+1}()\n")
            else:
                pieces.append("  result:u32 = const() {\"value\":0}\n  ret(result)\n")
        pieces.append("end\n")
        count -= blocks
        function += 1
    return "".join(pieces).encode()


def instruction_capacity(count):
    pieces = [HEADER, ENTRY]
    count -= 1
    function = 0
    while count:
        operations = min(count, 1024)
        pieces.append(f"fn helper_{function}() -> (u32) effects() entry(start)\nblock start()\n")
        for i in range(operations):
            pieces.append(f"  value_{i}:u32 = const() {{\"value\":{i}}}\n")
        pieces.append(f"  ret(value_{operations-1})\nend\n")
        count -= operations
        function += 1
    return "".join(pieces).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    ORIGINAL = args.core_compiler.resolve()
    CANDIDATE = args.compiler.resolve()
    args.output.mkdir(exist_ok=False)
    from hia_link_scalar_support import SOURCES
    cases = [(name, raw, name in ("provider", "independent")) for name, raw in SOURCES.items()]
    for path in ("src/kernel.hepta", "src/vfs_open_owner.hepta", "src/vfs_iovec.hepta",
                 "src/x86_vfs_scalar_syscalls.hepta", "src/x86_vfs_lifecycle_syscalls.hepta", "src/x86_vfs_dupfd_syscalls.hepta"):
        cases.append((Path(path).stem, (ROOT / path).read_bytes(), True))
    for name, bound, generator in (("functions",128,function_capacity), ("blocks",1536,block_capacity), ("instructions",8192,instruction_capacity)):
        cases.extend([(f"{name}-{bound}", generator(bound), True), (f"{name}-{bound+1}", generator(bound+1), False)])
    cases.append(("legacy-owned-allocator", (HEADER + '''fn owned(a:readbuf,b:mutbuf,c:mutbuf) -> (u32) effects(alloc,trap) entry(start)
block start(a:readbuf,b:mutbuf,c:mutbuf)
  size:usize = const() {"value":1}
  owner:buffer = buffer.new(size)
  _ = owner.drop(owner)
  result:u32 = const() {"value":0}
  ret(result)
end
''').encode(), True))
    identities = {"original":sha(ORIGINAL.read_bytes()), "candidate":sha(CANDIDATE.read_bytes())}
    assert identities == {"original":"87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54",
                          "candidate":"399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936"}
    report = dict(status="FAIL", compilers=identities, subject_executions=0, formal_compatibility_proof=False, rows=[])
    def save():
        (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    try:
        for name, raw, accepted in cases:
            (args.output / (name + ".hepta")).write_bytes(raw)
            observations = {}
            outputs = []
            for label, compiler in (("original", ORIGINAL), ("candidate", CANDIDATE)):
                result = subprocess.run([str(compiler)], input=raw, env={"PATH":""}, capture_output=True, timeout=60)
                (args.output / (name + "." + label + ".stdout")).write_bytes(result.stdout)
                (args.output / (name + "." + label + ".stderr")).write_bytes(result.stderr)
                observations[label] = dict(exit=result.returncode, bytes=len(result.stdout), sha256=sha(result.stdout))
                outputs.append(result.stdout)
            row = dict(name=name, source_sha256=sha(raw), expected_acceptance=accepted, observations=observations,
                       complete_outputs_byte_identical=outputs[0]==outputs[1])
            report["rows"].append(row)
            save()
            assert outputs[0] == outputs[1]
            if accepted:
                assert all(row["exit"] == 0 for row in observations.values()) and outputs[0][:4] == b"\x7fELF", row
            else:
                assert all(row["exit"] == 2 and row["bytes"] == 0 for row in observations.values()), row
            print(json.dumps(dict(name=name, accepted=accepted, identical=True)), flush=True)
        assert sha(ORIGINAL.read_bytes()) == identities["original"] and sha(CANDIDATE.read_bytes()) == identities["candidate"]
        report.update(status="PASS", all_recorded_outputs_and_refusals_identical=True,
                      ordinary_core_limits_preserved=dict(functions=128, blocks=1536, instructions=8192),
                      legacy_allocator_object_only=True, new_link_profile_allocator_allowed=False)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()


if __name__ == "__main__":
    main()
