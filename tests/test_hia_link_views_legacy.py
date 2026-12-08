#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare unchanged Core and scalar-link outputs with the separate view compiler."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from hia_link_scalar_support import SOURCES, PROVIDER, CALLER, sha
from test_hia_link_scalar_legacy import HEADER, function_capacity, block_capacity, instruction_capacity
from test_hia_link_scalar import module as scalar_module
import bootstrap_hia_link_scalar as scalar_bootstrap
import bootstrap_hia_link_views as view_bootstrap


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--scalar-compiler-dir", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    core = args.core_compiler.resolve()
    scalar = args.scalar_compiler_dir.resolve() / "compiler-rebuilt-2"
    candidate = args.compiler.resolve()
    scalar_receipt = scalar_bootstrap.validate_compiler(args.scalar_compiler_dir)
    identities = {"core": sha(core.read_bytes()), "scalar": sha(scalar.read_bytes()), "candidate": sha(candidate.read_bytes())}
    assert identities["core"] == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_text())["compiler_sha256"]
    assert identities["scalar"] == scalar_bootstrap.load_lock()["compiler_sha256"]
    assert identities["candidate"] == view_bootstrap.load_lock()["compiler_sha256"]
    cases = [("core-" + name, raw, name in ("provider", "independent"), core) for name, raw in SOURCES.items()]
    for name in ("kernel", "vfs_open_owner", "vfs_iovec", "x86_vfs_scalar_syscalls", "x86_vfs_lifecycle_syscalls", "x86_vfs_dupfd_syscalls"):
        cases.append(("core-" + name, (ROOT / "src" / (name + ".hepta")).read_bytes(), True, core))
    for name, bound, generator in (("functions", 128, function_capacity), ("blocks", 1536, block_capacity), ("instructions", 8192, instruction_capacity)):
        cases.extend((f"core-{name}-{count}", generator(count), count == bound, core) for count in (bound, bound + 1))
    owned = (HEADER + '''fn owned(a:readbuf,b:mutbuf,c:mutbuf) -> (u32) effects(alloc,trap) entry(start)
block start(a:readbuf,b:mutbuf,c:mutbuf)
  size:usize = const() {"value":1}
  owner:buffer = buffer.new(size)
  _ = owner.drop(owner)
  result:u32 = const() {"value":0}
  ret(result)
end
''').encode()
    cases.append(("core-owned-object-only", owned, True, core))
    scalar_cases = [
        ("provider", PROVIDER, True), ("caller", CALLER, True),
        ("six-parameters", scalar_module("six", ["u64"] * 6, "u64", "  ret(a5)\n"), True),
        ("seven-parameters", scalar_module("seven", ["u64"] * 7, "u64", "  ret(a6)\n"), False),
        ("view-import", CALLER.replace(b"native_add(u64,u64)", b"native_add(readbuf,u64)"), False),
        ("view-export", scalar_module("view", ["readbuf"], "usize", "  n:usize = buffer.len(a0)\n  ret(n)\n"), False),
        ("allocation-effect", PROVIDER.replace(b"effects()", b"effects(alloc)"), False),
        ("caller-effect", CALLER.replace(b"import native_add(u64,u64) -> (u64) effects()", b"import native_add(u64,u64) -> (u64) effects(read)"), False),
        ("compiler-self-rebuild", (args.scalar_compiler_dir / "candidate/candidate-self.hepta").read_bytes(), True),
    ]
    cases.extend(("scalar-" + name, raw, accepted, scalar) for name, raw, accepted in scalar_cases)
    report = dict(schema="heptakernel.hia-link-views-legacy.v1", status="FAIL", compilers=identities,
                  scalar_qualification=scalar_receipt, subject_executions=0, rows=[])
    def save():
        (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    try:
        for name, raw, accepted, original in cases:
            (args.output / (name + ".hepta")).write_bytes(raw)
            outputs, observations = [], {}
            for label, compiler in (("original", original), ("candidate", candidate)):
                result = subprocess.run([str(compiler)], input=raw, env={"PATH": ""}, capture_output=True, timeout=120)
                (args.output / (name + "." + label + ".stdout")).write_bytes(result.stdout)
                (args.output / (name + "." + label + ".stderr")).write_bytes(result.stderr)
                outputs.append(result.stdout)
                observations[label] = dict(exit=result.returncode, bytes=len(result.stdout), sha256=sha(result.stdout))
            row = dict(name=name, source_sha256=sha(raw), expected_acceptance=accepted, observations=observations,
                       complete_outputs_byte_identical=outputs[0] == outputs[1])
            report["rows"].append(row)
            save()
            assert outputs[0] == outputs[1], row
            assert all(r["exit"] == (0 if accepted else 2) for r in observations.values()), row
            assert outputs[0][:4] == b"\x7fELF" if accepted else not outputs[0], row
            if name == "scalar-compiler-self-rebuild":
                assert sha(outputs[0]) == identities["scalar"]
        assert {"core": sha(core.read_bytes()), "scalar": sha(scalar.read_bytes()), "candidate": sha(candidate.read_bytes())} == identities
        assert scalar_bootstrap.validate_compiler(args.scalar_compiler_dir) == scalar_receipt
        report.update(status="PASS", all_recorded_outputs_and_refusals_identical=True,
                      ordinary_core_limits_preserved=dict(functions=128, blocks=1536, instructions=8192),
                      unchanged_scalar_compiler_reproduced=True, formal_compatibility_proof=False)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps(dict(status=report["status"], comparisons=len(report["rows"]), subject_executions=0)))


if __name__ == "__main__":
    main()
