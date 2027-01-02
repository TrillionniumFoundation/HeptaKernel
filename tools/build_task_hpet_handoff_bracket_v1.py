#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind complete ordinary HPET handoff-bracket object graphs."""
from __future__ import annotations
import argparse, ast, json, re, shutil, struct, sys, traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Handoff bracket qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hpet_cpu_account_hook_v1 as base
import hpet_clock_domain_v1_build_support as clock_build
from hia_link_views_support import abi_records
SCHEMA = "heptakernel.task-hpet-handoff-bracket-build.v1"
SOURCE = ROOT / "src/task_hpet_handoff_bracket_v1.hepta"
ABI = ROOT / "compatibility/task-hpet-handoff-bracket-v1-abi.json"
ORACLE = ROOT / "tests/task_hpet_handoff_bracket_v1_oracle.py"
HOST = ROOT / "tests/test_task_hpet_handoff_bracket_v1.py"
EXPORTS = ("native_task_hpet_handoff_bracket_init_v1", "native_task_hpet_handoff_bracket_pair_v1")
FUNCTIONS = EXPORTS + ("hb_owner_valid", "hb_copy", "hb_zero", "hb_read", "hb_write")
ROLES = ("domain", "converter", "handoff")
CONTROLS = ("normal", "first-high-zero", "second-high-zero")
identity, sha, write, command = base.identity, base.sha, base.write_json, base.command

def source_binding():
    upstream = clock_build.source_binding()
    raw, abi = SOURCE.read_bytes(), json.loads(ABI.read_bytes())
    assert raw.splitlines()[0] == b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
    assert raw.endswith(b"\n") and not raw.endswith(b"\n\n")
    assert tuple(name.decode() for name in re.findall(rb"^fn (\w+)\(", raw, re.M)) == FUNCTIONS
    assert abi["schema"] == "heptakernel.task-hpet-handoff-bracket-abi.v1"
    assert abi["source_sha256"] == sha(raw)
    assert [r["name"] for r in abi["exports"]] == list(EXPORTS)
    assert [r["root_bytes"] for r in abi["exports"]] == [[24, 128, 512], [64, 160, 512]]
    assert abi["workspace"]["every_nonzero_preserves_all_canonical_owner_bytes"] is True
    assert abi["measurement"]["strict_hardware_cpl3_residence"] is False
    assert abi["measurement"]["legacy_cpu_user_ns_modified"] is False
    assert abi["complete_ordinary_graph"] == dict(objects=3, abi_records=7,
        external_relocations=4, original_domain_and_converter_complete=True)
    for name, digest in abi["untouched_sources"].items():
        assert sha((ROOT / name).read_bytes()) == digest
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=abi, original_clock=upstream)

def control_source(name):
    raw = clock_build.SOURCE.read_bytes()
    if name == "normal":
        return raw
    assert name in CONTROLS[1:]
    begin = raw.index(b"block converted(")
    end = raw.index(b"\nblock bad_shape()", begin)
    block = raw[begin:end]
    pattern = rb'  (v[0-9]+):u64 = const\(\) {"value":0}\n  ret\(\1\)'
    found = list(re.finditer(pattern, block))
    assert len(found) == 1
    matched = found[0]
    if name == "first-high-zero":
        replacement = b'  controlled_status:u64 = const() {"value":4294967296}\n  ret(controlled_status)'
    else:
        replacement = (b'  controlled_count:u64 = const() {"value":3}\n'
            b'  controlled_selected:bool = compare.eq(converted_count,controlled_count)\n'
            b'  branch controlled_selected controlled_failure() controlled_success()\n'
            b'block controlled_failure()\n'
            b'  controlled_status:u64 = const() {"value":4294967296}\n'
            b'  ret(controlled_status)\n'
            b'block controlled_success()\n'
            b'  controlled_zero:u64 = const() {"value":0}\n'
            b'  ret(controlled_zero)')
    changed = block[:matched.start()] + replacement + block[matched.end():]
    candidate = raw[:begin] + changed + raw[end:]
    assert candidate != raw and candidate.replace(replacement, matched.group(0), 1) == raw
    return candidate

def expected_source(role, control="normal"):
    return (control_source(control) if role == "domain" else
            clock_build.CONVERTER_SOURCE.read_bytes() if role == "converter" else SOURCE.read_bytes())

def inspect(row, role):
    raw = Path(row["object"]["path"]).read_bytes()
    parsed = base.object_elf(raw)
    section = parsed["sections"][".text"]
    records = abi_records(Path(row["object"]["path"]))
    got = [[r[k] for k in ("name", "kind", "parameters", "result", "effects",
                          "register_words", "calls", "contract")] for r in records]
    wanted = (clock_build.RECORDS[role] if role in ("domain", "converter") else
              [[name, 2, [6, 6, 7], 1, 14, 6, 0, 1] for name in EXPORTS] +
              [[clock_build.author.EXPORTS[1], 1, [6, 6, 7], 1, 14, 6, 3, 1]])
    assert got == wanted, (role, got, wanted)
    exports = {n for n, s in parsed["symbols"].items()
               if s["info"] == 18 and s["section"] == section["index"]}
    expected_exports = set(EXPORTS if role == "handoff" else
                           clock_build.author.EXPORTS if role == "domain" else
                           (clock_build.author.CONVERTER,))
    assert exports == expected_exports
    undefined = {n for n, s in parsed["symbols"].items() if n and s["section"] == 0}
    assert undefined == ({clock_build.author.EXPORTS[1]} if role == "handoff" else
                         {clock_build.author.CONVERTER} if role == "domain" else set())
    metadata = parsed["sections"][".hia.abi"]
    assert metadata["data"][:8] == b"HIALVW01"
    assert struct.unpack_from("<3Q", metadata["data"], 8) == (1, len(records), 320)
    assert sum(s["size"] for s in parsed["sections"].values() if s["type"] in (4, 9)) == (
        72 if role == "handoff" else 24 if role == "domain" else 0)
    return dict(exports=sorted(exports), abi_records=records,
                text_bytes=len(section["data"]), text_sha256=sha(section["data"]))

def compile_object(directory, compiler, role, control="normal"):
    directory.mkdir(parents=True, exist_ok=False)
    source = expected_source(role, control)
    (directory / "source.hepta").write_bytes(source)
    outputs = [command(directory, "compile-" + str(i), [compiler], data=source, env={"PATH": ""})
               for i in range(2)]
    assert outputs[0] == outputs[1] and outputs[0].startswith(b"\x7fELF")
    obj = directory / (role + ".o")
    obj.write_bytes(outputs[0])
    result = dict(role=role, control=control, object=identity(obj), source=identity(directory / "source.hepta"),
                  compiler=identity(compiler), compile_outputs=[identity(directory / ("compile-" + str(i) + ".stdout"))
                  for i in range(2)], identical_real_compilations=2)
    result["binding"] = inspect(result, role)
    return result

def bind_graph(library, objects):
    parsed = base.elf(Path(library).read_bytes())
    assert parsed["bits"] == 64 and parsed["kind"] == 3
    assert ".rela.dyn" not in parsed["sections"] and ".rela.plt" not in parsed["sections"]
    adapted = dict(parsed, sections=dict(parsed["sections"], **{".native": parsed["sections"][".text"]}))
    result = base.bind_objects(adapted, {role: row["object"] for role, row in objects.items()})
    assert result["complete_object_count"] == 3
    assert sum(len(r["relocations"]) for r in result["objects"].values()) == 4
    return result

def stack_proof(library, stdout):
    parsed = base.elf(Path(library).read_bytes())
    section = parsed["sections"][".text"]
    symbols = {n: r["value"] for n, r in parsed["symbols"].items()}
    instructions = base.hardware.parse_decoding(section["data"], section["address"], stdout)
    policy = base.stack.load_policy()
    assert policy["minimum_capacity_multiple"] == 3 and policy["additional_reserve_bytes"] == 4096
    exports = (*clock_build.EXPORTS, *EXPORTS)
    roots = {}
    for name in exports:
        analyzer = base.stack.Analyzer(instructions, [(section["address"], section["address"] + section["size"])],
                                       symbols, -1, 262144)
        bound = analyzer.function(symbols[name])
        assert bound["return_sites"] and not analyzer.handoff_sites
        required = 3 * (bound["bytes"] + 8) + 4096
        assert required <= 262144 - 64, (name, required)
        roots[name] = dict(bound=bound, required_bytes=required, reachable_functions=len(analyzer.functions),
                           traps=sorted(analyzer.trap_sites), arithmetic_traps=sorted(analyzer.arithmetic_trap_sites))
    return dict(roots=roots, required_bytes=max(row["required_bytes"] for row in roots.values()),
                capacity=262144, guard=64, multiplier=3, reserve=4096,
                standalone_only=True, actual_cpl3_transport_stack_qualified=False)

def snapshot(output):
    paths = set(clock_build.source_paths()) | set(base._READS)
    paths.update((SOURCE, ABI, ORACLE, HOST, Path(__file__).resolve(), Path(base.__file__).resolve()))
    pending = [p for p in paths if p.suffix == ".py"]
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        seen.add(path)
        names = set()
        for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
        for name in names:
            for parent in (ROOT, ROOT / "tools", ROOT / "tests"):
                candidate = parent / (name + ".py")
                if candidate.is_file() and candidate not in paths:
                    paths.add(candidate)
                    pending.append(candidate)
    rows = {}
    for path in sorted(paths):
        assert path.is_file() and path.resolve().is_relative_to(ROOT) and not path.is_symlink()
        name, row = str(path.relative_to(ROOT)), identity(path)
        destination = output / "source-inputs" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
        destination.chmod(row["mode"])
        assert identity(path) == row
        rows[name] = row
    return rows

def verify(path):
    path = Path(path).resolve()
    report = json.loads(path.read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    assert source_binding() == report["source_binding"]
    for name, row in report["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert (path.parent / "source-inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    for row in report["artifacts"]:
        assert identity(row["path"]) == row
    for row in [*report["tools"].values(), *report["compilers"].values()]:
        assert identity(row["path"]) == row
    assert base.disjoint.validate_compiler(Path(report["compilers"]["disjoint"]["path"]).parent) == report["compiler_qualification"]
    for row in report["compiled"].values():
        assert Path(row["source"]["path"]).read_bytes() == expected_source(row["role"], row["control"])
        for field in ("source", "object", "compiler"):
            assert identity(row[field]["path"]) == row[field]
        raw = Path(row["object"]["path"]).read_bytes()
        assert row["identical_real_compilations"] == len(row["compile_outputs"]) == 2
        for output in row["compile_outputs"]:
            assert identity(output["path"]) == output and Path(output["path"]).read_bytes() == raw
        assert inspect(row, row["role"]) == row["binding"]
    for name in CONTROLS:
        row = report["graphs"][name]
        expected = {role: report["compiled"][name if role == "domain" else role] for role in ROLES}
        assert row["objects"] == expected
        assert identity(row["library"]["path"]) == row["library"]
        assert bind_graph(row["library"]["path"], expected) == row["binding"]
        stdout = Path(row["decode"]["path"]).read_text()
        assert identity(row["decode"]["path"]) == row["decode"]
        assert stack_proof(row["library"]["path"], stdout) == row["stack"]
    assert report["actual_compiler_invocations"] == 10
    return report

def build(output, core, disjoint_dir):
    output = Path(output).resolve()
    assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", compiled={}, graphs={},
                  actual_compiler_invocations=0, native_subject_calls=0, guest_executions=0,
                  default_runtime_integrated=False, full_linux_acceptance="HOLD")
    write(output / "report.json", report)
    try:
        report["source_binding"] = source_binding()
        core, disjoint_dir = Path(core).resolve(), Path(disjoint_dir).resolve()
        assert sha(core.read_bytes()) == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        report["compiler_qualification"] = base.disjoint.validate_compiler(disjoint_dir)
        compiler = disjoint_dir / "compiler-rebuilt-2"
        report["compilers"] = dict(core=identity(core), disjoint=identity(compiler))
        tools = {name: Path(shutil.which(name)).resolve() for name in ("ld", "nm", "objdump")}
        report["tools"] = dict(python=identity(Path(sys.executable).resolve()),
                               **{name: identity(path) for name, path in tools.items()})
        for role in ("converter", "handoff"):
            report["compiled"][role] = compile_object(output / role, compiler, role)
            report["actual_compiler_invocations"] += 2
            write(output / "report.json", report)
        for control in CONTROLS:
            report["compiled"][control] = compile_object(output / control, compiler, "domain", control)
            report["actual_compiler_invocations"] += 2
            objects = {role: report["compiled"][control if role == "domain" else role] for role in ROLES}
            directory = output / (control + "-graph")
            directory.mkdir()
            admission = base.linking.admit_and_link(core, directory, [Path(row["object"]["path"]) for row in objects.values()],
                exported=EXPORTS[1], expected_object_sha256=[row["object"]["sha256"] for row in objects.values()])
            library = Path(admission["linked"]["path"])
            decoded = command(directory, "native-decode",
                [tools["objdump"], "-d", "-w", "-z", "-j", ".text", "-M", "intel", "--insn-width=16", library]).decode()
            report["graphs"][control] = dict(objects=objects, admission=admission, library=identity(library),
                binding=bind_graph(library, objects), stack=stack_proof(library, decoded),
                decode=identity(directory / "native-decode.stdout"))
            write(output / "report.json", report)
        report["source_inputs"] = snapshot(output)
        report["artifacts"] = [identity(p) for p in sorted(output.rglob("*"))
                               if p.is_file() and p != output / "report.json"]
        report["status"] = "BUILT"
        write(output / "report.json", report)
        verify(output / "report.json")
    except BaseException:
        report.update(status="FAILED", failure=traceback.format_exc())
        write(output / "report.json", report)
        raise
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    value = verify(args.verify_only) if args.verify_only else build(args.output, args.core_compiler, args.disjoint_compiler_dir)
    print(json.dumps(dict(status=value["status"], complete_ordinary_objects=3, complete_graphs=3,
        actual_compiler_invocations=value["actual_compiler_invocations"], native_subject_calls=0,
        guest_executions=0, maximum_stack_requirement=max(r["stack"]["required_bytes"] for r in value["graphs"].values())),
        sort_keys=True))

if __name__ == "__main__":
    main()
