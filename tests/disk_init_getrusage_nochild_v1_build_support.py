#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the separate getrusage route and both complete ordinary providers."""
from __future__ import annotations
import argparse, ast, json, shutil, sys, types
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"), str(ROOT/"tests")]
import author_disk_init_getrusage_nochild_v1 as author
import task_getrusage_owned_frame_build_support as frame
import task_getrusage_owned_copyout_build_support as base
import task_getrusage_values_step_build_support as values
import bootstrap_hia_user_views as user_compiler
sha, identity, write_json = base.sha, base.identity, base.write_json
SOURCE, ABI, BOOT = author.SOURCE, author.ABI, author.BOOT
EXPORT, SELECT_EXPORT = author.EXPORT, author.SELECT_EXPORT
SCHEMA = "heptakernel.disk-init-getrusage-nochild-native.v1"
IMPORTS = base.CALLER_IMPORTS
EXPORTS = {SELECT_EXPORT:([6],1,10,0), EXPORT:([7,6,7],1,30,0)}

def source_paths():
    seeds = set(frame.source_paths())
    seeds |= {SOURCE, ABI, BOOT, author.ORIGINAL_BOOT, Path(author.__file__), Path(__file__)}
    modules, seen_modules = [author.initial], set()
    while modules:
        module = modules.pop()
        if module.__name__ in seen_modules:
            continue
        seen_modules.add(module.__name__)
        path = Path(module.__file__)
        assert not path.is_symlink() and path.resolve() == path and path.is_relative_to(ROOT)
        seeds.add(path)
        for value in vars(module).values():
            if isinstance(value, Path) and value.is_file() and value.is_relative_to(ROOT):
                seeds.add(value)
            if isinstance(value, types.ModuleType) and getattr(value, "__file__", None):
                path = Path(value.__file__)
                if path.is_relative_to(ROOT):
                    modules.append(value)
    pending, found = list(seeds), set()
    while pending:
        path = pending.pop()
        assert not path.is_symlink() and path.resolve() == path, path
        assert path.is_file() and path.is_relative_to(ROOT), path
        if path in found:
            continue
        found.add(path)
        if path.suffix != ".py":
            continue
        names = []
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                names.extend(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                names.append(node.module.split(".")[0])
        for name in names:
            for directory in (ROOT, ROOT/"tools", ROOT/"tests"):
                candidate = directory/(name+".py")
                if candidate.is_file():
                    pending.append(candidate)
    return sorted(found)

def source_binding():
    assert SOURCE.read_bytes() == author.source()
    assert BOOT.read_bytes() == author.boot()
    contract = json.loads(ABI.read_bytes())
    assert contract == author.contract()
    assert contract["root_bytes"] == [160,65600,5344]
    assert contract["selector"]["root_bytes"] == [160]
    raw = SOURCE.read_bytes()
    assert raw.count(b"\nimport ") == 3
    assert raw.splitlines()[1] == ("exports("+SELECT_EXPORT+","+EXPORT+")").encode()
    assert not any(token in raw for token in (b"x86.", b"buffer.address", b"borrow.address"))
    return dict(source=identity(SOURCE), abi=identity(ABI), boot=identity(BOOT),
                author=identity(Path(author.__file__)), contract=contract,
                retained_owned_frame=frame.source_binding())

def scope():
    return dict(native_subject_calls=0, privileged_host_calls=0, guest_executions=0,
                actual_runtime_image_bound=False, actual_syscall_stack_proved=False,
                no_child_runtime_capability_proved=False, default_runtime_adopted=False,
                unified_mixed_profile_gate_claimed=False, full_linux_acceptance="HOLD")

def build(output, args):
    output = Path(output).resolve()
    assert not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output)
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), **scope())
    try:
        result["binding"] = source_binding()
        paths = source_paths()
        result["source_inputs"] = base.input_manifest(paths)
        for path in paths:
            target = output/"inputs"/path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        result["source_check"] = base.check_inputs(result["source_inputs"], output)
        directory = Path(args.user_views_compiler_dir).resolve()
        result["user_compiler_qualification"] = user_compiler.validate_compiler(directory)
        result["user_compiler"] = identity(directory/"compiler-rebuilt-2")
        result["tools"] = {name:identity(shutil.which(name)) for name in ("ld","nm","objcopy","objdump")}
        result["tools"]["python"] = identity(sys.executable)
        result["route"] = base.compile_pair(output/"objects", Path(result["user_compiler"]["path"]),
                                             "getrusage-nochild-route", SOURCE.read_bytes())
        result["route_contract"] = base.user_contract.inspect_object(
            Path(result["route"]["path"]).read_bytes(), imports=IMPORTS, exports=EXPORTS)
        assert len(result["route_contract"]["records"]) == 5
        assert len(result["route_contract"]["relocations"]) == 3
        result["ordinary"] = values.build(output/"ordinary", core_compiler=args.core_compiler,
                                           disjoint_compiler_dir=args.disjoint_compiler_dir)
        result["objects"] = dict(route=result["route"], values=result["ordinary"]["objects"]["caller"],
                                rusage=result["ordinary"]["objects"]["rusage"])
        result.update(status="COMPILED", unique_complete_objects=3, complete_exports=6,
                      abi_records=10, external_relocations=4, completed_source_pairs=3,
                      completed_source_compiles=6, native_gate_compile_invocations=1)
        result["all_artifacts"] = base.artifacts(output)
        verify(result)
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output/"report.json", result)
    return result

def verify(result):
    assert result["schema"] == SCHEMA and result["status"] == "COMPILED"
    assert result["binding"] == source_binding()
    assert set(result["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths()}
    assert result["source_check"] == base.check_inputs(result["source_inputs"], result["output"])
    for name, row in result["tools"].items():
        assert identity(sys.executable if name == "python" else shutil.which(name)) == row
    compiler = result["user_compiler"]
    assert identity(compiler["path"]) == compiler
    assert user_compiler.validate_compiler(Path(compiler["path"]).parent) == result["user_compiler_qualification"]
    raw = base.verify_pair(result["route"], SOURCE.read_bytes())
    assert result["route"]["compiler"] == compiler
    contract = base.user_contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    assert contract == result["route_contract"]
    assert len(contract["records"]) == 5 and len(contract["relocations"]) == 3
    ordinary = values.verify(result["ordinary"])
    assert ordinary["control"] is None
    assert result["objects"] == dict(route=result["route"], values=ordinary["objects"]["caller"],
                                     rusage=ordinary["objects"]["rusage"])
    assert (result["unique_complete_objects"], result["complete_exports"], result["abi_records"],
            result["external_relocations"], result["completed_source_pairs"],
            result["completed_source_compiles"], result["native_gate_compile_invocations"]) == (3,6,10,4,3,6,1)
    assert result["all_artifacts"] == base.artifacts(result["output"])
    for key, value in scope().items():
        assert result[key] == value, key
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("core-compiler","disjoint-compiler-dir","user-views-compiler-dir","output","verify-only"):
        parser.add_argument("--"+name, type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.output is args.core_compiler is args.disjoint_compiler_dir is args.user_views_compiler_dir is None
        before = args.verify_only.read_bytes()
        result = verify(json.loads(before))
        assert args.verify_only.read_bytes() == before
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir and args.user_views_compiler_dir
        result = build(args.output, args)
    print(json.dumps({key:result[key] for key in ("status","unique_complete_objects",
        "complete_exports","abi_records","external_relocations","completed_source_compiles",
        "native_subject_calls","guest_executions")}, sort_keys=True))
if __name__ == "__main__":
    main()
