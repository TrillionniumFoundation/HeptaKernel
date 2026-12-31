#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and statically bind the valid five-object exec pathname graph.

This command never loads its linked ELF or invokes a subject entry. The ordinary
native admission gate is explicitly not executed: the original gate helper loads
and calls generated code. Original compiler validators, source checks, object ABI
readers, sealed linker inputs and complete linked-text observers remain in use.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static binding requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]

import author_disk_init_exec_path_capture_v1 as author
import disk_init_production_exec_capture_v1_build_support as production
import disk_init_usercopy_plan_build_support as planner
import disk_init_usercopy_transfer_build_support as transfer
import restore_hia_selected_runtime_toolchains_v1 as selected
import userviews_contract as user_contract
import vfs_path_stat_root_build_support as rootstat

SCHEMA = "heptakernel.disk-init-exec-path-static-link.v1"
PROFILES = ("core", "kernel", "views", "disjoint", "user-views")
ORDER = ("caller", "ownership", "plan", "transfer", "root_stat")
IMPORTS = {
    "native_disk_init_usercopy_plan": ([6, 6, 7], 1, 14, 1),
    "native_disk_init_usercopy": ([6, 6, 7], 1, 30, 1),
    "native_vfs_path_stat_root": ([6, 7, 6], 1, 14, 1),
}
EXPORTS = {"native_disk_init_exec_path_capture_v1": ([6, 6, 7], 1, 30, 0)}
identity = production.identity
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def write_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    temporary = path.with_suffix(path.suffix + ".new")
    with temporary.open("xb") as stream:
        stream.write(raw)
    temporary.replace(path)


def source_paths(catalog, core_catalog):
    paths = set(planner.source_paths()) | set(transfer.source_paths()) | set(rootstat.source_paths())
    paths.update(ROOT / name for name in author.PINS)
    paths.update((author.SOURCE, author.ABI, Path(author.__file__).resolve(),
                  Path(production.__file__).resolve(), Path(__file__).resolve(),
                  selected.base.CATALOG, selected.CORE_CATALOG,
                  ROOT / "compatibility/linux-source-lock.json"))
    paths.update(ROOT / name for name in catalog["validator_inputs"])
    paths.update(ROOT / name for name in core_catalog["consumer_inputs"])
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT):
                paths.add(path)
    require(all(p.is_file() and p.is_relative_to(ROOT) for p in paths),
            ("Incomplete original source closure", [str(p) for p in paths if not p.is_file()]))
    return sorted(paths)


def qualify(toolchain_root):
    receipt_path = toolchain_root / "report.json"
    before = identity(receipt_path)
    receipt = json.loads(receipt_path.read_bytes())
    require(receipt["status"] == "SELECTED_COMPILERS_ADMITTED" and
            tuple(receipt["selected_profiles"]) == PROFILES,
            "Five original selected compiler profiles required")
    catalog, _ = selected.base.load_catalog()
    core_catalog = selected.base.checked_json(
        selected.base.read_regular(selected.CORE_CATALOG, selected.CORE_CATALOG_ID))
    selected.check_sources(catalog, core_catalog)
    selected.base.verify_tree(toolchain_root, receipt["selected_inventory"], report_allowed=True)
    result = selected.qualify(toolchain_root, catalog, core_catalog, list(PROFILES))
    for key, value in result.items():
        require(value == receipt[key], ("Original selected qualification changed", key))
    selected.base.verify_tree(toolchain_root, receipt["selected_inventory"], report_allowed=True)
    selected.check_sources(catalog, core_catalog)
    require(identity(receipt_path) == before, "Original compiler receipt changed")
    return dict(original_receipt=before, original_receipt_unchanged=True, **result), catalog, core_catalog


def execution_observer(compilers, tools, output):
    """Record allowed tool invocations; refuse any generated-library load."""
    allowed = {str(Path(row["path"]).resolve()): identity(row["path"])
               for row in (*compilers.values(), *tools.values())}
    compiler_paths = {str(Path(row["path"]).resolve()) for row in compilers.values()}
    observations, blocked = [], []

    def environment_digest(environment):
        values = os.environ if environment is None else environment
        return sha(json.dumps(sorted(dict(values).items()), separators=(",", ":")).encode())

    def check_command(executable, argv, environment):
        path = str(Path(executable).resolve())
        argv = list(map(str, argv))
        require(str(executable) == path and argv and argv[0] == path,
                "Build tools require canonical absolute paths")
        require(path in allowed and identity(path) == allowed[path], "Unadmitted build tool")
        if path in compiler_paths:
            require(argv == [path] and environment == {"PATH": ""},
                    "Compiler invocation must compile stdin with empty PATH")
        elif path == tools["nm"]["path"]:
            require(len(argv) == 3 and argv[1] == "-u" and
                    Path(argv[2]).is_relative_to(output), "Only original undefined-symbol inspection")
        elif path == tools["objcopy"]["path"]:
            require(len(argv) == 5 and argv[1:3] ==
                    ["--redefine-sym", "f0=native_disk_init_usercopy"] and
                    all(Path(arg).is_relative_to(output) for arg in argv[3:]),
                    "Only original terminal public-symbol adaptation")
        elif path == tools["ld"]["path"]:
            require(len(argv) == 13 and argv[1:7] ==
                    ["-shared", "-Bsymbolic", "--no-undefined", "-z", "noexecstack", "-o"] and
                    Path(argv[7]).is_relative_to(output) and
                    all(arg.startswith("/proc/self/fd/") and arg[14:].isdigit() for arg in argv[8:]),
                    "Only valid five-object sealed static graph linkage")
        else:
            raise AssertionError("No supported static role for build tool")
        return path, argv

    def observe(event, arguments):
        if event in ("ctypes.dlopen", "ctypes.dlsym", "os.system", "os.exec"):
            blocked.append(dict(event=event))
            raise RuntimeError("Operation outside static compilation scope: " + event)
        if event in ("os.posix_spawn", "os.posix_spawnp"):
            executable, argv, environment = arguments
            try:
                path, argv = check_command(executable, argv, environment)
                require(observations and observations[-1]["argv"] == argv and
                        observations[-1]["environment_sha256"] == environment_digest(environment) and
                        "posix_spawn_event" not in observations[-1],
                        "Spawn must match the same preceding checked subprocess request")
                observations[-1]["posix_spawn_event"] = event
            except BaseException:
                blocked.append(dict(event=event, executable=str(executable)))
                raise
            return
        if event != "subprocess.Popen":
            return
        executable, argv, cwd, environment = arguments
        try:
            path, argv = check_command(executable, argv, environment)
        except BaseException:
            blocked.append(dict(event=event, executable=str(executable)))
            raise
        observations.append(dict(executable=allowed[path], argv=argv,
                                 cwd=None if cwd is None else str(cwd),
                                 environment=environment,
                                 environment_sha256=environment_digest(environment),
                                 compiler=path in compiler_paths))
    sys.addaudithook(observe)
    return observations, blocked


def compile_caller(directory, compiler):
    directory.mkdir()
    source = author.SOURCE.read_bytes()
    (directory / "source.hepta").write_bytes(source)
    runs = [transfer.standalone._run(directory, "compile-" + str(index), [compiler],
                                    input=source, env={"PATH": ""})
            for index in range(2)]
    require(runs[0] == runs[1], "Caller compilation is not reproducible")
    observed = user_contract.inspect_object(runs[0], imports=IMPORTS, exports=EXPORTS)
    require(len(observed["records"]) == 4 and len(observed["relocations"]) == 3,
            "Caller ABI inventory changed")
    obj = directory / "caller.o"
    obj.write_bytes(runs[0])
    return dict(path=str(obj), object_sha256=sha(runs[0]), source=identity(directory / "source.hepta"),
                original_source=identity(author.SOURCE), compiler=identity(compiler),
                identical_compiles=2, contract=observed,
                actual_entry_calls=0)


def ordinary_object(directory, compiler, name, source):
    directory.mkdir()
    row = rootstat.native.strict.compile_twice(compiler, directory, name, source.read_bytes())
    row.update(original_source=identity(source), source=identity(directory / (name + ".hepta")),
               original_compile_helper=identity(Path(rootstat.native.strict.__file__)),
               actual_entry_calls=0)
    return row


def link_graph(directory, objects, tools):
    directory.mkdir()
    paths = [Path(objects[role]["path"]) for role in ORDER]
    digests = [objects[role]["object_sha256"] for role in ORDER]
    final = directory / "exec-path-real.so"
    with production.retained.sealed_objects(paths, digests) as sealed:
        require(sealed["sha256"] == digests, "Sealed graph identities changed")
        argv = [tools["ld"]["path"], "-shared", "-Bsymbolic", "--no-undefined",
                "-z", "noexecstack", "-o", str(final), *map(str, sealed["paths"])]
        transfer.standalone._run(directory, "link", argv, pass_fds=sealed["descriptors"])
        production.retained.verify_originals(paths, sealed["payloads"])
        seals = dict(object_sha256=digests, seal_masks=sealed["seals"],
                     immutable_memfd_link_inputs=True, complete_input_readback=True)
    binding = production.linked_bindings(paths, final)
    require(len(binding["objects"]) == 5 and
            sum(len(row["rel32"]) for row in binding["objects"]) == 4,
            "Five-object graph or external relocation inventory changed")
    require(set(binding["closed_exports"]) == set(EXPORTS) | set(IMPORTS) |
            {"native_disk_init_anon_ownership"}, "Graph exports changed")
    ordinary_records = [row for role in ("ownership", "plan", "root_stat")
                        for row in production.abi_records(Path(objects[role]["path"]))]
    ordinary = user_contract.bind_ordinary_providers(objects["caller"]["contract"], ordinary_records)
    require({row["name"] for row in ordinary} ==
            {"native_disk_init_usercopy_plan", "native_vfs_path_stat_root"},
            "Ordinary caller imports changed")
    return dict(object_order=list(ORDER), object_paths=list(map(str, paths)),
                object_sha256=digests, shared_library=identity(final),
                linker=tools["ld"], argv=argv, sealed_inputs=seals,
                linked_text_and_metadata=binding, ordinary_import_binding=ordinary,
                native_prelink_gate=dict(status="NOT_EXECUTED_BY_SCOPE",
                    reason="Original ordinary gate loads and invokes generated code; mixed privileged graph has no gate claim"),
                host_transport_model=None, actual_entry_calls=0)


def build(output, toolchain_root):
    output = output.absolute()
    require(output == output.resolve() and not output.exists() and not output.is_relative_to(ROOT),
            "Fresh absolute output outside checkout required")
    toolchain_root = toolchain_root.resolve(strict=True)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  scope="valid source compilation and static ELF binding only",
                  subject_calls=0, generated_library_loads=0, guest_executions=0,
                  physical_copy_executions=0, native_admission_gate_executions=0,
                  runtime_qualified=False, full_linux_acceptance="HOLD")
    observations, blocked = [], []
    try:
        qualification, catalog, core_catalog = qualify(toolchain_root)
        report["toolchain_qualification"] = qualification
        compilers = qualification["compilers"]
        tools = {name: identity(Path(shutil.which(name)).resolve()) for name in ("ld", "nm", "objcopy")}
        report["tools"] = tools
        observations, blocked = execution_observer(compilers, tools, output)
        inputs = {str(p.relative_to(ROOT)): identity(p) for p in source_paths(catalog, core_catalog)}
        report["source_inputs"] = inputs
        for name, row in inputs.items():
            raw = (ROOT / name).read_bytes()
            require(sha(raw) == row["sha256"], ("Source changed before snapshot", name))
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        source, contract = author.compose()
        report["authored"] = author.check()
        require(author.SOURCE.read_bytes() == source and contract["exact_root_bytes"] == [160, 122880, 132096],
                "Caller source contract changed")
        require(set(contract["imports"]) == set(IMPORTS) and contract["export"] in EXPORTS,
                "Caller source imports or export changed")
        report["source_bindings"] = dict(caller=contract, planner=planner.binding(),
                                        root_stat=rootstat.binding(), transfer=transfer.binding())
        objects_dir = output / "objects"
        objects_dir.mkdir()
        objects = {"caller": compile_caller(objects_dir / "caller", Path(compilers["user-views"]["path"]))}
        objects["ownership"] = ordinary_object(objects_dir / "ownership", Path(compilers["views"]["path"]),
                                                 "ownership", planner.ownership.SOURCE)
        objects["plan"] = ordinary_object(objects_dir / "plan", Path(compilers["disjoint"]["path"]),
                                            "usercopy-plan", planner.SOURCE)
        objects["root_stat"] = ordinary_object(objects_dir / "root-stat", Path(compilers["views"]["path"]),
                                                 "path-stat-root", rootstat.SOURCE)
        terminal = transfer.build(output / "real-transfer",
                                  SimpleNamespace(kernel_compiler_dir=compilers["kernel"]["directory"]))
        report["real_transfer"] = terminal
        objects["transfer"] = terminal["standalone"]["usercopy_transfer"]
        for role, name in (("ownership", "native_disk_init_anon_ownership"),
                           ("plan", "native_disk_init_usercopy_plan"),
                           ("transfer", "native_disk_init_usercopy")):
            require(objects[role]["object_sha256"] == production.PROVIDER_HASHES[name],
                    ("Unchanged released provider object required", role))
        report["objects"] = objects
        report["ordinary_closures"] = dict(
            usercopy_plan=planner.closure([objects["ownership"]["path"], objects["plan"]["path"]]),
            root_stat=rootstat.closure([objects["root_stat"]["path"]]))
        report["graph"] = link_graph(output / "linked", objects, tools)
        for name, row in inputs.items():
            require(identity(ROOT / name) == row and
                    sha((output / "inputs" / name).read_bytes()) == row["sha256"],
                    ("Source changed during static build", name))
        selected.check_sources(catalog, core_catalog)
        for row in (*compilers.values(), *tools.values()):
            current = identity(row["path"])
            require(all(current[key] == row[key] for key in ("path", "bytes", "sha256")),
                    ("Tool changed during static build", row["path"]))
        require(identity(qualification["original_receipt"]["path"]) == qualification["original_receipt"],
                "Original compiler receipt changed")
        require(not blocked, "A forbidden execution was attempted")
        require(sum(row["compiler"] for row in observations) == 10,
                "Expected exactly two source compilations for each of five valid objects")
        report.update(status="STATIC_LINKED", complete_source_readback=True,
                      complete_native_text_and_metadata_bound=True,
                      ordinary_native_admission_pass_claimed=False,
                      mixed_profile_native_admission_pass_claimed=False)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["build_tool_invocations"] = observations
        report["compiler_launch_requests"] = sum(row["compiler"] for row in observations)
        report["compiler_invocations"] = (report["compiler_launch_requests"]
                                          if report["status"] == "STATIC_LINKED" else None)
        report["completed_compiler_stdout"] = [identity(p) for p in sorted(output.rglob("*.stdout"))
            if p.name.startswith("compile-") or ".compile-" in p.name]
        report["blocked_operations"] = blocked
        report["artifacts"] = {str(p.relative_to(output)): identity(p)
                               for p in sorted(output.rglob("*")) if p.is_file()}
        write_json(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build(args.output, args.toolchain_root)
    print(json.dumps(dict(status=report["status"], objects=len(report["objects"]),
                          compiler_invocations=report["compiler_invocations"],
                          shared_library=report["graph"]["shared_library"],
                          subject_calls=0, runtime_qualified=False), sort_keys=True))


if __name__ == "__main__":
    main()

