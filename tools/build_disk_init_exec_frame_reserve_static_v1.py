#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and statically bind the exclusive six-frame owner and original PMM.

Only admitted views/disjoint compilers, nm, and sealed two-object ld execute.
No generated library, native gate, physical frame or guest is executed.
Stack qualification is a separate read-only command.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static frame binding requires assertions")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_exec_frame_reserve_v1 as author
import build_disk_init_exec_path_static_v1 as original
import disk_init_pmm_build_support as pmm

SCHEMA = "heptakernel.disk-init-exec-frame-reserve-static-link.v1"
ORDER = ("owner", "pages")
PROFILES = {"owner": "disjoint", "pages": "views"}
EXPORTS, PROVIDER = tuple(author.EXPORTS), author.PROVIDER
identity, require, write_json = original.identity, original.require, original.write_json
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def source_binding():
    raw, inverse = author.generate()
    contract = author.contract(raw, inverse)
    require(author.SOURCE.read_bytes() == raw, "Owner differs from complete authored source")
    require(json.loads(author.ABI.read_bytes()) == contract, "Owner ABI differs")
    adapted = pmm.adapted_source("pages")
    old = (ROOT / "src/pmm_multi_arena.hepta").read_bytes()
    header, body = old.split(b"\n", 1)
    require(header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf", "Original provider profile differs")
    prefix = (b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
              b"exports(native_disk_init_pmm_pages)\n")
    require(adapted.startswith(prefix) and
        adapted[len(prefix):].replace(b"fn native_disk_init_pmm_pages(",
                                    b"fn pmm_multi_arena(", 1) == body,
        "Original provider body changed beyond its public definition")
    require(raw.count(b"\nfn ") == 20 and adapted.count(b"\nfn ") == 14,
            "Complete owner/provider function inventory differs")
    return dict(owner=contract, original_provider=identity(ROOT / "src/pmm_multi_arena.hepta"),
        adapted_provider_sha256=sha(adapted), retained_owner_helpers=14,
        complete_hia_functions=dict(owner=20, pages=14),
        original_provider_body_preserved_except_public_definition=True), {"owner": raw, "pages": adapted}


def source_paths(catalog, core_catalog):
    paths = set(original.source_paths(catalog, core_catalog)) | set(pmm.source_paths())
    paths.update((author.SOURCE, author.ABI, author.PARENT, Path(author.__file__).resolve(),
                  Path(__file__).resolve(), ROOT / "src/pmm_multi_arena.hepta"))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT):
                paths.add(path)
    require(all(path.is_file() and path.is_relative_to(ROOT) for path in paths),
            "Incomplete original source closure")
    return sorted(paths)


def bind_abi(objects):
    records = {role: original.production.abi_records(Path(objects[role]["path"])) for role in ORDER}
    expected = {
        "owner": [
            [EXPORTS[0], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [EXPORTS[1], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [EXPORTS[2], 2, [6, 6, 7], 1, 14, 6, 0, 1],
            [PROVIDER, 1, [6, 7, 7], 3, 14, 6, 1, 1]],
        "pages": [[PROVIDER, 2, [6, 7, 7], 3, 14, 6, 0, 1]]}
    fields = ("name", "kind", "parameters", "result", "effects", "register_words", "calls", "contract")
    for role in ORDER:
        observed = [[row[field] for field in fields] for row in records[role]]
        require(observed == expected[role], ("Complete ordinary ABI inventory differs", role, observed))
    caller, provider = records["owner"][-1], records["pages"][0]
    require(all(caller[field] == provider[field] for field in fields
                if field not in ("kind", "calls")), "Ordinary provider signature differs")
    return dict(records=records, abi_records=5, external_rel32_calls=1,
        ordinary_imports=[dict(caller="owner", provider="pages", name=PROVIDER, calls=1)],
        closed_exports=sorted((*EXPORTS, PROVIDER)), ordinary_native_admission_pass_claimed=False)


def linked_bindings(paths,linked):
    """Original whole-text/rel32 algorithm with an exact ordinary-only metadata schema."""
    payloads=[Path(path).read_bytes() for path in paths]
    final=original.production.retained.object_elf(Path(linked).read_bytes())
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    all_exports={};parsed=[]
    for raw in payloads:
        obj=original.production.retained.object_elf(raw);parsed.append(obj)
        exports={n:r for n,r in obj['symbols'].items() if r['info']==18 and r['section']==obj['sections']['.text']['index']}
        assert exports and not all_exports.keys() & exports.keys()
        all_exports.update({n:sha(raw) for n in exports})
    rows=[]
    for raw,obj in zip(payloads,parsed,strict=True):
        exports={n:r for n,r in obj['symbols'].items() if r['info']==18 and r['section']==obj['sections']['.text']['index']}
        bases={final['symbols'][n]['value']-r['value'] for n,r in exports.items()}
        assert len(bases)==1
        base=bases.pop();expected=bytearray(obj['sections']['.text']['data']);calls=[]
        rel=obj['sections'].get('.rela.text',{}).get('data',b'');assert len(rel)%24==0
        for offset,info,addend in struct.iter_unpack('<QQq',rel):
            assert info & 0xffffffff==4 and addend==-4 and 1<=offset<=len(expected)-4
            assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            symbol=obj['records'][info>>32]['name'];assert symbol in all_exports
            target=final['symbols'][symbol]['value'];displacement=target+addend-(base+offset)
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=symbol,target_address=target,
                              provider_sha256=all_exports[symbol],displacement=displacement))
        text=final['sections']['.text'];start=base-text['address']
        assert start>=0 and text['data'][start:start+len(expected)]==expected
        rows.append(dict(object_sha256=sha(raw),base=base,bytes=len(expected),exports=sorted(exports),
                         input_text_sha256=sha(obj['sections']['.text']['data']),
                         linked_text_sha256=sha(bytes(expected)),rel32=calls))
    # This graph contains only ordinary ABI objects; no user-views section is optional.
    for obj in [*parsed, final]:
        assert {name for name in obj['sections'] if name.startswith('.hia.')} == {'.hia.abi'}
    expected=b''.join(obj['sections']['.hia.abi']['data'] for obj in parsed)
    assert expected and final['sections']['.hia.abi']['data']==expected
    metadata={'.hia.abi':dict(bytes=len(expected),sha256=sha(expected))}
    return dict(objects=rows,metadata=metadata,closed_exports=sorted(all_exports),
                user_views_metadata_absent=True,
                all_text_bytes_compared=True,all_native_rel32_targets_bound=True)

def execution_observer(compilers, tools, output):
    allowed = {str(Path(row["path"]).resolve()): identity(row["path"])
               for row in (*compilers.values(), *tools.values())}
    compiler_paths = {str(Path(row["path"]).resolve()) for row in compilers.values()}
    calls, blocked = [], []
    env_sha = lambda env: sha(json.dumps(sorted(dict(os.environ if env is None else env).items()),
                                        separators=(",", ":")).encode())
    def command(executable, argv, environment, cwd):
        path, argv = str(Path(executable).resolve()), list(map(str, argv))
        require(str(executable) == path and argv and argv[0] == path and cwd is None,
                "Canonical tool path and default working directory required")
        require(path in allowed and identity(path) == allowed[path], "Unadmitted static tool")
        if path in compiler_paths:
            require(argv == [path] and environment == {"PATH": ""}, "Only compiler stdin with empty PATH")
        elif path == tools["nm"]["path"]:
            require(len(argv) == 3 and argv[1] == "-u" and
                    Path(argv[2]).resolve().is_relative_to(output), "Only undefined-symbol inspection")
        elif path == tools["ld"]["path"]:
            require(len(argv) == 10 and argv[1:7] ==
                    ["-shared", "-Bsymbolic", "--no-undefined", "-z", "noexecstack", "-o"] and
                    Path(argv[7]).resolve().is_relative_to(output) and
                    all(arg.startswith("/proc/self/fd/") and arg[14:].isdigit() for arg in argv[8:]),
                    "Only the sealed two-object linkage")
        else:
            raise AssertionError("Unadmitted static role")
        return path, argv
    def observe(event, arguments):
        if event in ("ctypes.dlopen", "ctypes.dlsym", "os.system", "os.exec", "os.posix_spawnp") or event.startswith("socket."):
            blocked.append(dict(event=event))
            raise RuntimeError("Outside static frame build scope: " + event)
        if event == "os.posix_spawn":
            executable, argv, environment = arguments
            try:
                path, argv = command(executable, argv, environment, None)
                require(calls and calls[-1]["argv"] == argv and
                    calls[-1]["environment_sha256"] == env_sha(environment) and
                    "posix_spawn_event" not in calls[-1], "Spawn differs from checked subprocess request")
                calls[-1]["posix_spawn_event"] = event
            except BaseException:
                blocked.append(dict(event=event, executable=str(executable)))
                raise
        elif event == "subprocess.Popen":
            executable, argv, cwd, environment = arguments
            try:
                path, argv = command(executable, argv, environment, cwd)
            except BaseException:
                blocked.append(dict(event=event, executable=str(executable)))
                raise
            calls.append(dict(executable=allowed[path], argv=argv, cwd=cwd, environment=environment,
                              environment_sha256=env_sha(environment), compiler=path in compiler_paths))
    sys.addaudithook(observe)
    return calls, blocked


def retain_timeout(output, error):
    row = dict(schema="heptakernel.static-build-timeout-evidence.v1",
        argv=[os.fspath(arg) for arg in error.cmd], timeout_seconds=error.timeout,
        command_completed=False, available_captured_output_only=True, returncode=None)
    for name, raw in (("stdout", error.output), ("stderr", error.stderr)):
        if raw is None:
            row[name] = dict(captured=False)
        else:
            require(isinstance(raw, bytes), "Original commands capture binary streams")
            path = output / ("process-timeout." + name)
            with path.open("xb") as sink:
                sink.write(raw)
            row[name] = dict(captured=True, **identity(path))
    write_json(output / "process-timeout.json", row)
    return row


def build(output, toolchain_root):
    output = output.absolute()
    require(output == output.resolve() and not output.exists() and not output.is_relative_to(ROOT),
            "Fresh canonical output outside checkout required")
    toolchain_root = toolchain_root.resolve(strict=True)
    output.mkdir(parents=True)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
        scope="complete two-object frame owner and original PMM compilation and static binding",
        subject_calls=0, generated_library_loads=0, guest_executions=0, physical_copy_executions=0,
        native_admission_gate_executions=0, complete_graph_stack_bound="NOT_EXECUTED",
        default_runtime_adopted=False, runtime_qualified=False, full_linux_acceptance="HOLD")
    calls, blocked = [], []
    try:
        qualification, catalog, core_catalog = original.qualify(toolchain_root)
        report["toolchain_qualification"] = qualification
        compilers = {profile: qualification["compilers"][profile] for profile in ("views", "disjoint")}
        tools = {name: identity(Path(shutil.which(name)).resolve()) for name in ("ld", "nm")}
        report["tools"] = tools
        calls, blocked = execution_observer(compilers, tools, output)
        binding, sources = source_binding()
        report["source_binding"] = binding
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths(catalog, core_catalog)}
        report["source_inputs"] = inputs
        for name, row in inputs.items():
            raw = (ROOT / name).read_bytes()
            require(sha(raw) == row["sha256"], ("Source changed before snapshot", name))
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        objects = {}
        report["objects"] = objects
        for role in ORDER:
            directory = output / "objects" / role
            directory.mkdir(parents=True)
            compiler = Path(compilers[PROFILES[role]]["path"])
            row = original.rootstat.native.strict.compile_twice(compiler, directory, role, sources[role])
            row.update(source=identity(directory / (role + ".hepta")),
                original_source=identity(author.SOURCE if role == "owner" else ROOT / "src/pmm_multi_arena.hepta"),
                compiler=identity(compiler), identical_compiles=2, actual_entry_calls=0,
                compile_outputs=[identity(directory / (role + ".compile-" + str(i) + ".stdout")) for i in range(2)])
            require(all(Path(value["path"]).read_bytes() == Path(row["path"]).read_bytes()
                        for value in row["compile_outputs"]), "Complete paired compiler streams differ")
            objects[role] = row
        abi = bind_abi(objects)
        directory = output / "linked"
        directory.mkdir()
        library = directory / "exec-frame-reserve-real.so"
        paths = [Path(objects[role]["path"]) for role in ORDER]
        hashes = [objects[role]["object_sha256"] for role in ORDER]
        with original.production.retained.sealed_objects(paths, hashes) as sealed:
            require(sealed["sha256"] == hashes, "Sealed object identities differ")
            argv = [tools["ld"]["path"], "-shared", "-Bsymbolic", "--no-undefined", "-z", "noexecstack",
                    "-o", str(library), *map(str, sealed["paths"])]
            original.transfer.standalone._run(directory, "link", argv, pass_fds=sealed["descriptors"])
            original.production.retained.verify_originals(paths, sealed["payloads"])
            seals = dict(object_sha256=hashes, seal_masks=sealed["seals"],
                         immutable_memfd_link_inputs=True, complete_input_readback=True)
        linked = linked_bindings(paths, library)
        require(len(linked["objects"]) == 2 and
                sum(len(row["rel32"]) for row in linked["objects"]) == 1 and
                sorted(linked["closed_exports"]) == abi["closed_exports"], "Complete linked inventory differs")
        spans = sorted((row["base"], row["base"] + row["bytes"]) for row in linked["objects"])
        require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "Object text spans overlap")
        report["graph"] = dict(object_order=list(ORDER), object_paths=list(map(str, paths)),
            object_sha256=hashes, shared_library=identity(library), linker=tools["ld"], argv=argv,
            sealed_inputs=seals, linked_text_and_metadata=linked, ordinary_abi_binding=abi,
            complete_text_intervals_disjoint=True, actual_entry_calls=0,
            native_prelink_gate=dict(status="NOT_EXECUTED_BY_SCOPE",
                reason="No generated native admission gate is loaded or invoked"))
        require(source_binding() == (binding, sources), "Original source bindings changed")
        for name, row in inputs.items():
            require(identity(ROOT / name) == row and
                    sha((output / "inputs" / name).read_bytes()) == row["sha256"],
                    ("Complete source readback differs", name))
        original.selected.check_sources(catalog, core_catalog)
        for row in (*compilers.values(), *tools.values()):
            current = identity(row["path"])
            require(all(current[key] == row[key] for key in ("path", "bytes", "sha256")),
                    ("Static tool changed", row["path"]))
        receipt = qualification["original_receipt"]
        require(identity(receipt["path"]) == receipt, "Original compiler qualification receipt changed")
        require(sum(row["compiler"] for row in calls) == 4 and not blocked,
                "Exactly four admitted compiler launches and no forbidden calls required")
        report.update(status="STATIC_LINKED", complete_source_readback=True,
                      complete_native_text_and_metadata_bound=True, ordinary_native_admission_pass_claimed=False)
    except BaseException as error:
        report["error"] = repr(error)
        if isinstance(error, subprocess.TimeoutExpired):
            try:
                report["timed_out_process"] = retain_timeout(output, error)
            except BaseException as retention_error:
                report["timeout_evidence_error"] = repr(retention_error)
        raise
    finally:
        report["build_tool_invocations"] = calls
        report["compiler_launch_requests"] = sum(row["compiler"] for row in calls)
        report["compiler_invocations"] = report["compiler_launch_requests"] if report["status"] == "STATIC_LINKED" else None
        report["blocked_operations"] = blocked
        report["artifacts"] = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob("*")) if path.is_file()}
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
        shared_library=report["graph"]["shared_library"], complete_graph_stack_bound="NOT_EXECUTED",
        subject_calls=0, runtime_qualified=False), sort_keys=True))


if __name__ == "__main__":
    main()
