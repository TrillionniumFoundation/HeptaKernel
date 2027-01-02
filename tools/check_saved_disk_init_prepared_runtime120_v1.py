#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently read back a fresh120 build and re-admit its complete graph.

Full admission recompiles each of 120 original HIA inputs once and invokes the
four unchanged ordinary native gates. read_admitted and --verify-only perform
data-only readback of that evidence; they never compile or call a native gate.
"""
from __future__ import annotations
import argparse
import ast
import ctypes  # Initialize only the standard-library Python API before a data audit hook.
from collections import Counter
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved prepared admission requires assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.prepared-runtime120-saved-admission.v1"
BUILD_SCHEMA = "heptakernel.prepared-runtime120-fresh-build.v1"
OWN = "tools/check_saved_disk_init_prepared_runtime120_v1.py"


def require(value, message):
    if not value: raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result


def loads(raw):
    def invalid(value): raise AssertionError("Nonfinite JSON constant: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def shape(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            require(type(key) in (str, int), "Unexpected JSON key type")
            name = str(key)
            require(name not in result, "Stringified JSON key collision")
            result[name] = shape(item)
        return result
    if isinstance(value, (tuple, list)): return [shape(item) for item in value]
    require(value is None or type(value) in (bool, str, int, float), "Unexpected JSON value")
    if type(value) is float: require(math.isfinite(value), "Nonfinite JSON number")
    return value


def encoded(value):
    return json.dumps(shape(value), sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def equal(actual, expected, message):
    require(encoded(actual) == encoded(expected), message)


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "Noncanonical input path")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Need single-link ordinary file")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "File changed while reading")
    return dict(path=str(path), bytes=before.st_size, sha256=digest)


def checked(row, expected_path=None):
    require(type(row) is dict and set(row) == {"path", "bytes", "sha256"}, "Malformed file identity")
    require(type(row["bytes"]) is int and row["bytes"] >= 0 and
            type(row["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", row["sha256"]),
            "Malformed file byte identity")
    path = Path(row["path"])
    if expected_path is not None: require(path == Path(expected_path), "Artifact escaped its fixed role")
    equal(identity(path), row, "Artifact bytes changed: " + str(path))
    return path


def read(path):
    before = identity(path); value = loads(Path(path).read_bytes())
    equal(identity(path), before, "JSON changed while reading")
    return value


def safe_relative(name):
    path = Path(name)
    require(type(name) is str and path.parts and not path.is_absolute() and
            ".." not in path.parts and path.as_posix() == name, "Noncanonical relative artifact")
    return path


def file_inventory(root, excluded=("report.json",)):
    root = Path(root)
    require(root.is_absolute() and root == root.resolve(strict=True) and root.is_dir(),
            "Noncanonical evidence directory")
    result, directories = {}, set()
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode; name = path.relative_to(root).as_posix()
        safe_relative(name)
        if stat.S_ISDIR(mode): directories.add(name); continue
        require(stat.S_ISREG(mode), "Link or special file in evidence")
        if name not in excluded: result[name] = identity(path)
    expected_directories = set()
    for name in result:
        for parent in Path(name).parents:
            if str(parent) != ".": expected_directories.add(parent.as_posix())
    require(directories == expected_directories, "Extra or missing evidence directory")
    return result


def no_execution(event, args):
    if event in {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function",
                 "os.fork", "os.forkpty", "os.spawn"}:
        raise AssertionError("Data readback cannot execute a process/native function: " + event)
    if event == "open" and args:
        mode, flags = args[1], args[2]
        require(not (isinstance(mode, str) and any(c in mode for c in "wax+")),
                "Data readback cannot write files")
        require(not (isinstance(flags, int) and flags &
                     (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)),
                "Data readback cannot write files")


def save(path, value):
    path = Path(path)
    raw = (json.dumps(shape(value), sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path.write_bytes(raw)


def command_receipt(row, directory, name, argv, *, stdin=None, compiler=False, pass_fds=()):
    path = checked(row, Path(directory) / (name + ".command.json"))
    value = read(path)
    expected_keys = {"schema", "name", "argv", "cwd", "empty_path", "timeout_seconds", "pass_fds",
        "stdin", "completed", "returncode", "timed_out", "duration_monotonic_ns", "stdout", "stderr"}
    require(set(value) == expected_keys, "Unexpected command receipt fields")
    equal({k:value[k] for k in ("schema","name","argv","cwd","empty_path","timeout_seconds","pass_fds",
          "stdin","completed","returncode","timed_out")},
        dict(schema=BUILD_SCHEMA + ".command", name=name, argv=[str(v) for v in argv], cwd=str(ROOT),
             empty_path=compiler, timeout_seconds=300, pass_fds=list(pass_fds), stdin=stdin,
             completed=True, returncode=0, timed_out=False), "Original command contract differs")
    require(type(value["duration_monotonic_ns"]) is int and value["duration_monotonic_ns"] >= 0,
            "Invalid original command duration")
    stdout = checked(value["stdout"], Path(directory) / (name + ".stdout")).read_bytes()
    stderr = checked(value["stderr"], Path(directory) / (name + ".stderr")).read_bytes()
    require(stderr == b"", "Successful original command has unexpected diagnostics")
    return value, stdout


def compiled_inputs(report):
    rows = report["source_plan"]["objects"]; root = Path(report["output"])
    _, compilers = B.admission.profile_paths(report["profile_root"], report["panoncall_compiler_dir"])
    require(len(report["compiled_objects"]) == 120 and len(report["commands"]) == 284,
            "Incomplete original object/command inventory")
    commands, objects, originals = [], [], []
    for index, (row, recorded) in enumerate(zip(rows, report["compiled_objects"], strict=True)):
        directory = root / "objects" / ("%03d" % index)
        source, rename, _ = B.plan.source_for(row["recipe"])
        require((directory / "source.hepta").read_bytes() == source, "Original authored HIA source differs")
        original = directory / "native.o"; named = directory / "named.o" if rename else original
        expected = dict(index=index, profile=row["compiler_profile"],
            source=identity(directory / "source.hepta"), compiler=identity(compilers[row["compiler_profile"]]),
            original=identity(original), object=identity(named), empty_path_identical_compiles=2,
            public_symbol_rename=rename)
        equal(recorded, expected, "Compiled object/source/compiler role identity differs")
        for number in range(2):
            receipt = identity(directory / ("compile-" + str(number) + ".command.json"))
            _, stdout = command_receipt(receipt, directory, "compile-" + str(number),
                [compilers[row["compiler_profile"]]], stdin=dict(bytes=len(source),sha256=sha(source)), compiler=True)
            require(stdout == original.read_bytes(), "Original compiler stdout differs from complete native.o")
            commands.append(receipt)
        if rename:
            receipt = identity(directory / "undefined.command.json")
            _, stdout = command_receipt(receipt, directory, "undefined",
                                        [report["tools"]["nm"]["path"], "-u", original])
            require(stdout == b"", "Original closed terminal has undefined output")
            commands.append(receipt)
            receipt = identity(directory / "rename.command.json")
            _, stdout = command_receipt(receipt, directory, "rename",
                [report["tools"]["objcopy"]["path"], "--redefine-sym", "f0=" + rename, original, named])
            require(stdout == b"", "Unexpected terminal rename output")
            commands.append(receipt)
        objects.append(named); originals.append(original)
    executable = report["executable"]; directory = root / "image"
    for key, name in (("observer","observer.o"),("linked","guest.elf"),("image","guest32.elf"),
                      ("linker","prepared-runtime120.ld")):
        checked(executable[key], directory / name)
    assembler_receipt = read(directory / "assemble.command.json")
    asm_fds = assembler_receipt["pass_fds"]
    require(type(asm_fds) is list and len(asm_fds) == 1 and type(asm_fds[0]) is int and asm_fds[0] >= 3,
            "Original assembly descriptor contract differs")
    link_receipt = read(directory / "link.command.json")
    link_fds = link_receipt["pass_fds"]
    require(type(link_fds) is list and len(link_fds) == len(set(link_fds)) == 122 and
            all(type(fd) is int and fd >= 3 for fd in link_fds), "Original sealed descriptor inventory differs")
    object_descriptors = ["/proc/self/fd/" + str(fd) for fd in link_fds[:120]]
    linker_descriptor, observer_descriptor = ["/proc/self/fd/" + str(fd) for fd in link_fds[-2:]]
    require(Path(executable["linker"]["path"]).read_bytes() ==
            B.image_binding.linker_source(object_descriptors, rows), "Complete original linker differs")
    seals = dict(objects=120, object_sha256=[identity(p)["sha256"] for p in objects],
        linux_memfd_seals=15, original_input_paths=[str(p) for p in objects],
        descriptor_paths=object_descriptors, immutable_link_inputs=True,
        assembly=dict(source=identity(B.image_binding.BOOT), linux_memfd_seals=15, source_bytes_sealed=True),
        transport=dict(linker=identity(directory/"prepared-runtime120.ld"), observer=identity(directory/"observer.o"),
                       linux_memfd_seals=15, sealed_original_transport=True))
    equal(executable["sealed_inputs"], seals, "Original sealed-input role contract differs")
    equal(executable["assembly_source"], identity(B.image_binding.BOOT), "Original assembler source differs")
    t = report["tools"]
    specs = [
        ("assemble", [t["as"]["path"],"--64","-o",directory/"observer.o","/proc/self/fd/"+str(asm_fds[0])],asm_fds),
        ("observer-disassembly",[t["objdump"]["path"],"-dr",directory/"observer.o"],()),
        ("link",[t["ld"]["path"],"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000",
                 "-T",linker_descriptor,"-o",directory/"guest.elf",observer_descriptor,*object_descriptors],link_fds),
        ("undefined",[t["nm"]["path"],"-u",directory/"guest.elf"],()),
        ("convert",[t["objcopy"]["path"],"-O","elf32-i386",directory/"guest.elf",directory/"guest32.elf"],()),
        ("image-headers",[t["readelf"]["path"],"-W","-h","-l","-S",directory/"guest.elf"],())]
    for name, argv, fds in specs:
        receipt = identity(directory / (name+".command.json"))
        _, stdout = command_receipt(receipt,directory,name,argv,pass_fds=fds)
        if name=="observer-disassembly":
            B.image_binding.original_runtime.check_assembly_disassembly(stdout.decode(), directory/"observer.o")
        elif name=="image-headers": require(stdout, "Empty original image headers")
        else: require(stdout == b"", "Unexpected original tool output")
        commands.append(receipt)
    equal(report["commands"],commands,"Complete original command order differs")
    inspection = B.admission.inspect_compiled(rows,objects,originals)
    equal(inspection,report["compiled_object_inspection"],"Original raw object inspection differs")
    return objects, originals

def gate_answer(answer, workspace, indexes, records, relocations, edges, size):
    require(len(answer)==size and len(workspace)==65536 and answer[:8]==b"HIALVO01",
            "Native gate output extent differs")
    require(struct.unpack_from("<3Q",answer,8)==(len(indexes),records,relocations),
            "Native gate output count fields differ")
    order=list(struct.unpack_from("<"+"Q"*len(indexes),answer,32))
    require(sorted(order)==list(range(len(indexes))) and
            answer[32+8*len(indexes):]==bytes(size-32-8*len(indexes)),
            "Native gate order or output tail differs")
    positions={indexes[index]:position for position,index in enumerate(order)}
    for edge in edges:
        if edge["caller"] in indexes:
            require(edge["provider"] in positions and positions[edge["provider"]] < positions[edge["caller"]],
                    "Native gate output is not dependency ordered")
    return order


def complete_compiler_output(original, compiled):
    require(compiled==checked(original).read_bytes(),
            "Fresh compiler output differs from complete original object")



def dso_binding(path, objects, rows):
    raw = Path(path).read_bytes()
    parsed = B.image_binding.original_runtime.elf(raw)
    require(parsed["bits"] == 64 and parsed["kind"] == 3, "Native admission DSO shape differs")
    require(".rela.dyn" not in parsed["sections"] and ".rela.plt" not in parsed["sections"],
            "Unresolved dynamic native relocations")
    bindings = []
    for path, row in zip(objects, rows, strict=True):
        original = path.read_bytes(); obj = B.admission.elf(original)
        base, wanted, _, relocations = B.image_binding.relocate_text(obj, parsed, row["exports"])
        require(B.image_binding.loaded_bytes(parsed, raw, base, len(wanted)) == wanted,
                "Complete ordinary DSO PT_LOAD text differs")
        bindings.append(dict(object_sha256=sha(original),
            original_text_sha256=sha(obj["sections"][".text"]["data"]),
            linked_text_sha256=sha(wanted), only_declared_rel32_changed=True,
            relocations=[dict(offset=r["offset"], symbol=r["target"], displacement=r["displacement"])
                         for r in relocations]))
    return bindings


def gate_data(source_plan, admission, directory, objects, core):
    groups = source_plan["graph"]["ordinary_admission_groups"]
    rows = source_plan["objects"]; require(len(admission["groups"]) == len(groups) == 4, "Missing native gate group")
    for number, (indexes, recorded) in enumerate(zip(groups, admission["groups"], strict=True)):
        out = Path(directory) / ("group-" + str(number))
        equal(read(out/"report.json"), recorded, "Saved native gate report differs")
        require(recorded["group"] == number and type(recorded["group"]) is int, "Native gate index differs")
        equal(recorded["indexes"], indexes, "Native gate selected indexes differ")
        selected = [Path(objects[i]) for i in indexes]
        equal(recorded["objects"], [identity(p) for p in selected], "Native gate input identities differ")
        exported = rows[indexes[0]]["exports"][0]
        require(recorded["exported"] == exported, "Native gate anchor differs")
        module = B.plan.module("hia_view_prelink24" if len(indexes) <= 24 else "hia_view_prelink32")
        lock = module.load_lock()
        capacity, size = (24, 256) if len(indexes) <= 24 else (32, 320)
        gate_source = (out/"gate.hepta").read_bytes()
        require(gate_source == module.SOURCE.read_bytes(), "Original native gate source differs")
        gate_object = (out/"gate.o").read_bytes()
        require((out/"gate.stdout").read_bytes() == gate_object and (out/"gate.stderr").read_bytes() == b"",
                "Original native gate compiler streams differ")
        obj = B.admission.elf(gate_object); text = obj["sections"][".text"]["data"]
        shared_raw = (out/"gate.so").read_bytes()
        shared = B.image_binding.original_runtime.elf(shared_raw)
        text_section = shared["sections"][".text"]
        require(text_section["data"] == text and
                B.image_binding.loaded_bytes(shared,shared_raw,text_section["address"],len(text)) == text,
                "Complete gate DSO text differs from original native object")
        native = dict(source_sha256=sha(gate_source), object_sha256=sha(gate_object),
            loaded_complete_text_sha256=sha(text), loaded_complete_text_unchanged=True,
            compiler_sha256=identity(core)["sha256"], undefined_symbols=[],
            profile=lock["profile"], lock_sha256=identity(module.LOCK_PATH)["sha256"],
            object_capacity=capacity, abi_record_capacity=1024, output_bytes=size, workspace_bytes=65536)
        native["original_16_object_gate_and_locks_unchanged" if capacity==24 else
               "original_16_and_24_object_gates_and_locks_unchanged"] = True
        require(native["source_sha256"] == lock["source_sha256"] and
                native["object_sha256"] == lock["object_sha256"] and
                native["loaded_complete_text_sha256"] == lock["text_sha256"] and
                native["compiler_sha256"] == lock["compiler_sha256"], "Original gate release lock differs")
        raws = [p.read_bytes() for p in selected]
        payload = B.admission.ordinary_gate.bundle(raws)
        require((out/"bundle.bin").read_bytes() == payload, "Complete native gate input bundle differs")
        records = [record for p in selected for record in B.admission.abi_records(p)]
        relocations = sum(B.admission.elf(raw)["sections"][".rela.text"]["size"]//24 for raw in raws)
        answer, workspace = (out/"gate-output.bin").read_bytes(), (out/"gate-workspace.bin").read_bytes()
        order = gate_answer(answer,workspace,indexes,len(records),relocations,
                            source_plan["graph"]["import_edges"],size)
        prelink = dict(code=0, objects=len(indexes), records=len(records), relocations=relocations,
            order=order, native_gate=native, profile=lock["profile"], object_capacity=capacity,
            output_bytes=size, selected_by_object_count=True, input_sha256=sha(payload),
            output_sha256=sha(answer), workspace_sha256=sha(workspace),
            complete_readonly_input_unchanged=True, immutable_link_inputs=True,
            admitted_object_sha256=[sha(raw) for raw in raws], linux_memfd_seals=15)
        equal(recorded["prelink"],prelink,"Native gate receipt differs from complete retained bytes")
        library=out/"linked"/(exported+".so")
        binding=dso_binding(library,selected,[rows[i] for i in indexes])
        linked=dict(shared_sha256=sha(library.read_bytes()),complete_loaded_text_unchanged=True,
            bindings=binding,native_observations=[],undefined_symbols=[],path=str(library),
            ctypes_result_bits=64,admitted_objects_match_linked_objects=True)
        equal(recorded["linked"],linked,"Complete ordinary native DSO receipt differs")
    expected=dict(groups=admission["groups"],ordinary_objects=93,native_gate_calls=4,
        gate_compiler_invocations=4,runtime_subject_calls=0,privileged_objects_in_ordinary_gates=0,
        mixed_profile_native_gate=False,whole_loaded_text_bound_by_original_observer=True)
    equal(admission,expected,"Complete ordinary admission scope differs")
    return dict(groups=4,ordinary_objects=93,recorded_native_gate_calls=4,
                complete_gate_sources_objects_outputs_workspaces_and_linked_bytes_checked=True,
                new_native_gate_calls=0)


def original_data(path):
    original_identity=identity(path); report=read(path)
    require(report["schema"]==BUILD_SCHEMA and report["status"]=="BUILT","Not a complete fresh120 build")
    require(Path(report["source_root"])==ROOT and Path(path)==Path(report["output"])/"report.json",
            "Original build/source root differs")
    equal(report["tools"],B.tools(),"Original tool identities differ")
    expected_plan=B.plan.build_plan()
    equal(report["source_plan"],expected_plan,"Complete reviewed source plan differs")
    equal(report["reviewed_source_plan"],identity(B.plan.MANIFEST),"Reviewed source manifest differs")
    equal(report["typed_source_provider_bindings"],B.admission.provider_plan(expected_plan["objects"]),
          "Typed source graph differs")
    equal(report["qualified_profiles"],B.admission.qualify_profiles(
        report["profile_root"],report["panoncall_compiler_dir"]),"Original compiler qualification differs")
    equal(report["source_derivations"],B.admission.source_bindings(),"Original source authoring differs")
    equal(report["assembly_source_derivation"],B.image_binding.source_derivation(),"Original assembly authoring differs")
    sources=B.sources()
    equal(report["source_inputs"],sources,"Complete original source closure differs")
    require(len(sources)==542,"Unexpected frozen fresh120 source count")
    for name,row in sources.items():
        checked(row,ROOT/safe_relative(name))
        copied=Path(report["output"])/"inputs"/name
        require(copied.read_bytes()==Path(row["path"]).read_bytes(),"Complete frozen source copy differs")
    profiles=B.admission.profile_artifacts(report["profile_root"],report["panoncall_compiler_dir"])
    equal(report["profile_input_files"],profiles,"Complete compiler profile inventory differs")
    for row in profiles.values(): checked(row)
    inventory=file_inventory(Path(report["output"]))
    equal(report["artifacts"],inventory,"Complete original artifact inventory differs")
    require(len(inventory)==1697,"Unexpected original artifact count")
    objects,originals=compiled_inputs(report)
    gates=gate_data(expected_plan,report["ordinary_admission"],Path(report["output"])/"ordinary-admission",
                    objects,Path(report["qualified_profiles"]["compilers"]["core"]["path"]))
    executable=report["executable"]
    rebound=B.image_binding.bind(objects,expected_plan["objects"],executable["observer"]["path"],
                                 executable["linked"]["path"],executable["image"]["path"])
    for key,value in rebound.items(): equal(executable[key],value,"Original complete image binding differs: "+key)
    for key in ("linked","image"):
        parsed=B.image_binding.original_runtime.elf(Path(executable[key]["path"]).read_bytes())
        require(all(row["section"]!=0 for row in parsed["symbols"].values()),"Final image contains undefined symbols")
    physical=B.image_binding.original_runtime.physical_binding(executable["linked"]["path"])
    equal(report["image_proofs"]["outer_stack_proof"]["physical_binding"],physical,"Original physical binding differs")
    expected_counts=dict(native_linked_object_count=120,ordinary_objects=93,closed_terminal_objects=19,
        special_objects=8,subject_compiler_attempts=240,subject_compiler_invocations=240,
        ordinary_gate_compiler_invocations=4,ordinary_native_gate_calls=4,actual_native_gate_calls=4,
        hia_compiler_invocations=244,runtime_subject_calls=0,guest_executions=0,
        privileged_objects_in_ordinary_gates=0)
    equal({key:report[key] for key in expected_counts},expected_counts,"Original actual execution counts differ")
    for key in ("all_inputs_reread","whole_original_text_bound","ordinary_admission_started",
                "ordinary_admission_completed","original_outer_stack_budgets_unchanged"):
        require(report[key] is True,"Original build completion scope differs")
    for key in ("runtime_qualified","default_runtime_adopted","historical_builders_restored",
                "historical_build_reports_rewritten","historical_full_build_reader_reexecuted",
                "historical_source_equivalence_claimed","old_images_used_as_compile_inputs",
                "static_component_execution_guards_modified","mixed_profile_native_gate"):
        require(report[key] is False,"Original build acceptance scope differs")
    require(report["full_linux_acceptance"]=="HOLD","Whole-Linux scope changed")
    equal(identity(path),original_identity,"Original build report changed")
    result=dict(original_build_report=original_identity,source_inputs_sha256=sha(encoded(sources)),
        profile_input_files_sha256=sha(encoded(profiles)),artifact_inventory_sha256=sha(encoded(inventory)),
        recorded_counts=expected_counts,source_files=len(sources),profile_files=len(profiles),
        original_artifacts=len(inventory),original_commands=len(report["commands"]),
        executable=executable,physical_binding=physical,original_gate_data=gates)
    return report, result


def normalize_admission_paths(value, directory):
    result = loads(encoded(value))
    for group in result["groups"]:
        group["linked"]["path"] = str(Path(directory) / ("group-" + str(group["group"])) /
                                            "linked" / (group["exported"] + ".so"))
    return result


def scope_counts():
    return dict(subject_compiler_invocations=120, ordinary_gate_compiler_invocations=4,
        hia_compiler_invocations=124, native_gate_calls=4, runtime_subject_calls=0,
        guest_executions=0, privileged_objects_in_ordinary_gates=0)



def library_source_site(report, relative, qualified_name, current_process):
    row=report["source_inputs"][relative];path=checked(row,ROOT/relative)
    tree=ast.parse(path.read_text());nodes=tree.body;selected=None
    for name in qualified_name.split("."):
        matches=[node for node in nodes if isinstance(node,(ast.ClassDef,ast.FunctionDef)) and node.name==name]
        require(len(matches)==1,"Native library source function is not unique")
        selected=matches[0];nodes=selected.body
    calls=[node for node in ast.walk(selected) if isinstance(node,ast.Call) and
           isinstance(node.func,ast.Attribute) and node.func.attr=="CDLL" and
           isinstance(node.func.value,ast.Name) and node.func.value.id=="C"]
    require(len(calls)==1,"Native library source call is not unique")
    call=calls[0]
    expected=ast.parse("C.CDLL(None, use_errno=True)" if current_process else
                       "C.CDLL(str(shared.resolve()))",mode="eval").body
    require(ast.dump(call,include_attributes=False)==ast.dump(expected,include_attributes=False),
            "Native library source call contract differs")
    return dict(source=row,line=call.lineno,function=qualified_name)


def library_expectations(report, output):
    scalar="tests/hia_link_scalar_support.py"
    loader=library_source_site(report,scalar,"load_gate",False)
    scalar_guard=library_source_site(report,scalar,"gate_call",True)
    view_guard=library_source_site(report,"tests/hia_link_views_support.py","GuardedView.__init__",True)
    observer=library_source_site(report,"tests/test_hia_link_scalar.py","observe_generic",False)
    events=[]
    for number,group in enumerate(report["ordinary_admission"]["groups"]):
        directory=Path(output)/"ordinary-admission"/("group-"+str(number))
        events.append(dict(requested_library=str(directory/"gate.so"),**loader))
        guards=[view_guard]*3 if len(group["indexes"])>24 else [scalar_guard]
        events.extend(dict(requested_library=None,**site) for site in guards)
        events.append(dict(requested_library=str(directory/"linked"/(group["exported"]+".so")),**observer))
    require(len(events)==18 and sum(row["requested_library"] is None for row in events)==10,
            "Native current-process/file library request coverage differs")
    return events


def capture_library_request(value):
    # Preserve every audit event, including current-process requests. No DSO is
    # opened here; the returned source location is checked before ctypes loads.
    frame=sys._getframe(1)
    while frame is not None:
        filename=frame.f_code.co_filename
        if isinstance(filename,str) and Path(filename).is_absolute():
            path=Path(filename)
            if path.is_relative_to(ROOT) and path!=ROOT/OWN and path.is_file():
                return dict(requested_library=value,source=identity(path),
                            line=frame.f_lineno,function=frame.f_code.co_qualname)
        frame=frame.f_back
    return dict(requested_library=value,source=None,line=None,function=None)


def trace_counts(trace, libraries, report, output):
    require(type(trace) is list and type(libraries) is list, "Missing actual execution trace")
    compiler_paths = {row["compiler"]["path"] for row in report["compiled_objects"]}
    core = report["qualified_profiles"]["compilers"]["core"]["path"]; compiler_paths.add(core)
    expected = Counter(row["compiler"]["path"] for row in report["compiled_objects"])
    expected[core] += 4
    actual = Counter()
    permitted = set(report["tools"]) - {"python"}
    permitted.update(row["path"] for name,row in report["tools"].items() if name != "python")
    for row in trace:
        require(type(row) is dict and set(row) == {"argv","cwd","empty_path"}, "Malformed process trace")
        require(type(row["argv"]) is list and row["argv"] and
                all(type(arg) is str for arg in row["argv"]) and
                (row["cwd"] is None or type(row["cwd"]) is str) and
                type(row["empty_path"]) is bool, "Malformed process trace types")
        executable = row["argv"][0]
        if executable in compiler_paths:
            require(len(row["argv"]) == 1 and row["empty_path"] is True,
                    "HIA compiler trace did not use a single executable and empty PATH")
            actual[executable] += 1
        else:
            require(executable in permitted and row["empty_path"] is False,
                    "Unexpected executable in saved admission")
    equal(dict(actual), dict(expected), "Actual HIA invocation histogram differs")
    equal(libraries,library_expectations(report,output),"Actual native library request/source sequence differs")
    require(len(trace)>=124 and len(libraries)==18,"Incomplete actual execution trace")
    return dict(explicit_process_launches=len(trace),hia_compiler_invocations=sum(actual.values()),
                ctypes_dlopen_events=18,native_file_library_loads=8,current_process_library_requests=10)


def qualification_data(original, binding, output):
    output=Path(output); q=read(output/"qualification.json")
    require(q["schema"]==SCHEMA+".qualification" and q["status"]=="PASS", "Incomplete saved qualification")
    equal(q["consumer"],identity(ROOT/OWN),"Saved qualifier source differs")
    equal(q["original_data"],binding,"Saved original-data binding differs")
    equal(q["execution_counts"],scope_counts(),"Saved actual execution counts differ")
    equal(q["image_proofs"],original["image_proofs"],"Complete strong original proof replay differs")
    require(q["runtime_qualified"] is False and q["full_linux_acceptance"]=="HOLD",
            "Saved proof exceeded its scope")
    require(type(q["duration_monotonic_ns"]) is int and q["duration_monotonic_ns"] >= 0,
            "Invalid saved duration")
    require(len(q["subject_recompilations"]) == 120, "Saved recompilation coverage incomplete")
    commands=[]
    for index,(row,recorded) in enumerate(zip(original["compiled_objects"],q["subject_recompilations"],strict=True)):
        directory=output/"recompiled"/("%03d"%index)
        source=checked(row["source"]).read_bytes()
        receipt=identity(directory/"compile.command.json")
        value,compiled=command_receipt(receipt,directory,"compile",[row["compiler"]["path"]],
                    stdin=dict(bytes=len(source),sha256=sha(source)),compiler=True)
        complete_compiler_output(row["original"],compiled)
        expected=dict(index=index,source=row["source"],compiler=row["compiler"],original=row["original"],
                      output=value["stdout"],complete_native_object_identical=True)
        equal(recorded,expected,"Independent compiler/source/output role differs")
        commands.append(receipt)
    directory=output/"tool-readback"
    specifications=[
        ("observer-disassembly","objdump",["-dr",original["executable"]["observer"]["path"]]),
        ("undefined","nm",["-u",original["executable"]["linked"]["path"]]),
        ("image-headers","readelf",["-W","-h","-l","-S",original["executable"]["linked"]["path"]])]
    for name,tool,args in specifications:
        receipt=identity(directory/(name+".command.json"))
        _,stdout=command_receipt(receipt,directory,name,[original["tools"][tool]["path"],*args])
        require(stdout==(Path(original["output"])/"image"/(name+".stdout")).read_bytes(),
                "Read-only system tool output differs from original stdout")
        commands.append(receipt)
    equal(q["commands"],commands,"Complete saved command receipt inventory differs")
    objects=[Path(row["object"]["path"]) for row in original["compiled_objects"]]
    fresh_gates=gate_data(original["source_plan"],q["ordinary_admission"],output/"ordinary-admission",objects,
                         Path(original["qualified_profiles"]["compilers"]["core"]["path"]))
    equal(q["ordinary_admission"],normalize_admission_paths(original["ordinary_admission"],
                      output/"ordinary-admission"),"Original gates no longer produce the same complete receipts")
    observed=trace_counts(q["process_launches"],q["native_library_requests"],original,output)
    equal(q["process_counts"],observed,"Actual process counts differ")
    return dict(qualification=identity(output/"qualification.json"),execution_counts=scope_counts(),
                complete_subject_compiler_outputs_checked=120,complete_saved_commands_checked=len(commands),
                original_gate_data=fresh_gates,process_counts=observed)


def run_full_worker(original_path, output, trace, libraries):
    output=Path(output); started=time.monotonic_ns()
    original,before=original_data(original_path)
    q=dict(schema=SCHEMA+".qualification",status="FAIL",consumer=identity(ROOT/OWN),
           original_data=before,subject_recompilations=[],commands=[],
           runtime_qualified=False,full_linux_acceptance="HOLD",
           execution_counts=dict(subject_compiler_invocations=0,ordinary_gate_compiler_invocations=None,
             hia_compiler_invocations=None,native_gate_calls=None,runtime_subject_calls=0,guest_executions=0,
             privileged_objects_in_ordinary_gates=0))
    (output/"recompiled").mkdir()
    try:
        for index,row in enumerate(original["compiled_objects"]):
            directory=output/"recompiled"/("%03d"%index); directory.mkdir()
            source=checked(row["source"]).read_bytes(); checked(row["compiler"])
            compiled=B.run(directory,"compile",[row["compiler"]["path"]],q["commands"],
                           input_bytes=source,compiler=True)
            q["execution_counts"]["subject_compiler_invocations"] += 1
            complete_compiler_output(row["original"],compiled)
            q["subject_recompilations"].append(dict(index=index,source=row["source"],compiler=row["compiler"],
                original=row["original"],output=identity(directory/"compile.stdout"),
                complete_native_object_identical=True))
        objects=[Path(row["object"]["path"]) for row in original["compiled_objects"]]
        q["ordinary_admission"]=B.admission.admit_ordinary(original["source_plan"],objects,
              original["qualified_profiles"]["compilers"]["core"]["path"],output/"ordinary-admission")
        q["execution_counts"]=scope_counts()
        equal(q["ordinary_admission"],normalize_admission_paths(original["ordinary_admission"],
                    output/"ordinary-admission"),"Fresh ordinary gates differ from original complete receipts")
        q["image_proofs"]=B.image_binding.prove(original["executable"])
        equal(q["image_proofs"],original["image_proofs"],"Complete strong stack proof replay differs")
        (output/"tool-readback").mkdir()
        specifications=[
            ("observer-disassembly","objdump",["-dr",original["executable"]["observer"]["path"]]),
            ("undefined","nm",["-u",original["executable"]["linked"]["path"]]),
            ("image-headers","readelf",["-W","-h","-l","-S",original["executable"]["linked"]["path"]])]
        for name,tool,args in specifications:
            stdout=B.run(output/"tool-readback",name,[original["tools"][tool]["path"],*args],q["commands"])
            require(stdout==(Path(original["output"])/"image"/(name+".stdout")).read_bytes(),
                    "Replayed original system stdout differs")
        _,after=original_data(original_path)
        equal(after,before,"Original inputs changed while saved admission ran")
        q.update(process_launches=list(trace),native_library_requests=list(libraries),
                 process_counts=trace_counts(trace,libraries,original,output))
        q.update(status="PASS",duration_monotonic_ns=time.monotonic_ns()-started)
        save(output/"qualification.json",q)
        check=qualification_data(original,before,output)
        print(json.dumps(dict(status="PASS",qualification=check["qualification"],
                              execution_counts=q["execution_counts"]),sort_keys=True),flush=True)
    except BaseException as error:
        q.update(status="FAIL",error=repr(error),process_launches=list(trace),native_library_requests=list(libraries),
                 duration_monotonic_ns=time.monotonic_ns()-started)
        save(output/"qualification.json",q)
        raise


def worker_entry(mode, original_path, output):
    global B
    trace,libraries=[],[]
    if mode=="data": sys.addaudithook(no_execution)
    sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
    import build_disk_init_prepared_runtime120_v1 as B
    if mode=="full":
        expected_libraries=library_expectations(read(Path(original_path)),Path(output))
        def collect(event,args):
            if event=="subprocess.Popen":
                command=args[1]
                require(isinstance(command,(tuple,list)),"Non-vector subprocess invocation")
                trace.append(dict(argv=[str(v) for v in command],
                    cwd=None if args[2] is None else str(args[2]),
                    empty_path=args[3] is not None and args[3].get("PATH")== ""))
            elif event=="ctypes.dlopen":
                request=capture_library_request(args[0]);libraries.append(request)
                require(len(libraries)<=len(expected_libraries),"Unexpected extra native library request")
                equal(request,expected_libraries[len(libraries)-1],
                      "Unexpected native library request or source location")
        sys.addaudithook(collect)
        run_full_worker(Path(original_path),Path(output),trace,libraries)
    else:
        require(mode=="data","Unknown worker mode")
        original,binding=original_data(Path(original_path))
        if output is not None: binding["saved_qualification"]=qualification_data(original,binding,Path(output))
        print(json.dumps(shape(binding),sort_keys=True,allow_nan=False))


def worker_source(mode, original_path, output):
    require(mode in ("full","data"),"Unknown worker source mode")
    current=ROOT/OWN; before=identity(current); source=current.read_text()
    equal(identity(current),before,"Saved checker changed while constructing isolated worker")
    marker='\nif __name__ == "__main__":'
    require(marker in source,"Saved checker entry point missing")
    source=source.rsplit(marker,1)[0]
    source=source.replace("ROOT = Path(__file__).resolve().parents[1]","ROOT = Path("+repr(str(ROOT))+")",1)
    return source+"\nworker_entry("+repr(mode)+","+repr(str(original_path))+","+(repr(str(output)) if output is not None else "None")+")\n"


def data_worker(original_path, output=None):
    script=worker_source("data",original_path,output)
    value=subprocess.run([str(Path(sys.executable).resolve()),"-I","-S","-B","-c",script],
                         cwd=ROOT,capture_output=True,timeout=1200)
    require(value.returncode==0 and value.stderr==b"",
            "Isolated data readback failed: "+value.stderr.decode(errors="replace")[-6000:])
    return loads(value.stdout)


def saved_command(report):
    output=Path(report["output"])
    source=worker_source("full",report["original_build_report"]["path"],output)
    checked(report["worker_source"],output/"worker-source.py")
    require((output/"worker-source.py").read_bytes()==source.encode(),"Executed worker source differs")
    receipt=read(checked(report["worker_command"],output/"worker.command.json"))
    fields={"schema","argv","cwd","python","worker_source","completed","returncode","timed_out",
            "duration_monotonic_ns","stdout","stderr"}
    require(set(receipt)==fields,"Unexpected saved worker command receipt")
    equal({key:receipt[key] for key in ("schema","argv","cwd","python","worker_source",
                                     "completed","returncode","timed_out")},
        dict(schema=SCHEMA+".command",
             argv=[str(Path(sys.executable).resolve()),"-I","-S","-B","-c",source],
             cwd=str(ROOT),python=identity(Path(sys.executable).resolve()),
             worker_source=report["worker_source"],completed=True,returncode=0,timed_out=False),
        "Saved executed Python worker contract differs")
    require(type(receipt["duration_monotonic_ns"]) is int and receipt["duration_monotonic_ns"] >= 0,
            "Invalid saved worker command duration")
    stdout=checked(receipt["stdout"],output/"worker.stdout").read_bytes()
    require(checked(receipt["stderr"],output/"worker.stderr").read_bytes()==b"",
            "Saved successful worker has unexpected diagnostics")
    value=loads(stdout)
    equal(value,dict(status="PASS",qualification=report["qualification"],
                     execution_counts=scope_counts()),"Saved actual worker stdout differs")


def final_scope(report):
    require(report["schema"]==SCHEMA and report["status"]=="PASS","Not a complete saved admission")
    equal(report["execution_counts"],scope_counts(),"Saved execution scope differs")
    for key in ("source_based_recompilation","actual_native_gate_reexecution",
                "complete_original_commands_and_artifacts_read","complete_original_strong_proofs_reexecuted"):
        require(report[key] is True,"Incomplete saved admission scope")
    for key in ("runtime_qualified","default_runtime_adopted","original_build_reports_rewritten",
                "original_source_files_modified","old_missing_builders_restored",
                "historical_full_build_reader_reexecuted"):
        require(report[key] is False,"Saved admission exceeded its scope")
    require(report["full_linux_acceptance"]=="HOLD","Whole-Linux scope changed")
    require(type(report["duration_monotonic_ns"]) is int and report["duration_monotonic_ns"]>=0,
            "Invalid saved admission duration")


def read_admitted(path):
    """Read complete saved evidence without a compiler, native gate or guest.

    The isolated metadata interpreter denies process/native loading and writes.
    It uses the original builder closure, so importing a guest consumer cannot
    silently enlarge or weaken the frozen original source inventory.
    """
    path=Path(path)
    if path.is_dir(): path=path/"report.json"
    before=identity(path); report=read(path); final_scope(report)
    output=Path(report["output"])
    require(path==output/"report.json" and Path(report["source_root"])==ROOT,
            "Saved source/output root differs")
    equal(report["source_inputs"],{OWN:identity(ROOT/OWN)},"Saved checker source differs")
    checked(report["original_build_report"])
    equal(report["artifacts"],file_inventory(output),"Complete saved artifact inventory differs")
    checked(report["qualification"],output/"qualification.json")
    saved_command(report)
    binding=data_worker(report["original_build_report"]["path"],output)
    equal(report["data_binding"],binding,"Independent original and saved data readback differs")
    equal(report["executable"],binding["executable"],"Admitted executable differs")
    equal(report["physical_binding"],binding["physical_binding"],"Admitted physical binding differs")
    equal(report["qualification"],binding["saved_qualification"]["qualification"],"Saved qualification differs")
    equal(identity(path),before,"Saved admission changed during readback")
    return dict(schema=SCHEMA+".readback",status="PASS",admission_report=before,
        original_build_report=report["original_build_report"],executable=binding["executable"],
        physical_binding=binding["physical_binding"],recorded_execution_counts=report["execution_counts"],
        new_hia_compiler_invocations=0,new_native_gate_calls=0,new_native_subject_calls=0,
        new_guest_executions=0,runtime_qualified=False,full_linux_acceptance="HOLD")


def full_admission(original_path, output):
    original_path=Path(original_path).resolve(strict=True)
    original_identity=identity(original_path); initial=read(original_path)
    output=Path(output).absolute()
    require(output.parent==output.parent.resolve(strict=True),"Output parent is not canonical")
    require(not output.exists() and not output.is_symlink(),"Saved output must be fresh")
    forbidden=(ROOT,Path(initial["output"]),Path(initial["profile_root"]),Path(initial["panoncall_compiler_dir"]))
    require(all(not output.is_relative_to(path) for path in forbidden),
            "Saved output overlaps original sources, profiles or evidence")
    output.mkdir(); started=time.monotonic_ns()
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),source_root=str(ROOT),
        source_inputs={OWN:identity(ROOT/OWN)},original_build_report=original_identity,
        runtime_qualified=False,default_runtime_adopted=False,original_build_reports_rewritten=False,
        original_source_files_modified=False,old_missing_builders_restored=False,
        historical_full_build_reader_reexecuted=False,full_linux_acceptance="HOLD",
        execution_counts=None)
    script=worker_source("full",original_path,output)
    (output/"worker-source.py").write_bytes(script.encode())
    report["worker_source"]=identity(output/"worker-source.py")
    command=[str(Path(sys.executable).resolve()),"-I","-S","-B","-c",script]
    receipt=dict(schema=SCHEMA+".command",argv=command,cwd=str(ROOT),
        python=identity(Path(sys.executable).resolve()),worker_source=report["worker_source"],
        completed=False,returncode=None,timed_out=False)
    stdout=stderr=b""; execution_start=time.monotonic_ns()
    try:
        try:
            value=subprocess.run(command,cwd=ROOT,capture_output=True,timeout=1800)
            stdout,stderr=value.stdout,value.stderr
            receipt.update(completed=True,returncode=value.returncode)
        except subprocess.TimeoutExpired as error:
            stdout,stderr=error.stdout or b"",error.stderr or b""
            receipt.update(timed_out=True,error=repr(error))
            raise
        finally:
            receipt["duration_monotonic_ns"]=time.monotonic_ns()-execution_start
            for label,raw in (("stdout",stdout),("stderr",stderr)):
                (output/("worker."+label)).write_bytes(raw)
                receipt[label]=identity(output/("worker."+label))
            save(output/"worker.command.json",receipt)
            report["worker_command"]=identity(output/"worker.command.json")
        require(receipt["returncode"]==0 and stderr==b"",
                "Fresh saved admission worker failed: "+stderr.decode(errors="replace")[-6000:])
        binding=data_worker(original_path,output)
        report.update(data_binding=binding,executable=binding["executable"],physical_binding=binding["physical_binding"],
            qualification=binding["saved_qualification"]["qualification"],execution_counts=scope_counts(),
            source_based_recompilation=True,actual_native_gate_reexecution=True,
            complete_original_commands_and_artifacts_read=True,complete_original_strong_proofs_reexecuted=True)
        saved_command(report)
        equal(identity(original_path),original_identity,"Original report changed during saved admission")
        equal(report["source_inputs"],{OWN:identity(ROOT/OWN)},"Saved checker changed during admission")
        report.update(status="PASS",duration_monotonic_ns=time.monotonic_ns()-started)
        report["artifacts"]=file_inventory(output)
        final_scope(report)
        save(output/"report.json",report)
        return report
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),duration_monotonic_ns=time.monotonic_ns()-started)
        if (output/"qualification.json").exists():
            report["incomplete_qualification"]=identity(output/"qualification.json")
        save(output/"report.json",report)
        raise


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--report",type=Path)
    group.add_argument("--verify-only",type=Path)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args(argv)
    if args.verify_only:
        require(args.output is None,"Data-only readback does not take --output")
        result=read_admitted(args.verify_only)
        print(json.dumps({key:value for key,value in result.items() if key not in ("executable","physical_binding")},
                         sort_keys=True))
    else:
        require(args.output is not None,"Fresh saved admission needs --output")
        report=full_admission(args.report,args.output)
        print(json.dumps(dict(status=report["status"],report=identity(Path(report["output"])/"report.json"),
                              execution_counts=report["execution_counts"]),sort_keys=True))


if __name__ == "__main__":
    main()
