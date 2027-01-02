#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and call the original ordinary joint-frame owner plus original PMM.

This is a separate host-native component qualification. It does not import or
relax a static builder's execution guard, publish page tables, execute a guest,
or establish firmware provenance for the synthetic arena fixtures.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native evidence requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_exec_joint_frames_native_reference_v1 as reference

SCHEMA = "heptakernel.disk-init-exec-joint-frames-native.v1"
OWNER_SHA256 = "eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5"
PMM_SHA256 = "d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"
REFERENCE = ROOT / "tests/disk_init_exec_joint_frames_native_reference_v1.py"
REFERENCE_TEST = ROOT / "tests/test_disk_init_exec_joint_frames_native_reference_v1.py"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), ("canonical path", str(path)))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), ("regular file", str(path)))
    raw = path.read_bytes()
    after = path.lstat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode),
            ("file changed during read", str(path)))
    require(len(raw) == before.st_size, ("complete file", str(path)))
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), mode=stat.S_IMODE(before.st_mode))


def write_json(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    temporary = path.with_suffix(path.suffix + ".new")
    with temporary.open("xb") as stream:
        stream.write(raw)
    temporary.replace(path)


def reference_plan():
    rows = reference.matrix()
    plan = dict(schema=SCHEMA + ".reference-plan", reference=identity(REFERENCE),
                summary=reference.summary(rows), cases=[reference.describe(row) for row in rows],
                expected_values_from="independent occupancy sets and receipt layout",
                source_interpreter_used=False, expected_values_learned_from_native=False)
    return rows, plan


def dependencies():
    # All native-bearing imports are delayed until native mode is explicitly selected.
    import ctypes as C
    import author_disk_init_exec_joint_frames_v1 as author
    import disk_init_pmm_build_support as pmm
    import build_hia_linux_vfs_dispatch as unified
    import restore_hia_production_runtime_toolchains_v1 as restored
    import hia_link_scalar_support as scalar
    import hia_link_views_support as views
    return C, author, pmm, unified, restored, scalar, views


def source_binding(author, pmm):
    generated, parent = author.generate()
    require(author.SOURCE.read_bytes() == generated and sha(generated) == OWNER_SHA256,
            "exact authored joint owner")
    contract = json.loads(author.ABI.read_bytes())
    require(contract == author.contract(generated, parent), "complete original joint contract")
    require(tuple(author.EXPORTS) == tuple(reference.EXPORTS.values()), "three original entries")
    original = (ROOT / "src/pmm_multi_arena.hepta").read_bytes()
    require(sha(original) == PMM_SHA256 == author.PMM_SHA, "original PMM identity")
    adapted = pmm.adapted_source("pages")
    header, body = original.split(b"\n", 1)
    require(header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf", "original PMM profile")
    prefix = (b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
              b"exports(native_disk_init_pmm_pages)\n")
    require(adapted.startswith(prefix), "existing PMM public-view adapter")
    require(adapted[len(prefix):].replace(b"fn native_disk_init_pmm_pages(",
                                         b"fn pmm_multi_arena(", 1) == body,
            "complete PMM body inverse")
    return dict(owner=identity(author.SOURCE), abi=identity(author.ABI),
                provider=identity(ROOT / "src/pmm_multi_arena.hepta"),
                provider_adapted_sha256=sha(adapted),
                provider_body_preserved_except_public_definition=True,
                parent_inverse=parent, contract=contract), generated, adapted


def input_paths(author, pmm, unified, restored):
    catalog, _ = restored.load_catalog()
    paths = set(pmm.source_paths()) | set(unified.prelink_input_paths())
    paths.update((author.SOURCE, author.ABI, author.PARENT, author.CLAIM, author.PAGING,
                  ROOT / "src/pmm_multi_arena.hepta", restored.CATALOG, Path(__file__).resolve(),
                  REFERENCE, REFERENCE_TEST))
    paths.update(ROOT / name for name in catalog["validator_inputs"])
    for capsule in catalog["capsules"].values():
        paths.update(ROOT / capsule[field]["path"] for field in ("archive", "manifest"))
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT):
                paths.add(path)
    require(all(path.is_file() and path.is_relative_to(ROOT) for path in paths),
            "complete repository input closure")
    return sorted(paths)


def source_manifest(paths):
    return {str(path.relative_to(ROOT)):
            {key: value for key, value in identity(path).items() if key != "path"} for path in paths}


def freeze_inputs(output, paths, manifest):
    for path in paths:
        name = str(path.relative_to(ROOT))
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(path.read_bytes())
        target.chmod(manifest[name]["mode"])
        saved = identity(target)
        require(all(saved[key] == manifest[name][key] for key in ("bytes", "sha256", "mode")),
                ("frozen input mismatch", name))


def abi_inventory(objects, views):
    fields = ("name", "kind", "parameters", "result", "effects", "register_words", "calls", "contract")
    expected = {
        "owner": [
            [reference.EXPORTS["reserve"], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [reference.EXPORTS["abort"], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [reference.EXPORTS["handoff"], 2, [6, 6, 7], 1, 14, 6, 0, 1],
            ["native_disk_init_pmm_pages", 1, [6, 7, 7], 3, 14, 6, 1, 1],
        ],
        "pages": [["native_disk_init_pmm_pages", 2, [6, 7, 7], 3, 14, 6, 0, 1]],
    }
    result = {}
    for role in ("owner", "pages"):
        records = views.abi_records(Path(objects[role]["path"]))
        rows = [[record[field] for field in fields] for record in records]
        require(sorted(rows) == sorted(expected[role]), ("complete object ABI", role, rows))
        result[role] = records
    return result


def tool_identities():
    paths = {"python": Path(sys.executable).resolve()}
    for name in ("ld", "nm"):
        selected = shutil.which(name)
        require(selected is not None, ("missing linker tool", name))
        paths[name] = Path(selected).resolve()
    return {name: identity(path) for name, path in paths.items()}


def execution_receipts():
    """Record actual child command arguments without publishing environment values."""
    commands, library_loads = [], []
    active = [True]
    def audit(event, arguments):
        if not active[0]:
            return
        if event == "subprocess.Popen":
            executable, argv, cwd, environment = arguments
            environment = dict(os.environ if environment is None else environment)
            commands.append(dict(executable=os.fsdecode(executable),
                                 argv=[os.fsdecode(value) for value in argv],
                                 cwd=None if cwd is None else os.fsdecode(cwd),
                                 environment_sha256=sha(json.dumps(sorted(environment.items()),
                                                                  separators=(",", ":")).encode())))
        elif event == "ctypes.dlopen":
            path = arguments[0]
            label = None if path is None else os.fsdecode(path)
            if label not in library_loads:
                library_loads.append(label)
    sys.addaudithook(audit)
    return commands, library_loads, active


def checked_entries(C, scalar, linked):
    path = Path(linked["path"])
    raw = path.read_bytes()
    require(sha(raw) == linked["shared_sha256"], "original bound library identity")
    parsed = scalar.elf(raw)
    require(".rela.dyn" not in parsed["sections"] and ".rela.plt" not in parsed["sections"],
            "no dynamic subject relocations")
    text = parsed["sections"][".text"]
    library = C.CDLL(str(path))
    functions, bases = {}, set()
    for action, exported in reference.EXPORTS.items():
        function = getattr(library, exported)
        function.argtypes = [C.c_void_p, C.c_size_t] * 3
        function.restype = C.c_uint64
        address = C.cast(function, C.c_void_p).value
        bases.add(address - parsed["symbols"][exported]["value"])
        functions[action] = function
    require(len(bases) == 1, "all three functions belong to one bound image")
    base = bases.pop()
    def check_text():
        require(path.read_bytes() == raw, "bound shared object changed")
        require(C.string_at(base + text["address"], text["size"]) == text["data"],
                "complete loaded text changed")
    check_text()
    return library, functions, check_text, dict(shared=identity(path), text_bytes=text["size"],
                                               complete_text_sha256=sha(text["data"]),
                                               result_bits=64, parameter_words=6,
                                               complete_loaded_text_checked=True)


def call_case(C, views, function, row, directory):
    directory.mkdir()
    before = row.roots
    receipt = dict(name=row.name, group=row.group, action=row.action,
                   export=reference.EXPORTS[row.action], status="FAIL", subject_call_started=False,
                   subject_call_returned=False, expected=reference.describe(row),
                   continues_previous=row.continues_previous)
    for role, raw in zip(("pool", "metadata", "work"), before, strict=True):
        (directory / (role + ".before.bin")).write_bytes(raw)
    (directory / "metadata.expected.bin").write_bytes(row.metadata_after)
    for offset, raw in row.work_regions:
        (directory / f"work-{offset}.expected.bin").write_bytes(raw)
    write_json(directory / "receipt.json", receipt)
    buffers = []
    try:
        for index, raw in enumerate(before):
            buffers.append(views.GuardedView(raw, readonly=index == 0 or
                                            (index == 1 and row.action == "handoff"),
                                            salt=0xA5 + index * 11, guard_end=True))
        arguments = [word for view in buffers for word in (view.address, view.length)]
        receipt["subject_call_started"] = True
        write_json(directory / "receipt.json", receipt)
        status = int(function(*arguments))
        receipt["subject_call_returned"] = True
        receipt["actual_status"] = status
        after = tuple(C.string_at(view.address, view.length) for view in buffers)
        for role, raw in zip(("pool", "metadata", "work"), after, strict=True):
            (directory / (role + ".after.bin")).write_bytes(raw)
        memory = []
        for view, raw in zip(buffers, after, strict=True):
            checked = view.check(raw)
            checked.pop("payload_hex")
            memory.append(checked)
        receipt.update(memory=memory, checks=reference.check(row, status, after),
                       before=[identity(directory / (role + ".before.bin"))
                               for role in ("pool", "metadata", "work")],
                       after=[identity(directory / (role + ".after.bin"))
                              for role in ("pool", "metadata", "work")],
                       observed_receipt_hex=after[2][:reference.RECEIPT_BYTES].hex(),
                       status="PASS")
        return after, receipt
    except BaseException as error:
        receipt["error"] = repr(error)
        raise
    finally:
        for view in reversed(buffers):
            view.close()
        write_json(directory / "receipt.json", receipt)


def qualify(args, output, rows, plan):
    C, author, pmm, unified, restored, scalar, views = dependencies()
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), source_root=str(ROOT),
                  scope="ordinary host-native component over synthetic owned byte roots",
                  full_linux_acceptance="HOLD", runtime_qualified=False, default_runtime_adopted=False,
                  component_native_qualified=False, guest_executions=0, physical_frame_access=False,
                  live_page_table_publication=False, firmware_provenance_established=False,
                  global_copy_revocation_claimed=False, provider_fault_injection_used=False,
                  write_order_observed=False, zero_payload_reads_proved=False,
                  private_scratch_complete_semantics_claimed=False,
                  complete_graph_kernel_stack_qualified=False,
                  plan_summary=plan["summary"], actual_subject_calls=0, cases=[], commands=[])
    save = lambda: write_json(output / "report.json", report)
    save()
    active = None
    try:
        report_path = args.toolchain_report
        require(report_path is not None and report_path.name == "report.json",
                "original restoration report.json required")
        require(report_path.is_absolute() and report_path == report_path.resolve(strict=True),
                "canonical original toolchain receipt")
        original_toolchain_report = identity(report_path)
        qualification = restored.verify(report_path.parent)
        report.update(toolchain_restoration=qualification,
                      toolchain_report=original_toolchain_report)
        source, owner, pages = source_binding(author, pmm)
        report["source_binding"] = source
        paths = input_paths(author, pmm, unified, restored)
        frozen = source_manifest(paths)
        freeze_inputs(output, paths, frozen)
        report["source_inputs"] = frozen
        tools = tool_identities()
        report["tools"] = tools
        report["phase"] = "compile-original-two-object-graph"
        save()
        commands, library_loads, active = execution_receipts()
        report["commands"] = commands
        report["native_library_loads"] = library_loads
        objects = {}
        for role, profile, raw in (("owner", "disjoint", owner), ("pages", "views", pages)):
            compiler = Path(qualification["compilers"][profile]["path"])
            expected_compiler = qualification["compilers"][profile]
            require(identity(compiler)["sha256"] == expected_compiler["sha256"],
                    ("qualified compiler changed", profile))
            directory = output / ("compile-" + role)
            directory.mkdir()
            built = unified.strict.compile_twice(compiler, directory, role, raw)
            built.update(profile=profile, compiler_path=str(compiler),
                         compiler_argv=[str(compiler)], compiler_environment={"PATH": ""})
            objects[role] = built
            report["objects"] = objects
            save()
        report["object_abi"] = abi_inventory(objects, views)
        admission_dir = output / "native-admission"
        admission_dir.mkdir()
        expected_hashes = [objects[role]["object_sha256"] for role in ("owner", "pages")]
        report["phase"] = "original-native-gate-and-full-text-binding"
        save()
        bound = unified.admit_and_link(
            Path(qualification["compilers"]["core"]["path"]), admission_dir,
            [Path(objects[role]["path"]) for role in ("owner", "pages")],
            exported=reference.EXPORTS["reserve"], expected_object_sha256=expected_hashes)
        require((bound["prelink"]["objects"], bound["prelink"]["records"],
                 bound["prelink"]["relocations"]) == (2, 5, 1), "two-object closure")
        require(bound["prelink"]["code"] == 0 and bound["prelink"]["immutable_link_inputs"] is True and
                bound["linked"]["complete_loaded_text_unchanged"] is True and
                bound["linked"]["admitted_objects_match_linked_objects"] is True and
                bound["linked"]["native_observations"] == [],
                "original admission and observer evidence")
        require([record["object_sha256"] for record in bound["linked"]["bindings"]] == expected_hashes,
                "same qualified bytes passed full text observation")
        report["native_admission"] = bound
        library, functions, check_text, image_receipt = checked_entries(C, scalar, bound["linked"])
        report["loaded_image"] = image_receipt
        report["phase"] = "actual-subject-calls"
        save()
        cases_dir = output / "cases"
        cases_dir.mkdir()
        previous = None
        for index, template in enumerate(rows):
            row = reference.resolve_inputs(template, previous)
            check_text()
            write_json(output / "current-case.json",
                       dict(index=index, name=row.name, status="ATTEMPTING",
                            expected=reference.describe(row)))
            previous, receipt = call_case(C, views, functions[row.action], row, cases_dir / row.name)
            check_text()
            report["actual_subject_calls"] += 1
            report["cases"].append(dict(index=index, name=row.name, group=row.group,
                                       action=row.action, status="PASS",
                                       actual_status=receipt["actual_status"],
                                       receipt=identity(cases_dir / row.name / "receipt.json")))
            if index % 16 == 0:
                save()
        require(report["actual_subject_calls"] == len(rows), "entire planned native matrix")
        report["phase"] = "final-input-readback"
        save()
        require(source_manifest(paths) == frozen, "source closure changed")
        require(tool_identities() == tools, "native host tools changed")
        require(identity(report_path) == original_toolchain_report, "toolchain restoration report changed")
        require(restored.verify(report_path.parent) == qualification, "compiler qualification changed")
        require(source_binding(author, pmm)[0] == source, "original joint/PMM source binding changed")
        require(all(identity(objects[role]["path"])["sha256"] == objects[role]["object_sha256"]
                    for role in ("owner", "pages")), "compiled objects changed")
        check_text()
        require([reference.describe(row) for row in reference.matrix()] == plan["cases"],
                "independent reference matrix changed")
        report.update(status="PASS", component_native_qualified=True,
                      phase="complete", complete_inputs_and_tools_unchanged=True,
                      complete_loaded_text_unchanged_through_all_calls=True,
                      expected_successes=plan["summary"]["expected_successes"],
                      expected_refusals=plan["summary"]["expected_refusals"])
        write_json(output / "current-case.json",
                   dict(status="COMPLETE", actual_subject_calls=report["actual_subject_calls"]))
        return report
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        if active is not None:
            active[0] = False
        save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--toolchain-report", type=Path,
                        help="Original complete 13-profile restoration report.json")
    parser.add_argument("--reference-only", action="store_true",
                        help="Write only the independent byte-plan; no native imports or execution")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python3 -I -S -B")
    require(args.output.is_absolute(), "absolute fresh output required")
    output = args.output.resolve()
    require(output != ROOT and ROOT not in output.parents and not output.exists(),
            "fresh output outside checkout required")
    output.mkdir(parents=True, exist_ok=False)
    rows, plan = reference_plan()
    write_json(output / "reference-plan.json", plan)
    if args.reference_only:
        result = dict(schema=SCHEMA, status="REFERENCE_PLAN_ONLY", output=str(output),
                      **plan["summary"], runtime_qualified=False, full_linux_acceptance="HOLD")
        write_json(output / "report.json", result)
    else:
        result = qualify(args, output, rows, plan)
    print(json.dumps({key: result[key] for key in
                      ("schema", "status", "output", "runtime_qualified", "full_linux_acceptance")}))


if __name__ == "__main__":
    main()
