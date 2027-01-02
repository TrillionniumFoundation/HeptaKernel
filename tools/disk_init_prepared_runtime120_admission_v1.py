#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original profile qualification and separate fresh120 admission contracts."""
from __future__ import annotations
from collections import Counter
import importlib
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fresh prepared admission requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_prepared_runtime120_plan_v1 as plan
import build_hia_linux_vfs_dispatch as ordinary_gate
import ext2_virtio_support as terminal_support
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
from hia_python_imports import local_import_closure

require, identity, sha = plan.require, plan.identity, plan.sha
QUALIFIERS = {
    "kernel": "bootstrap_hia_kernel", "views": "bootstrap_hia_link_views",
    "subviews": "bootstrap_hia_link_subviews", "disjoint": "bootstrap_hia_link_disjoint",
    "capture": "bootstrap_hia_syscall_capture", "user-frame": "bootstrap_hia_user_frame",
    "irq": "bootstrap_hia_irq_user", "vm-views": "bootstrap_hia_vm_views",
    "user-views": "bootstrap_hia_user_views", "anoncall": "bootstrap_hia_anoncall",
    "bootcall": "bootstrap_hia_bootcall", "timercall": "bootstrap_hia_timercall",
    "panoncall": "bootstrap_hia_panoncall",
}
CONTRACTS = {".hia.babi": "bootcall_contract", ".hia.tabi": "timercall_contract",
             ".hia.pabi": "panoncall_contract", ".hia.uabi": "userviews_contract",
             ".hia.vabi": "vm_views_contract"}
SOURCE_BINDINGS = {
    "prepared_frame": ("disk_init_prepared_shared_vm_frame_v1_build_support", "source_binding"),
    "prepared_cold": ("disk_init_prepared_anon_start_v1_build_support", "source_binding"),
    "prepared_publish": ("disk_init_prepared_brk_publish_v1_build_support", "source_binding"),
    "shared_usercopy": ("disk_init_shared_usercopy_transfer_build_support", "source_binding"),
    "shared_usercopy_plan_service": ("disk_init_shared_usercopy_plan_service_v1_build_support", "binding"),
}
FIELDS = ("name", "kind", "parameters", "result", "effects", "calls", "contract")


def sources():
    modules = [plan.module(name) for name in
               (*QUALIFIERS.values(), *CONTRACTS.values(),
                *(name for name, _ in SOURCE_BINDINGS.values()))]
    paths = local_import_closure(ROOT, [Path(__file__).resolve(),
                                       *(Path(m.__file__).resolve() for m in modules)])
    paths |= set(ordinary_gate.prelink_input_paths())
    paths |= {ROOT / "compatibility/hia-toolchain-lock.json"}
    for module in modules:
        for attribute in ("LOCK", "LOCK_PATH"):
            value = getattr(module, attribute, None)
            if isinstance(value, Path) and value.is_file(): paths.add(value)
        if hasattr(module, "input_paths"): paths.update(module.input_paths())
        if hasattr(module, "source_paths"): paths.update(module.source_paths())
    return paths


def source_bindings():
    return {name: getattr(plan.module(module), function)()
            for name, (module, function) in SOURCE_BINDINGS.items()}


def profile_paths(root, panoncall):
    root, panoncall = Path(root).resolve(), Path(panoncall).resolve()
    require(root.is_dir() and panoncall.is_dir(), "Qualified profile directory missing")
    require(not panoncall.is_relative_to(root), "Panoncall must remain an independent qualified input")
    directories = {name: root / name for name in QUALIFIERS if name != "panoncall"}
    directories["panoncall"] = panoncall
    compilers = {name: directory / "compiler-rebuilt-2" for name, directory in directories.items()}
    compilers["core"] = root / "core/native-compiler-rebuilt-2"
    require(all(path.is_file() and not path.is_symlink() for path in compilers.values()),
            "Qualified compiler missing or symlinked")
    return directories, compilers


def qualify_profiles(root, panoncall):
    directories, compilers = profile_paths(root, panoncall)
    lock = plan.read_json(ROOT / "compatibility/hia-toolchain-lock.json")
    core = identity(compilers["core"])
    require(core["sha256"] == lock["compiler_sha256"], "Core producer does not match original lock")
    qualifications = {name: plan.module(QUALIFIERS[name]).validate_compiler(directory)
                      for name, directory in directories.items()}
    return dict(core=dict(compiler=core, lock=identity(ROOT / "compatibility/hia-toolchain-lock.json")),
                profiles=qualifications,
                compilers={name: identity(path) for name, path in compilers.items()},
                original_profile_count=13, additional_profile="panoncall",
                panoncall_metadata_contract=11, original_profiles_modified=False)


def profile_artifacts(root, panoncall):
    directories, compilers = profile_paths(root, panoncall)
    paths = {compilers["core"]}
    for directory in directories.values():
        require(directory.is_dir() and not directory.is_symlink(), "Nonordinary compiler directory")
        for path in directory.rglob("*"):
            require(not path.is_symlink(), "Symlink in qualified compiler input")
            if path.is_file(): paths.add(path)
            else: require(path.is_dir(), "Special file in qualified compiler input")
    return {str(path): identity(path) for path in sorted(paths)}


def signatures(row):
    return tuple({r["name"]: (r["parameters"], r["result"], r["effects"], r["calls"])
                  for r in row["records"] if r["kind"] == kind} for kind in (1, 2))


def normalized_records(records):
    return sorted([{name: record[name] for name in FIELDS} for record in records],
                  key=lambda row: (row["kind"], row["name"]))


def lowered(parameters):
    return [value for typ in parameters for value in ([1, 1] if typ in (6, 7) else [typ])]


def provider_plan(rows):
    """Independent typed edge checks, before compiler output is inspected."""
    owners = {}
    for row in rows:
        for record in row["records"]:
            if record["kind"] != 2: continue
            require(record["name"] not in owners, "Duplicate typed provider")
            owners[record["name"]] = row, record
    result = []
    for row in rows:
        contract = plan.module(CONTRACTS[row["metadata_section"]]) if row["metadata_section"] in CONTRACTS else None
        for record in row["records"]:
            if record["kind"] != 1: continue
            target, exported = owners[record["name"]]
            require(record["result"] == exported["result"] and record["effects"] == exported["effects"],
                    "Provider result/effect ABI mismatch: " + record["name"])
            if target["metadata_section"] is None:
                require(contract is not None and record["name"] in contract.TERMINALS,
                        "Undeclared privileged terminal edge")
                require((record["parameters"], record["result"], record["effects"]) ==
                        contract.TERMINALS[record["name"]], "Privileged terminal contract changed")
                require(lowered(record["parameters"]) == exported["parameters"],
                        "Closed terminal scalar transport differs")
                transport = "original-profile-terminal-scalar-lowering"
            else:
                require(record["parameters"] == exported["parameters"], "Typed provider parameters differ")
                if record["effects"] & 16:
                    require(contract is not None and record["name"] in contract.TERMINALS and
                            target["metadata_section"] == ".hia.vabi",
                            "Unqualified cross-privileged profile edge")
                    transport = "explicit-profile-terminal-to-complete-vmview-owner"
                else:
                    require(target["metadata_section"] == ".hia.abi" and exported["contract"] == 1,
                            "Ordinary provider does not retain contract one")
                    transport = "ordinary-contract-one"
            result.append(dict(caller=row["index"], provider=target["index"], name=record["name"],
                calls=record["calls"], transport=transport, caller_contract=record["contract"],
                provider_contract=exported["contract"], parameters=record["parameters"],
                provider_parameters=exported["parameters"], result=record["result"], effects=record["effects"]))
    require(sum(r["calls"] for r in result) == 183, "Incomplete fresh120 typed edge inventory")
    return result


def inspect_compiled(rows, objects, original_paths):
    """Inspect complete original metadata and exact f0-only terminal renames."""
    require(len(rows) == len(objects) == len(original_paths) == 120, "Incomplete compiled inventory")
    ordinary, special, terminals = [], [], []
    for row, path, original in zip(rows, objects, original_paths, strict=True):
        path, original = Path(path), Path(original)
        raw = path.read_bytes(); parsed = elf(raw)
        require(raw[:6] == b"\x7fELF\x02\x01" and
                struct.unpack_from("<HHI", raw, 16) == (1, 62, 1), "Not original x86-64 ET_REL")
        require({name for name in parsed["sections"] if name.startswith(".hia.")} ==
                ({row["metadata_section"]} if row["metadata_section"] else set()),
                "Unexpected native metadata marker")
        if row["metadata_section"] is None:
            require(row["renamed_export"] is not None, "Missing original terminal rename")
            binding = terminal_support.native_binding(original.read_bytes(), raw, row["renamed_export"])
            terminals.append(dict(index=row["index"], object=identity(path), original=identity(original),
                                  source_abi=row["records"], binding=binding))
            continue
        require(path == original, "Metadata object must remain exact compiler stdout")
        if row["metadata_section"] == ".hia.abi":
            records = abi_records(path)
            ordinary.append(dict(index=row["index"], object=identity(path), records=records))
        else:
            contract = plan.module(CONTRACTS[row["metadata_section"]])
            imports, exports = signatures(row)
            binding = contract.inspect_object(raw, imports=imports, exports=exports)
            records = binding["records"]
            special.append(dict(index=row["index"], object=identity(path), binding=binding))
        require(normalized_records(records) == normalized_records(row["records"]),
                "Compiler output ABI differs from reviewed original source declarations")
    require((len(ordinary), len(special), len(terminals)) == (93, 8, 19),
            "Fresh object class counts differ")
    ordinary_records = [r for value in ordinary for r in value["records"]]
    for row in special:
        contract = plan.module(CONTRACTS[rows[row["index"]]["metadata_section"]])
        row["ordinary_provider_bindings"] = contract.bind_ordinary_providers(row["binding"], ordinary_records)
    return dict(ordinary_objects=ordinary, special_objects=special, closed_terminals=terminals,
                typed_provider_bindings=provider_plan(rows), ordinary_count=93, special_count=8,
                closed_terminal_count=19, mixed_profile_native_gate=False,
                privileged_objects_in_ordinary_gates=0, runtime_subject_calls=0)


def admit_ordinary(source_plan, objects, core, output):
    """Use unchanged 24/32-object native gates, with no subject observations."""
    output = Path(output); output.mkdir(parents=True, exist_ok=False)
    groups = source_plan["graph"]["ordinary_admission_groups"]
    rows = source_plan["objects"]; completed = []
    for number, group in enumerate(groups):
        directory = output / ("group-" + str(number)); directory.mkdir()
        paths = [Path(objects[i]) for i in group]
        require(all(rows[i]["metadata_section"] == ".hia.abi" for i in group),
                "Privileged object offered to ordinary native gate")
        before = [identity(path) for path in paths]
        exported = rows[group[0]]["exports"][0]
        result = ordinary_gate.admit_and_link(Path(core), directory, paths, exported=exported,
                                             expected_object_sha256=[r["sha256"] for r in before])
        require(result["prelink"]["code"] == 0 and result["prelink"]["objects"] == len(group) and
                result["prelink"]["immutable_link_inputs"] is True and
                result["prelink"]["linux_memfd_seals"] == 15, "Native gate admission incomplete")
        require(result["linked"]["native_observations"] == [] and
                result["linked"]["complete_loaded_text_unchanged"] is True,
                "Ordinary gate must not execute runtime subjects")
        require([identity(path) for path in paths] == before, "Admitted ordinary object changed")
        completed.append(dict(group=number, indexes=group, objects=before, exported=exported, **result))
        (directory / "report.json").write_bytes(plan.encoded(completed[-1]))
    require(set().union(*(set(r["indexes"]) for r in completed)) ==
            {r["index"] for r in rows if r["metadata_section"] == ".hia.abi"},
            "Native gate coverage incomplete")
    return dict(groups=completed, ordinary_objects=93, native_gate_calls=len(completed),
                gate_compiler_invocations=len(completed), runtime_subject_calls=0,
                privileged_objects_in_ordinary_gates=0, mixed_profile_native_gate=False,
                whole_loaded_text_bound_by_original_observer=True)
