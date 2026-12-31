#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a full-u64 VFS router over sealed, unchanged native providers."""
from __future__ import annotations

import argparse
import ctypes as C
import json
from pathlib import Path
import re
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_link_disjoint as disjoint
import build_hia_vfs_linked_io as strict
import build_hia_vfs_iovec as vectors
import build_hia_vfs_preadv as positional_vectors
import build_hia_vfs_preadv2 as positional_vectors2
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf, gate_call
from hia_view_prelink24 import (load_gate as load_unified_gate,
    SOURCE as UNIFIED_GATE_SOURCE, LOCK_PATH as UNIFIED_GATE_LOCK)
import hia_view_prelink32 as prelink32
from hia_link_views_support import abi_records, bundle
from test_hia_link_scalar import observe_generic
import vfs_open_syscall_support as opening
import vfs_dupfd_syscall_support as scalar
import vfs_lifecycle_syscall_support as lifecycle
import vfs_truncate_syscall_support as truncation
import vfs_replace_syscall_support as replacement
import vfs_dense_seek_syscall_support as seeking
import vfs_status_flags_support as status_flags
import vfs_dupfd_query_support as description_query
import vfs_close_range_support as closing_range
import vfs_fionread_support as readable_bytes

SOURCE = ROOT / "src/x86_linux_vfs_dispatch.hepta"
EXPORT = "native_linux_vfs_dispatch"
PROVIDERS = {"opening": (opening, "vfs_open_syscalls"),
             "scalar": (scalar, "vfs_dupfd_syscalls"),
             "lifecycle": (lifecycle, "vfs_lifecycle_syscalls"),
             "truncation": (truncation, "vfs_truncate_syscalls"),
             "replacement": (replacement, "vfs_replace_syscalls"),
             "seeking": (seeking, "vfs_dense_seek_syscalls"),
             "status_flags": (status_flags, "vfs_status_flags_syscalls"),
             "description_query": (description_query, "vfs_dupfd_query_syscalls"),
             "closing_range": (closing_range, "vfs_close_range_syscalls"),
             "fionread": (readable_bytes, "vfs_fionread_syscalls")}
ADAPTERS = {"legacy_open": (ROOT / "src/x86_vfs_legacy_open.hepta", "native_vfs_legacy_open")}
sha = strict.sha


def prelink_input_paths():
    """Freeze both explicit profiles and every preserved predecessor input."""
    paths = {UNIFIED_GATE_SOURCE, UNIFIED_GATE_LOCK, prelink32.SOURCE, prelink32.LOCK_PATH}
    for lock_path in (UNIFIED_GATE_LOCK, prelink32.LOCK_PATH):
        lock = json.loads(lock_path.read_bytes())
        paths.update(ROOT / name for name in lock['preserved_inputs'])
    return sorted(paths)


def admit_and_link(core_compiler, output, objects, exported=EXPORT, *, expected_object_sha256):
    """Same native prelink contract; the public syscall result is a real u64.

    The prelink gate, ABI inspector and linker consume the same sealed bytes.
    No path is reopened by ld, and every relocated .text byte is bound by the
    existing observer before its CDLL function is exposed to the host harness.
    """
    count = len(objects)
    assert 1 <= count <= 32, ('native VFS bundle object count must be in 1..32', count)
    if count <= 24:
        load_selected_gate, call_selected_gate = load_unified_gate, gate_call
        object_capacity, output_bytes = 24, 256
    else:
        load_selected_gate, call_selected_gate = prelink32.load_gate, prelink32.gate_call
        object_capacity, output_bytes = 32, prelink32.OUTPUT_BYTES
    with sealed_objects(objects, expected_object_sha256) as snapshot:
        library, gate, receipt = load_selected_gate(output, core_compiler)
        assert receipt['object_capacity'] == object_capacity and receipt['output_bytes'] == output_bytes
        payload = bundle(snapshot["payloads"])
        (output / "bundle.bin").write_bytes(payload)
        code, answer, workspace = call_selected_gate(gate, payload)
        (output / "gate-output.bin").write_bytes(answer)
        (output / "gate-workspace.bin").write_bytes(workspace)
        assert code == 0 and answer[:8] == b"HIALVO01", (code, answer.hex())
        records = [row for path in snapshot["paths"] for row in abi_records(path)]
        relocations = sum(elf(raw)["sections"][".rela.text"]["size"] // 24 for raw in snapshot["payloads"])
        assert struct.unpack_from("<3Q", answer, 8) == (len(objects), len(records), relocations)
        order = list(struct.unpack_from("<" + "Q" * len(objects), answer, 32))
        assert sorted(order) == list(range(len(objects)))
        assert len(answer) == output_bytes
        assert answer[32 + 8 * len(objects):] == bytes(output_bytes - 32 - 8 * len(objects))
        assert all(row["contract"] == 1 and row["register_words"] <= 6 for row in records)
        verify_originals(objects, snapshot["payloads"])
        linked_dir = output / "linked"
        linked_dir.mkdir()
        linked = observe_generic(linked_dir, snapshot["paths"], exported,
                                 [C.c_void_p, C.c_size_t] * 3, C.c_uint64, [],
                                 pass_fds=snapshot["descriptors"])
        assert [row["object_sha256"] for row in linked["bindings"]] == snapshot["sha256"]
        verify_originals(objects, snapshot["payloads"])
        linked.update(path=str(linked_dir / (exported + ".so")), ctypes_result_bits=64,
                      admitted_objects_match_linked_objects=True)
        return dict(prelink=dict(code=code, objects=len(objects), records=len(records),
                    relocations=relocations, order=order, native_gate=receipt,
                    profile=receipt['profile'], object_capacity=object_capacity,
                    output_bytes=output_bytes, selected_by_object_count=True,
                    input_sha256=sha(payload), output_sha256=sha(answer), workspace_sha256=sha(workspace),
                    complete_readonly_input_unchanged=True, immutable_link_inputs=True,
                    admitted_object_sha256=snapshot["sha256"], linux_memfd_seals=snapshot["seals"]),
                    linked=linked)


def build_bundle(compiler, views_compiler, core_compiler, output, *,
                 router_source=None, symbol_suffix="", disjoint_compiler_dir=None):
    compiler, views_compiler, core_compiler = (Path(p).resolve() for p in
                                             (compiler, views_compiler, core_compiler))
    disjoint_directory = (compiler.parent.parent / "link-disjoint-compiler"
                          if disjoint_compiler_dir is None else Path(disjoint_compiler_dir)).resolve()
    disjoint_compiler = disjoint_directory / "compiler-rebuilt-2"
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert not symbol_suffix or re.fullmatch(r"_[A-Za-z0-9_]+", symbol_suffix)
    exported = EXPORT + symbol_suffix
    report = dict(schema="heptakernel.native-linux-vfs-dispatch-build.v1", status="FAIL",
                  exported=exported, production=router_source is None and not symbol_suffix,
                  router_control=router_source is not None, symbol_suffix=symbol_suffix,
                  external_buffers_must_be_disjoint=True, root_sizes=[224, 4192, 9024],
                  additional_arena_sizes=[vectors.ARENA_SIZE, positional_vectors.ARENA_SIZE,
                                          positional_vectors2.ARENA_SIZE],
                  iovec_root_sizes=[224, vectors.ARENA_SIZE, 9024],
                  preadv_root_sizes=[224, positional_vectors.ARENA_SIZE, 9024],
                  preadv2_root_sizes=[224, positional_vectors2.ARENA_SIZE, 9024],
                  iovec_exact_subview_in_larger_arena=True,
                  preadv_exact_subview_in_larger_arena=True,
                  positional_vector_offset_register="r10", positional_vector_r8_ignored=True,
                  positional_vector2_flags_register="r9-low32",
                  positional_vector2_current_offset=18446744073709551615,
                  positional_vector2_separate_bound_owner=True,
                  extended_arena_tail_preserved_by_original_routes=True,
                  supported_syscalls=[0, 1, 2, 3, 7, 8, 16, 17, 18, 19, 20, 32, 33, 72, 77, 257, 271, 292, 295, 296, 327, 328, 436],
                  poll_zero_timeout_only=True, poll_max_user_records=512,
                  poll_capacity_errno=-38, poll_linux_rlimit_enforced=False,
                  poll_added_runtime_objects=0,
                  ppoll_zero_timespec_only=True, ppoll_null_sigmask_only=True,
                  ppoll_null_sigmask_ignores_sigsetsize=True,
                  ppoll_max_user_records=512, ppoll_capacity_errno=-38,
                  ppoll_linux_rlimit_enforced=False, ppoll_added_runtime_objects=0,
                  ioctl_commands=[21531], other_ioctl_commands_errno=-95,
                  close_range_flags=[0, 4], close_range_unshare_errno=-95,
                  fcntl_commands=[0, 1, 2, 3, 4, 1027, 1030],
                  lseek_whence=[0, 1, 2, 3, 4], dense_file_seek_policy="all_bytes_below_size_are_data",
                  mutable_file_status_flags=["O_APPEND"],
                  result_bits=64, full_linux_acceptance="HOLD", native_guest_executions=0,
                  objects={}, object_paths=[])

    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    try:
        qualification = subviews.validate_compiler(compiler.parent)
        assert sha(compiler.read_bytes()) == subviews.load_lock()["compiler_sha256"]
        disjoint_qualification = disjoint.validate_compiler(disjoint_directory)
        assert sha(disjoint_compiler.read_bytes()) == disjoint.load_lock()["compiler_sha256"]
        core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core_compiler.read_bytes()) == core_lock["compiler_sha256"]
        paths = {SOURCE, Path(__file__).resolve(), *prelink_input_paths(),
                 *(path for path, _ in ADAPTERS.values()),
                 *vectors.source_paths(),
                 *positional_vectors.source_paths(),
                 *positional_vectors2.source_paths(),
                 *ROOT.glob("compatibility/*toolchain-lock.json")}
        bindings = {name: module.binding() for name, (module, _) in PROVIDERS.items()}
        for module, _ in PROVIDERS.values():
            paths.add(module.SOURCE)
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        tools = dict(core=core_compiler, views=views_compiler, subviews=compiler,
                     disjoint=disjoint_compiler, python=Path(sys.executable).resolve())
        for name in ("ld", "nm"):
            found = shutil.which(name)
            assert found, name
            tools[name] = Path(found).resolve()
        tool_ids = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tools.items()}
        report.update(source_inputs=frozen, tools=tool_ids, bootstrap_qualification=qualification,
                      disjoint_bootstrap_qualification=disjoint_qualification,
                      provider_bindings=bindings)
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        save()
        original_io = strict.build_bundle(views_compiler, core_compiler, output / "io-providers")
        assert original_io["production"] and original_io["production_provider_bodies_unchanged"]
        report["io_provider_build"] = original_io
        report["object_paths"] = list(original_io["object_paths"])
        expected = [original_io["objects"][name]["object_sha256"]
                    for name in ("router", "sequential", "positional")]
        for name, (module, symbol) in PROVIDERS.items():
            original = module.SOURCE.read_bytes()
            transformed = strict.provider_source(original, symbol)
            row = strict.compile_twice(views_compiler, output, name, transformed)
            row.update(original_source=str(module.SOURCE.relative_to(ROOT)),
                       original_source_sha256=sha(original), original_body_unchanged=True,
                       body_sha256=sha(original.split(b"\n", 1)[1]), exported=symbol)
            assert transformed.split(b"\n", 2)[2] == original.split(b"\n", 1)[1]
            report["objects"][name] = row
            report["object_paths"].append(row["path"])
            expected.append(row["object_sha256"])
            save()
        for name, (path, symbol) in ADAPTERS.items():
            original = path.read_bytes()
            row = strict.compile_twice(compiler, output, name, original)
            row.update(original_source=str(path.relative_to(ROOT)),
                       original_source_sha256=sha(original), original_body_unchanged=True,
                       body_sha256=sha(original), exported=symbol)
            report["objects"][name] = row
            report["object_paths"].append(row["path"])
            expected.append(row["object_sha256"])
            save()
        vector_objects = vectors.build_objects(disjoint_compiler, views_compiler, core_compiler,
                                               output / "iovec-providers")
        assert vector_objects["production"] and vector_objects["production_provider_bodies_unchanged"]
        assert vector_objects["required_imports"] == ["vfs_exec_io_syscalls"]
        assert len(vector_objects["object_paths"]) == len(vector_objects["object_sha256"]) == 4
        report["iovec_provider_build"] = vector_objects
        for name, row in vector_objects["objects"].items():
            report["objects"]["iovec_" + name] = row
        report["object_paths"].extend(vector_objects["object_paths"])
        expected.extend(vector_objects["object_sha256"])
        save()
        positional_objects = positional_vectors.build_objects(
            disjoint_compiler, views_compiler, core_compiler, output / "preadv-providers")
        assert positional_objects["production"] and positional_objects["production_provider_bodies_unchanged"]
        assert positional_objects["required_imports"] == ["vfs_exec_io_syscalls"]
        assert len(positional_objects["object_paths"]) == len(positional_objects["object_sha256"]) == 4
        # Reuse the unchanged owner and iovec definitions already in the bundle.
        # Compile them independently through the qualified positional builder,
        # then require byte identity before excluding the duplicate objects.
        reused = {}
        for name in ("owner", "iovec"):
            old, new = vector_objects["objects"][name], positional_objects["objects"][name]
            assert Path(old["path"]).read_bytes() == Path(new["path"]).read_bytes()
            assert old["object_sha256"] == new["object_sha256"]
            reused[name] = dict(linked_path=old["path"], independently_compiled_path=new["path"],
                                object_sha256=old["object_sha256"], exact_object_bytes_equal=True)
        report["preadv_provider_build"] = positional_objects
        report["preadv_reused_providers"] = reused
        report["preadv_added_object_paths"] = []
        report["preadv_added_object_sha256"] = []
        for name in ("adapter", "ram"):
            row = positional_objects["objects"][name]
            report["objects"]["preadv_" + name] = row
            report["object_paths"].append(row["path"])
            expected.append(row["object_sha256"])
            report["preadv_added_object_paths"].append(row["path"])
            report["preadv_added_object_sha256"].append(row["object_sha256"])
        save()
        positional2_objects = positional_vectors2.build_objects(
            disjoint_compiler, views_compiler, core_compiler, output / "preadv2-providers")
        assert positional2_objects["production"] and positional2_objects["production_provider_bodies_unchanged"]
        assert positional2_objects["owner_is_new_version"] and positional2_objects["original_owner_module_unchanged"]
        assert positional2_objects["required_imports"] == ["vfs_exec_io_syscalls"]
        assert len(positional2_objects["object_paths"]) == len(positional2_objects["object_sha256"]) == 4
        # The RWF adapter owns a new, separately named owner. It reuses only
        # the unchanged iovec and positional RAM exports; old routes retain
        # their original owner definition and canonical transaction contract.
        reused2 = {}
        for name, original_objects in (("iovec", vector_objects), ("ram", positional_objects)):
            old, new = original_objects["objects"][name], positional2_objects["objects"][name]
            assert Path(old["path"]).read_bytes() == Path(new["path"]).read_bytes()
            assert old["object_sha256"] == new["object_sha256"]
            reused2[name] = dict(linked_path=old["path"], independently_compiled_path=new["path"],
                                 object_sha256=old["object_sha256"], exact_object_bytes_equal=True)
        report["preadv2_provider_build"] = positional2_objects
        report["preadv2_reused_providers"] = reused2
        report["preadv2_added_object_paths"] = []
        report["preadv2_added_object_sha256"] = []
        for name in ("adapter", "owner"):
            row = positional2_objects["objects"][name]
            report["objects"]["preadv2_" + name] = row
            report["object_paths"].append(row["path"])
            expected.append(row["object_sha256"])
            report["preadv2_added_object_paths"].append(row["path"])
            report["preadv2_added_object_sha256"].append(row["object_sha256"])
        save()
        source = SOURCE.read_bytes() if router_source is None else bytes(router_source)
        if symbol_suffix:
            source = re.sub(rb"\b" + EXPORT.encode() + rb"\b", exported.encode(), source)
        row = strict.compile_twice(compiler, output, "unified-router", source)
        row["exported"] = exported
        report["objects"]["router"] = row
        report["object_paths"].append(row["path"])
        expected.append(row["object_sha256"])
        save()
        report.update(admit_and_link(core_compiler, output, [Path(p) for p in report["object_paths"]],
                                    exported, expected_object_sha256=expected))
        assert (report["prelink"]["objects"], report["prelink"]["records"],
                report["prelink"]["relocations"]) == (23, 53, 36)
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        assert tool_ids == {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tools.items()}
        assert subviews.validate_compiler(compiler.parent) == qualification
        assert disjoint.validate_compiler(disjoint_directory) == disjoint_qualification
        report.update(status="PASS", all_source_and_tool_inputs_reread=True,
                      production_provider_bodies_unchanged=True,
                      compiler_outputs_bound_to_sealed_link_inputs=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "views-compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path,
                        help="Separately qualified sibling-range compiler; defaults beside --compiler-dir")
    args = parser.parse_args()
    report = build_bundle(args.compiler_dir / "compiler-rebuilt-2",
                          args.views_compiler_dir / "compiler-rebuilt-2", args.core_compiler, args.output,
                          disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=report["status"], exported=report["exported"],
                          object_paths=report["object_paths"], linked=report["linked"]["path"],
                          native_objects=report["prelink"]["objects"], result_bits=64), sort_keys=True))


if __name__ == "__main__":
    main()
