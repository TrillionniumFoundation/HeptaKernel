# SPDX-License-Identifier: GPL-2.0-only
"""Native disk-init admission using the same sealed providers and gate outputs."""
import ctypes as C
from functools import partial
from hashlib import sha256
from struct import unpack_from

from disk_init_boot_observe import digest, require
import build_hia_linux_vfs_dispatch as dispatch
import disk_init_gate_link as gate_link


def prepare(directory, compiler):
    return partial(admit_and_link, gate_link.prepare(directory, compiler))


def admit_and_link(linker, core_compiler, output, objects, exported=dispatch.EXPORT, *, expected_object_sha256):
    count = len(objects)
    require(1 <= count <= 32, "disk-init admission object count")
    capacity = 24 if count <= 24 else 32
    call = dispatch.gate_call if capacity == 24 else dispatch.prelink32.gate_call
    with dispatch.sealed_objects(objects, expected_object_sha256) as snapshot:
        library, gate, receipt = gate_link.load_profile(linker, output, core_compiler, capacity)
        payload = dispatch.bundle(snapshot["payloads"])
        (output / "bundle.bin").write_bytes(payload)
        code, answer, workspace = call(gate, payload)
        (output / "gate-output.bin").write_bytes(answer)
        (output / "gate-workspace.bin").write_bytes(workspace)
        records = [row for path in snapshot["paths"] for row in dispatch.abi_records(path)]
        relocations = sum(dispatch.elf(raw)["sections"][".rela.text"]["size"] // 24
                          for raw in snapshot["payloads"])
        require(code == 0 and answer[:8] == b"HIALVO01" and
                unpack_from("<3Q", answer, 8) == (count, len(records), relocations), "admission header")
        order = list(unpack_from("<" + "Q"*count, answer, 32))
        require(sorted(order) == list(range(count)) and receipt["object_capacity"] == capacity
                and len(answer) == receipt["output_bytes"] == (256 if capacity == 24 else 320)
                and len(workspace) == receipt["workspace_bytes"] == 65536
                and not any(answer[32+8*count:]) and
                all(row["contract"] == 1 and row["register_words"] <= 6 for row in records),
                "admission geometry, order or ABI")
        dispatch.verify_originals(objects, snapshot["payloads"])
        target = output / "linked"
        target.mkdir()
        linked = dispatch.observe_generic(target, snapshot["paths"], exported,
                                          [C.c_void_p, C.c_size_t]*3, C.c_uint64, [],
                                          pass_fds=snapshot["descriptors"])
        require([r["object_sha256"] for r in linked["bindings"]] == snapshot["sha256"],
                "admitted and linked objects differ")
        dispatch.verify_originals(objects, snapshot["payloads"])
        linked.update(path=str(target / (exported + ".so")), ctypes_result_bits=64,
                      admitted_objects_match_linked_objects=True)
        return dict(prelink=dict(code=code, objects=count, records=len(records),
                    relocations=relocations, order=order, native_gate=receipt,
                    profile=receipt["profile"], object_capacity=capacity,
                    output_bytes=len(answer), selected_by_object_count=True,
                    input_sha256=sha256(payload).hexdigest(), output_sha256=sha256(answer).hexdigest(),
                    workspace_sha256=sha256(workspace).hexdigest(), complete_readonly_input_unchanged=True,
                    immutable_link_inputs=True, admitted_object_sha256=snapshot["sha256"],
                    linux_memfd_seals=snapshot["seals"]), linked=linked)


def metadata(directory):
    executable = directory / gate_link.NAME
    require(not executable.is_symlink() and digest(executable) == gate_link.EXECUTABLE and
            digest(gate_link.SOURCE) == gate_link.SOURCE_SHA, "gate linker inputs")
    gates = {}
    for path in sorted(directory.rglob("gate.o")):
        folder = path.parent
        body = path.read_bytes()
        require((folder / "gate.stdout").read_bytes() == body and not (folder / "gate.stderr").read_bytes(),
                "gate compiler evidence")
        info = gate_link.verify_pair((folder / "gate.hepta").read_bytes(), body, (folder / "gate.so").read_bytes())
        for key in ("bundle", "gate-output", "gate-workspace"):
            info[key + "_sha256"] = digest(folder / (key + ".bin"))
        gates[folder.relative_to(directory).as_posix()] = info
    require(gates and {p.parent for p in directory.rglob("gate.so")} == {directory / name for name in gates},
            "gate linker inventory")
    return dict(source_sha256=gate_link.SOURCE_SHA, compiler_sha256=gate_link.COMPILER,
                executable_sha256=gate_link.EXECUTABLE, core_sha256=gate_link.CORE, gates=gates)


def verify(directory, report):
    active = "gate_link" in report
    require((directory / gate_link.NAME).is_file() == active, "gate linker inventory")
    if active:
        require("kernel_link" in report and metadata(directory) == report["gate_link"], "gate linker evidence")
