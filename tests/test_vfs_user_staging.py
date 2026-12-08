#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native fixed-page staging with a separate, preserved 96-byte reply tail."""
from __future__ import annotations

import argparse
import ctypes as C
import difflib
import hashlib
import itertools
import json
import mmap
import os
from pathlib import Path
import resource
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_link_views as bootstrap
from build_hia_vfs_linked_io import compile_twice
from hia_link_scalar_support import elf, gate_call, load_gate
from hia_link_views_support import abi_records, bundle
from hia_object_snapshot import sealed_objects, verify_originals
from test_hia_link_scalar import observe_generic

SOURCE = ROOT / "src/x86_vfs_user_staging.hepta"
EXPORTS = ("native_vfs_user_stage_in", "native_vfs_user_stage_out")
SIZES = (0, 1, 4095, 4096, 4097, 4191, 4192, 4193, 8192)
sha = lambda data: hashlib.sha256(data).hexdigest()


def payload(length, seed):
    return bytes(((i * 97 + (i >> 4) * 31 + seed * 53) ^ (i >> 8)) & 255
                 for i in range(length))


def expected(direction, source, destination):
    shape = (4096, 4192) if direction == "in" else (4192, 4096)
    if (len(source), len(destination)) != shape:
        return 1, source, destination
    return 0, source, source[:4096] + destination[4096:]


def load(path):
    library = C.CDLL(str(path.resolve()))
    functions = {}
    for direction, name in zip(("in", "out"), EXPORTS):
        function = getattr(library, name)
        function.argtypes = [C.c_void_p, C.c_size_t] * 2
        function.restype = C.c_uint32
        function._keep = library
        functions[direction] = function
    return functions


def build(compiler, core, directory, source):
    directory.mkdir(parents=True, exist_ok=False)
    compiled = compile_twice(compiler, directory, "staging", source)
    original = Path(compiled["path"])
    records = abi_records(original)
    assert {r["name"] for r in records} == set(EXPORTS)
    assert all(r["parameters"] == [6, 7] and r["register_words"] == 4
               and r["result"] == 3 and r["contract"] == 1 for r in records)
    assert elf(original.read_bytes())["sections"][".rela.text"]["size"] == 0
    gate_source = ROOT / "src/hia_view_prelink.hepta"
    assert sha(gate_source.read_bytes()) == bootstrap.load_lock()["prelink_source_sha256"]
    gate_library, gate, gate_identity = load_gate(directory, gate_source, core)
    with sealed_objects([original], [compiled["object_sha256"]]) as frozen:
        packed = bundle(frozen["payloads"])
        (directory / "admitted-bundle.bin").write_bytes(packed)
        status, answer, scratch = gate_call(gate, packed)
        (directory / "gate-answer.bin").write_bytes(answer)
        (directory / "gate-scratch.bin").write_bytes(scratch)
        assert status == 0 and answer[:8] == b"HIALVO01"
        assert struct.unpack_from("<4Q", answer, 8) == (1, 2, 0, 0)
        assert answer[40:] == bytes(216)
        verify_originals([original], frozen["payloads"])
        linked = observe_generic(directory, frozen["paths"], EXPORTS[0],
                                 [C.c_void_p, C.c_size_t] * 2, C.c_uint32, [],
                                 pass_fds=frozen["descriptors"])
        assert [r["object_sha256"] for r in linked["bindings"]] == frozen["sha256"]
        verify_originals([original], frozen["payloads"])
        seals = frozen["seals"]
    shared = directory / (EXPORTS[0] + ".so")
    return dict(compiled=compiled, gate=gate_identity, gate_status=status,
                bundle_sha256=sha(packed), answer_sha256=sha(answer),
                scratch_sha256=sha(scratch), linked=linked, shared=str(shared),
                immutable_admitted_link_inputs=True, linux_memfd_seals=seals,
                external_buffers_must_be_live_and_disjoint=True)


def invoke(function, source, destination):
    guard = b"\xd9" * 32
    buffers = [C.create_string_buffer(guard + data + guard, len(data) + 64)
               for data in (source, destination)]
    status = function(C.addressof(buffers[0]) + 32, len(source),
                      C.addressof(buffers[1]) + 32, len(destination))
    for buffer in buffers:
        assert buffer.raw[:32] == buffer.raw[-32:] == guard
    return status, buffers[0].raw[32:-32], buffers[1].raw[32:-32]


def cases():
    for direction in ("in", "out"):
        for source_size, destination_size in itertools.product(SIZES, repeat=2):
            yield direction, "shape", payload(source_size, 1), payload(destination_size, 2)
        for seed in range(16):
            source_size, destination_size = (4096, 4192) if direction == "in" else (4192, 4096)
            yield direction, "contents", payload(source_size, seed + 3), payload(destination_size, seed + 31)


class Guarded:
    """Logical view flush to an actual leading or trailing PROT_NONE page."""
    def __init__(self, data, *, readonly, at_end):
        self.length = len(data)
        self.accessible = max(mmap.PAGESIZE, ((self.length + mmap.PAGESIZE - 1) // mmap.PAGESIZE) * mmap.PAGESIZE)
        self.total = self.accessible + 2 * mmap.PAGESIZE
        self.mapping = mmap.mmap(-1, self.total)
        self.base = C.addressof(C.c_ubyte.from_buffer(self.mapping))
        self.offset = self.accessible - self.length if at_end else 0
        self.address = self.base + mmap.PAGESIZE + self.offset
        self.initial = bytearray(b"\xa7" * self.accessible)
        self.initial[self.offset:self.offset + self.length] = data
        self.mapping[mmap.PAGESIZE:mmap.PAGESIZE + self.accessible] = self.initial
        self.libc = C.CDLL(None, use_errno=True)
        self.libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.libc.mprotect.restype = C.c_int
        assert self.libc.mprotect(self.base, mmap.PAGESIZE, 0) == 0
        assert self.libc.mprotect(self.base + mmap.PAGESIZE + self.accessible, mmap.PAGESIZE, 0) == 0
        if readonly:
            assert self.libc.mprotect(self.base + mmap.PAGESIZE, self.accessible, mmap.PROT_READ) == 0

    def check(self, after):
        assert len(after) == self.length
        whole = bytearray(self.initial)
        whole[self.offset:self.offset + self.length] = after
        assert self.mapping[mmap.PAGESIZE:mmap.PAGESIZE + self.accessible] == whole

    def close(self):
        assert self.libc.mprotect(self.base, self.total, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        self.mapping.close()


def tail_access_probes(functions):
    """Deliberately restricted host spans prove the unused tail is not touched.

    These permission probes do not establish a general invalid-view contract.
    A successful external caller must still provide both complete live spans.
    """
    page = mmap.PAGESIZE
    assert page == 4096
    system = C.CDLL(None, use_errno=True)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    records = []
    for direction in ("in", "out"):
        arena = mmap.mmap(-1, page * 4)
        base = C.addressof(C.c_ubyte.from_buffer(arena))
        original = payload(page * 2, 91)
        arena[page:page * 3] = original
        user_bytes = payload(page, 29)
        user = Guarded(user_bytes, readonly=direction == "in", at_end=True)
        try:
            assert system.mprotect(base, page, 0) == 0
            assert system.mprotect(base + page * 3, page, 0) == 0
            if direction == "in":
                assert system.mprotect(base + page * 2, page, mmap.PROT_READ) == 0
                status = functions[direction](user.address, 4096, base + page, 4192)
                assert status == 0
                assert arena[page:page * 3] == user_bytes + original[page:]
                user.check(user_bytes)
                records.append(dict(direction=direction, status=status,
                                    reply_tail_and_padding_readonly_unchanged=True,
                                    copied_prefix_sha256=sha(user_bytes)))
            else:
                assert system.mprotect(base + page, page, mmap.PROT_READ) == 0
                assert system.mprotect(base + page * 2, page, 0) == 0
                status = functions[direction](base + page, 4192, user.address, 4096)
                assert status == 0 and arena[page:page * 2] == original[:page]
                user.check(original[:page])
                records.append(dict(direction=direction, status=status,
                                    declared_reply_tail_inaccessible=True,
                                    no_reply_tail_access=True,
                                    copied_prefix_sha256=sha(original[:page])))
        finally:
            user.close()
            assert system.mprotect(base, page * 4, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            arena.close()
    return dict(calls=len(records), observations=records,
                intentionally_restricted_host_spans=True,
                general_invalid_view_support=False)


def protected(functions):
    calls = 0
    digest = hashlib.sha256()
    for at_end in (False, True):
        for direction, group, source, destination in cases():
            answer = expected(direction, source, destination)
            a = Guarded(source, readonly=True, at_end=at_end)
            b = Guarded(destination, readonly=answer[0] != 0, at_end=at_end)
            try:
                actual = functions[direction](a.address, a.length, b.address, b.length)
                assert actual == answer[0], (direction, group, at_end)
                a.check(answer[1]); b.check(answer[2])
                digest.update(struct.pack("<Q", actual) + answer[1] + answer[2])
                calls += 1
            finally:
                a.close(); b.close()
    inaccessible = mmap.mmap(-1, mmap.PAGESIZE)
    address = C.addressof(C.c_ubyte.from_buffer(inaccessible))
    system = C.CDLL(None)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    assert system.mprotect(address, mmap.PAGESIZE, 0) == 0
    preflight = 0
    try:
        for direction in ("in", "out"):
            valid = (4096, 4192) if direction == "in" else (4192, 4096)
            for sizes in itertools.product(SIZES + ((1 << 64) - 1,), repeat=2):
                if sizes == valid:
                    continue
                assert functions[direction](address, sizes[0], address, sizes[1]) == 1
                preflight += 1
    finally:
        assert system.mprotect(address, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        inaccessible.close()
    return dict(calls=calls, inaccessible_shape_refusals=preflight,
                tail_access_probes=tail_access_probes(functions),
                exact_start_and_end_PROT_NONE=True, source_always_readonly=True,
                refused_destination_readonly=True, complete_accessible_canaries=True,
                observations_sha256=digest.hexdigest())


def protected_child(functions, output):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    pid = os.fork()
    if pid == 0:
        try:
            result = protected(functions)
            (output / "protected.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        except BaseException:
            import traceback
            (output / "protected-error.txt").write_text(traceback.format_exc())
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("protected child", status)
    return json.loads((output / "protected.json").read_text())


def controls(source):
    text = source.decode()
    anchor = '  copy_size:usize = const() {"value":4096}\n'
    assert text.count(anchor) == 1
    yield "omit-last-byte", text.replace(anchor, anchor.replace("4096", "4095")).encode(), "in", 4096, 4192
    shifted = text.replace(anchor, '  source_offset:usize = const() {"value":1}\n' + anchor.replace("4096", "4095"))
    shifted = shifted.replace("copy_zero,copy_zero,copy_size)", "copy_zero,source_offset,copy_size)")
    yield "shift-source", shifted.encode(), "out", 4192, 4096
    marker = '  done:u32 = call(in_source,in_destination) {"function":"stage_copy_page"}\n'
    assert text.count(marker) == 1
    corrupted = text.replace(marker, marker + '  tail:usize = const() {"value":4096}\n  byte:u8 = const() {"value":0}\n  _ = buffer.store(in_destination,tail,byte)\n')
    yield "corrupt-reply-tail", corrupted.encode(), "in", 4096, 4192
    bypass = text.replace("  branch exact copy(source,destination) invalid()", "  branch source_exact copy(source,destination) invalid()", 1)
    yield "bypass-destination-shape", bypass.encode(), "in", 4096, 4097


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler_dir.resolve() / "compiler-rebuilt-2"
    core = args.core_compiler.resolve()
    report = dict(schema="heptakernel.native-vfs-user-staging.v1", status="FAIL",
                  full_linux_acceptance="HOLD", native_guest_executions=0,
                  arbitrary_user_copy_qualified=False, controls=[])
    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    save()
    try:
        report["compiler_qualification"] = bootstrap.validate_compiler(compiler.parent)
        core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_text())
        assert sha(core.read_bytes()) == core_lock["compiler_sha256"]
        paths = {SOURCE, Path(__file__).resolve(), ROOT / "src/hia_view_prelink.hepta",
                 ROOT / "compatibility/hia-toolchain-lock.json", ROOT / "compatibility/hia-link-views-toolchain-lock.json"}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        report["inputs"] = frozen
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        tool_paths = dict(core=core, views=compiler, python=Path(sys.executable).resolve())
        for name in ("ld", "nm"):
            tool_paths[name] = Path(shutil.which(name)).resolve()
        identities = {name: dict(path=str(p), sha256=sha(p.read_bytes())) for name, p in tool_paths.items()}
        report["tools"] = identities
        source = SOURCE.read_bytes()
        report["build"] = build(compiler, core, output / "normal", source)
        functions = load(Path(report["build"]["shared"]))
        observations = []
        for direction, group, a, b in cases():
            answer = expected(direction, a, b)
            actual = invoke(functions[direction], a, b)
            assert actual == answer, (direction, group, len(a), len(b))
            observations.append(dict(direction=direction, group=group, source_bytes=len(a),
                                     destination_bytes=len(b), status=actual[0],
                                     source_sha256=sha(actual[1]), destination_sha256=sha(actual[2])))
        (output / "observations.json").write_text(json.dumps(observations, sort_keys=True, indent=2) + "\n")
        report["complete_buffer_cases"] = len(observations)
        report["observations_sha256"] = sha((output / "observations.json").read_bytes())
        report["protected"] = protected_child(functions, output)
        for name, wrong_source, direction, na, nb in controls(source):
            identity = build(compiler, core, output / name, wrong_source)
            (output / name / "source.diff").write_text("".join(difflib.unified_diff(source.decode().splitlines(True), wrong_source.decode().splitlines(True), fromfile="production", tofile=name)))
            wrong = load(Path(identity["shared"]))
            a, b = payload(na, 3), payload(nb, 31)
            actual = invoke(wrong[direction], a, b)
            wanted = expected(direction, a, b)
            if name == "omit-last-byte":
                exact_wrong = (0, a, a[:4095] + b[4095:])
            elif name == "shift-source":
                exact_wrong = (0, a, a[1:4096] + b[4095:])
            elif name == "corrupt-reply-tail":
                exact_wrong = (0, a, a[:4096] + b"\0" + b[4097:])
            else:
                exact_wrong = (0, a, a[:4096] + b[4096:])
            assert actual == exact_wrong and actual != wanted, name
            report["controls"].append(dict(name=name, build=identity, status="DETECTED",
                                            native_returned_normally=True, exact_wrong_bytes_checked=True,
                                            actual_status=actual[0], expected_status=wanted[0],
                                            actual_destination_sha256=sha(actual[2]),
                                            expected_destination_sha256=sha(wanted[2])))
        for relative, digest in frozen.items():
            assert sha((ROOT / relative).read_bytes()) == digest, relative
        for name, path in tool_paths.items():
            assert sha(path.read_bytes()) == identities[name]["sha256"], name
        report["all_sources_and_tools_reread"] = True
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        save()
        raise
    save()
    print(json.dumps({"status": report["status"], "complete_buffer_cases": report["complete_buffer_cases"],
                      "protected": report["protected"], "controls": len(report["controls"]),
                      "report": str(output / "report.json")}, sort_keys=True))


if __name__ == "__main__":
    main()
