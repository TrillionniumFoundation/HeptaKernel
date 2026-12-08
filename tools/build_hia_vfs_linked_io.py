#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, admit and bind the three native borrowed-view I/O objects."""
from __future__ import annotations
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from hia_link_scalar_support import elf, gate_call, load_gate
from hia_link_views_support import abi_records, bundle
from test_hia_link_scalar import observe_generic
import bootstrap_hia_link_views as bootstrap
import vfs_exec_io_syscall_support as sequential
import vfs_exec_pio_syscall_support as positional

SOURCE = ROOT / "src/x86_vfs_linked_io_dispatch.hepta"
EXPORT = "native_vfs_linked_io_dispatch"
PROFILE = b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
PROVIDERS = {"sequential": (sequential.SOURCE, "vfs_exec_io_syscalls"),
             "positional": (positional.SOURCE, "vfs_exec_pio_syscalls")}
sha = lambda data: hashlib.sha256(data).hexdigest()


def provider_source(source: bytes, symbol: str, suffix: str = "") -> bytes:
    """Only the profile/export declaration changes for a production provider."""
    header, body = source.split(b"\n", 1)
    assert header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf"
    assert body.startswith(("fn " + symbol + "(").encode())
    public = symbol + suffix
    wrapper = b""
    if suffix:
        # A native wrapper lets guest control objects coexist with production.
        wrapper = (f"fn {public}(request:readbuf,user:mutbuf,state:mutbuf) -> (u32) effects(read,write,trap) entry(start)\n"
                   "block start(request:readbuf,user:mutbuf,state:mutbuf)\n"
                   f'  result:u32 = call(request,user,state) {{"function":"{symbol}"}}\n'
                   "  ret(result)\nend\n").encode()
    result = PROFILE + ("exports(" + public + ")\n").encode() + wrapper + body
    assert result.endswith(body)
    if not suffix: assert result.split(b"\n", 2)[2] == body
    return result


def compile_twice(compiler: Path, output: Path, name: str, source: bytes) -> dict:
    """Retain both real native outputs; Python emits no subject machine code."""
    (output / (name + ".hepta")).write_bytes(source)
    runs = []
    for index in range(2):
        result = subprocess.run([str(compiler)], input=source, env={"PATH": ""},
                                capture_output=True, timeout=60)
        (output / (name + f".compile-{index}.stdout")).write_bytes(result.stdout)
        (output / (name + f".compile-{index}.stderr")).write_bytes(result.stderr)
        assert result.returncode == 0 and result.stdout[:4] == b"\x7fELF", (name, result.returncode, result.stderr)
        runs.append(result.stdout)
    assert runs[0] == runs[1], name
    path = output / (name + ".o"); path.write_bytes(runs[0])
    parsed = elf(runs[0]); text = parsed["sections"][".text"]["data"]
    return dict(path=str(path), source_sha256=sha(source), object_sha256=sha(runs[0]),
                text_sha256=sha(text), text_bytes=len(text), compiler_sha256=sha(compiler.read_bytes()),
                empty_PATH_identical_compiles=2, abi=abi_records(path))


def admit_and_link(core_compiler: Path, output: Path, objects: list[Path], exported: str = EXPORT,
                   *, expected_object_sha256: list[str] | None = None) -> dict:
    """Admit and link one frozen object set; detect changed file inputs.

    Private read-only snapshots isolate ordinary workspace changes. These
    comparisons are not an atomic guarantee against a hostile same-UID writer.
    """
    objects = [Path(path).resolve() for path in objects]
    frozen = tuple(path.read_bytes() for path in objects)
    digests = [sha(raw) for raw in frozen]
    if expected_object_sha256 is not None and digests != expected_object_sha256:
        raise ValueError("native admission objects differ from compiler receipts")
    snapshot_dir = output / "admitted-objects"; snapshot_dir.mkdir()
    snapshots = []
    for index, (path, raw) in enumerate(zip(objects, frozen)):
        snapshot = snapshot_dir / (str(index) + "-" + path.name)
        with snapshot.open("xb") as stream: stream.write(raw)
        snapshot.chmod(0o444)
        snapshots.append(snapshot)
    raw = bundle(list(frozen))
    bundle_path = output / "bundle.bin"; bundle_path.write_bytes(raw)

    def verify_inputs(stage: str):
        for original_path, snapshot, expected in zip(objects, snapshots, frozen):
            if original_path.read_bytes() != expected:
                raise ValueError("native admission original changed at " + stage + ": " + str(original_path))
            if snapshot.read_bytes() != expected:
                raise ValueError("native admission snapshot changed at " + stage + ": " + str(snapshot))
        if bundle_path.read_bytes() != raw:
            raise ValueError("native admission bundle changed at " + stage)

    verify_inputs("before-gate")
    gate_source = ROOT / "src/hia_view_prelink.hepta"
    assert sha(gate_source.read_bytes()) == bootstrap.load_lock()["prelink_source_sha256"]
    library, gate, gate_receipt = load_gate(output, gate_source, core_compiler)
    code, answer, workspace = gate_call(gate, raw)
    (output / "gate-output.bin").write_bytes(answer); (output / "gate-workspace.bin").write_bytes(workspace)
    gate_result = dict(code=code, input_sha256=sha(raw), output_sha256=sha(answer),
                       workspace_sha256=sha(workspace), native_gate=gate_receipt,
                       complete_readonly_input_unchanged=True, bundle_path=str(bundle_path),
                       input_objects=[dict(original_path=str(path), admitted_path=str(snapshot),
                                           object_sha256=digest)
                                      for path, snapshot, digest in zip(objects, snapshots, digests)])
    assert code == 0, gate_result
    verify_inputs("after-gate")
    records = [record for path in snapshots for record in abi_records(path)]
    relocation_count = sum(elf(raw_object)["sections"][".rela.text"]["size"] // 24 for raw_object in frozen)
    assert answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<3Q", answer, 8) == (len(objects), len(records), relocation_count)
    order = list(struct.unpack_from("<" + "Q" * len(objects), answer, 32))
    assert sorted(order) == list(range(len(objects)))
    assert answer[32 + len(objects) * 8:] == bytes(224 - len(objects) * 8)
    assert all(record["contract"] == 1 and record["register_words"] <= 6 for record in records)
    gate_result.update(objects=len(objects), records=len(records), relocations=relocation_count, order=order)
    linked_dir = output / "linked"; linked_dir.mkdir()
    verify_inputs("before-link")
    linked = observe_generic(linked_dir, snapshots, exported, [C.c_void_p, C.c_size_t] * 3, C.c_uint32, [])
    verify_inputs("after-link")
    if [row["object_sha256"] for row in linked["bindings"]] != digests:
        raise ValueError("native linked-text observer objects differ from admitted objects")
    gate_result.update(all_admitted_inputs_reread=True, linked_observer_object_hashes_equal=True,
                       read_only_snapshot_paths=[str(path) for path in snapshots])
    linked["path"] = str(linked_dir / (exported + ".so"))
    return dict(prelink=gate_result, linked=linked)

def build_bundle(compiler: Path, core_compiler: Path, output: Path, *, router_source: bytes | None = None,
                 sequential_source: bytes | None = None, positional_source: bytes | None = None,
                 symbol_suffix: str = "") -> dict:
    """Build three objects; overrides/suffixes are explicitly recorded controls.

    Production changes only provider profile headers and export declarations.
    The fresh output directory preserves failures instead of relabeling them.
    """
    compiler = Path(compiler).resolve(); core_compiler = Path(core_compiler).resolve()
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    assert not symbol_suffix or re.fullmatch(r"_[A-Za-z0-9_]+", symbol_suffix)
    exported = EXPORT + symbol_suffix
    report = dict(schema="heptakernel.native-vfs-linked-io-build.v1", status="FAIL",
                  exported=exported, object_paths=[], objects={}, full_linux_acceptance="HOLD",
                  native_guest_executions=0, external_buffers_must_be_disjoint=True)
    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    try:
        qualification = bootstrap.validate_compiler(compiler.parent)
        views_lock = bootstrap.load_lock()
        assert sha(compiler.read_bytes()) == views_lock["compiler_sha256"]
        assert compiler.stat().st_size == views_lock["compiler_bytes"]
        lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core_compiler.read_bytes()) == lock["compiler_sha256"]
        router = SOURCE.read_bytes() if router_source is None else bytes(router_source)
        if symbol_suffix:
            for symbol in (EXPORT, *(row[1] for row in PROVIDERS.values())):
                router = re.sub(rb"\b" + symbol.encode() + rb"\b", (symbol + symbol_suffix).encode(), router)
        sources = {"router": router}
        overrides = {"sequential": sequential_source, "positional": positional_source}
        source_bindings = {"sequential": sequential.binding(), "positional": positional.binding()}
        paths = {SOURCE, Path(__file__).resolve(), ROOT / "src/hia_view_prelink.hepta",
                 ROOT / "compatibility/hia-toolchain-lock.json", ROOT / "compatibility/hia-link-views-toolchain-lock.json"}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file(): paths.add(path)
        for name, (path, symbol) in PROVIDERS.items():
            paths.add(path)
            selected = path.read_bytes() if overrides[name] is None else bytes(overrides[name])
            sources[name] = provider_source(selected, symbol, symbol_suffix)
        frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        tools = dict(core=core_compiler, views=compiler, python=Path(sys.executable).resolve())
        for name in ("ld", "nm"):
            found = shutil.which(name); assert found, name
            tools[name] = Path(found).resolve()
        tool_ids = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tools.items()}
        controls = dict(router=router_source is not None, sequential=sequential_source is not None,
                        positional=positional_source is not None, symbol_suffix=symbol_suffix)
        report.update(source_inputs=frozen, tools=tool_ids, bootstrap_qualification=qualification,
                      provider_bindings=source_bindings, controls=controls,
                      production=not any(controls.values()),
                      production_provider_bodies_unchanged=all(value is None for value in overrides.values()))
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT); target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        save()
        for name, source in sources.items():
            row = compile_twice(compiler, output, name, source)
            if name in PROVIDERS:
                path, symbol = PROVIDERS[name]
                original = path.read_bytes(); selected = original if overrides[name] is None else bytes(overrides[name])
                row.update(original_source=str(path.relative_to(ROOT)), original_source_sha256=sha(original),
                           selected_source_sha256=sha(selected), body_sha256=sha(selected.split(b"\n", 1)[1]),
                           original_body_unchanged=selected == original, exported=symbol + symbol_suffix,
                           control_alias_wrapper=bool(symbol_suffix))
            else: row["exported"] = exported
            report["objects"][name] = row; report["object_paths"].append(row["path"]); save()
        objects = [Path(path) for path in report["object_paths"]]
        compiled_hashes = [report["objects"][name]["object_sha256"] for name in ("router", "sequential", "positional")]
        report.update(admit_and_link(core_compiler, output, objects, exported,
                                     expected_object_sha256=compiled_hashes))
        assert [sha(path.read_bytes()) for path in objects] == compiled_hashes
        assert report["prelink"]["objects"] == 3 and report["prelink"]["records"] == 5
        assert report["prelink"]["relocations"] == 2
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        assert tool_ids == {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in tools.items()}
        assert bootstrap.validate_compiler(compiler.parent) == qualification
        report.update(status="PASS", all_source_and_tool_inputs_reread=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally: save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--router-source", type=Path)
    parser.add_argument("--symbol-suffix", default="")
    args = parser.parse_args()
    result = build_bundle(args.compiler_dir / "compiler-rebuilt-2", args.core_compiler, args.output,
                          router_source=args.router_source.read_bytes() if args.router_source else None,
                          symbol_suffix=args.symbol_suffix)
    print(json.dumps(dict(status=result["status"], object_paths=result["object_paths"],
                          prelink=result["prelink"], linked_path=result["linked"]["path"]), sort_keys=True))


if __name__ == "__main__":
    main()
