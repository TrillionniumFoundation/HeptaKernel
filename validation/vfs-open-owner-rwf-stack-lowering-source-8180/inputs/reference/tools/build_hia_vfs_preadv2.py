#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build native v2 iovec composition with a separately versioned RWF owner and unchanged RAM/iovec providers."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_linked_io as strict
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import vfs_exec_io_syscall_support as sequential

SOURCE = ROOT / "src/x86_vfs_preadv2_syscalls.hepta"
EXPORT = "native_vfs_preadv2_syscalls"
ARENA_SIZE = 33288
ROOT_SIZES = (224, ARENA_SIZE, 9024)
LAYOUT = {
    "user": (0, 4096),
    "existing_reply": (4096, 96),
    "transaction": (4192, 8408),
    "owner_request": (4192, 48),
    "owner_plan": (4240, 4232),
    "ram_work": (4336, 4120),
    "owner_binding": (8456, 16),
    "ram_reply": (8472, 4128),
    "iovec_plan": (12600, 8256),
    "phase_request": (20856, 4208),
    "ram_request": (25064, 4128),
    "flat_payload": (25096, 4096),
    "preview": (29192, 4096),
}
PROVIDERS = {
    "owner": (ROOT / "src/vfs_open_owner_rwf.hepta", "open_owner_rwf"),
    "iovec": (ROOT / "src/vfs_iovec.hepta", "iovec_io"),
    "ram": (ROOT / "src/vfs_ram_file_pwrite.hepta", "ram_file"),
}
PROVIDER_SHA256 = {
    "owner": "916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d",
    "iovec": "d3c927d01c4c7f5ec4467d91e5342c8caa5b2b5d52588ef8a7cebbc3f0d30487",
    "ram": "679df623a78a213913a4d248fe994cc83daa2961ff2db42862224343dfda2f7b",
}
PROVIDER_EXPORTS = {"owner": "open_owner_rwf", "iovec": "iovec_io", "ram": "ram_file_positional"}
sha = strict.sha


def source_paths():
    """Paths needed before compiling, including the separately locked profile."""
    paths = {SOURCE, Path(__file__).resolve(), ROOT / "src/vfs_open_owner.hepta",
             ROOT / "docs/patches/native-vfs-preadv2-owner.patch", *disjoint.input_paths(), *[row[0] for row in PROVIDERS.values()],
             sequential.SOURCE, ROOT / "tools/build_hia_vfs_linked_io.py",
             ROOT / "tools/hia_link_disjoint_overlay.py",
             ROOT / "tools/bootstrap_hia_link_disjoint.py",
             ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json",
             ROOT / "src/hia_view_prelink.hepta",
             *ROOT.glob("compatibility/*toolchain-lock.json"),
             *[p for p in (ROOT / "tests/linux_reference/preadv2_locked").rglob("*") if p.is_file()],
             *[p for p in (ROOT / "tests/linux_reference/preadv_locked").rglob("*") if p.is_file()]}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def provider_binding():
    bindings = {}
    for name, (path, symbol) in PROVIDERS.items():
        source = path.read_bytes()
        assert sha(source) == PROVIDER_SHA256[name], (name, sha(source))
        suffix = PROVIDER_EXPORTS[name][len(symbol):]
        transformed = strict.provider_source(source, symbol, suffix)
        body = source.split(b"\n", 1)[1]
        assert transformed.endswith(body)
        bindings[name] = dict(versioned_owner=(name == "owner"),
                              original_legacy_owner_unchanged=(name != "owner"),
                              source=str(path.relative_to(ROOT)),
                              source_sha256=sha(source), body_sha256=sha(body),
                              export=PROVIDER_EXPORTS[name], original_body_unchanged=True,
                              wrapper_added=bool(suffix), wrapper_calls_original_symbol=symbol)
    legacy = (ROOT / "src/vfs_open_owner.hepta").read_bytes()
    assert sha(legacy) == "b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8"
    import difflib
    patch = "".join(difflib.unified_diff(legacy.decode().splitlines(True),
        PROVIDERS["owner"][0].read_text().splitlines(True),
        fromfile="src/vfs_open_owner.hepta", tofile="src/vfs_open_owner_rwf.hepta")).encode()
    assert patch == (ROOT / "docs/patches/native-vfs-preadv2-owner.patch").read_bytes()
    bindings["owner"].update(legacy_source="src/vfs_open_owner.hepta", legacy_source_sha256=sha(legacy),
        modification_patch="docs/patches/native-vfs-preadv2-owner.patch", modification_patch_sha256=sha(patch),
        unchanged_legacy_owner_claimed=False)
    return bindings


def build_objects(disjoint_compiler, views_compiler, core_compiler, output, *,
                  adapter_source=None, provider_sources=None, symbol_suffix=""):
    """Compile four objects; the existing sequential provider remains an import.

    The common dispatcher links these with its original vfs_exec_io_syscalls.
    Production providers change only the profile/export declaration. Optional
    source overrides and suffixes are recorded as independently compiled controls.
    """
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    disjoint_compiler, views_compiler, core_compiler = (
        Path(path).resolve() for path in (disjoint_compiler, views_compiler, core_compiler))
    provider_sources = {} if provider_sources is None else dict(provider_sources)
    assert set(provider_sources) <= set(PROVIDERS)
    assert not symbol_suffix or re.fullmatch(r"_[A-Za-z0-9_]+", symbol_suffix)
    production = adapter_source is None and not provider_sources and not symbol_suffix
    report = dict(schema="heptakernel.native-vfs-preadv2-objects.v1", status="FAIL",
                  production=production, exported=EXPORT + symbol_suffix,
                  root_sizes=list(ROOT_SIZES), layout={k: list(v) for k, v in LAYOUT.items()},
                  supported_syscalls=[327, 328], positional_offset_register="r10",
                  pos_h_r8_ignored=True, rw_flags_register="r9-low32", current_offset=18446744073709551615,
                  explicit_offset_canonical_fd_ofd_unchanged=True, stable_user_base=0x600000,
                  stable_user_window=4096, external_buffers_must_be_disjoint=True,
                  original_request_read_only=True, canonical_pin_bytes_read_only=True,
                  supported_ram_flags=[1,2,4,16,32,256], unsupported_ram_flags=[8,64,128],
                  owner_is_new_version=True, owner_per_call_flags_bound=True,
                  original_owner_module_unchanged=True, original_ofd_flags_never_stored=True,
                  required_imports=["vfs_exec_io_syscalls"], object_paths=[],
                  object_sha256=[], objects={}, full_linux_acceptance="HOLD",
                  machine_code_emitted_by_native_hia=True, native_guest_executions=0,
                  controls=dict(adapter=adapter_source is not None,
                                providers=sorted(provider_sources), suffix=symbol_suffix))

    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    try:
        qualification = disjoint.validate_compiler(disjoint_compiler.parent)
        assert sha(disjoint_compiler.read_bytes()) == disjoint.load_lock()["compiler_sha256"]
        views_qualification = views.validate_compiler(views_compiler.parent)
        assert sha(views_compiler.read_bytes()) == views.load_lock()["compiler_sha256"]
        core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core_compiler.read_bytes()) == core_lock["compiler_sha256"]
        bindings = provider_binding()
        sequential_binding = sequential.binding()
        paths = source_paths()
        frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        tools = dict(disjoint=disjoint_compiler, views=views_compiler,
                     core=core_compiler, python=Path(sys.executable).resolve())
        for name in ("ld", "nm"):
            found = shutil.which(name)
            assert found, name
            tools[name] = Path(found).resolve()
        report.update(source_inputs=frozen, provider_bindings=bindings,
                      sequential_guard_binding=sequential_binding,
                      bootstrap_qualification=qualification,
                      views_bootstrap_qualification=views_qualification,
                      tools={name: dict(path=str(path), sha256=sha(path.read_bytes()))
                             for name, path in tools.items()})
        save()

        adapter = SOURCE.read_bytes() if adapter_source is None else bytes(adapter_source)
        if symbol_suffix:
            for symbol in (EXPORT, *PROVIDER_EXPORTS.values()):
                adapter = re.sub(rb"\b" + symbol.encode() + rb"\b",
                                 (symbol + symbol_suffix).encode(), adapter)
        row = strict.compile_twice(disjoint_compiler, output, "adapter", adapter)
        row.update(original_source=str(SOURCE.relative_to(ROOT)),
                   original_source_sha256=sha(SOURCE.read_bytes()), exported=EXPORT + symbol_suffix,
                   subject_source_override=adapter_source is not None)
        report["objects"]["adapter"] = row
        report["object_paths"].append(row["path"])
        report["object_sha256"].append(row["object_sha256"])
        save()
        for name, (path, symbol) in PROVIDERS.items():
            original = path.read_bytes()
            selected = bytes(provider_sources[name]) if name in provider_sources else original
            transformed = strict.provider_source(selected, symbol, PROVIDER_EXPORTS[name][len(symbol):] + symbol_suffix)
            row = strict.compile_twice(views_compiler, output, name, transformed)
            row.update(original_source=str(path.relative_to(ROOT)),
                       original_source_sha256=sha(original), original_body_sha256=sha(original.split(b"\n", 1)[1]),
                       original_body_unchanged=selected == original,
                       exported=PROVIDER_EXPORTS[name] + symbol_suffix, subject_source_override=name in provider_sources)
            report["objects"][name] = row
            report["object_paths"].append(row["path"])
            report["object_sha256"].append(row["object_sha256"])
            save()
        assert {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths} == frozen
        assert [sha(Path(path).read_bytes()) for path in report["object_paths"]] == report["object_sha256"]
        report.update(status="PASS", source_inputs_reread_unchanged=True,
                      production_provider_bodies_unchanged=not provider_sources,
                      native_executions=0, prelink_and_link_pending=True)
    finally:
        save()
    return report


def build_bundle(disjoint_compiler, views_compiler, core_compiler, output, **controls):
    """Add the original sequential guard and qualify the complete five objects."""
    report = build_objects(disjoint_compiler, views_compiler, core_compiler, output, **controls)
    output = Path(output).resolve()
    standalone = dict(schema="heptakernel.native-vfs-preadv2-build.v1", status="FAIL",
                      objects_build=report, object_paths=list(report["object_paths"]),
                      object_sha256=list(report["object_sha256"]),
                      exported=report["exported"], native_guest_executions=0,
                      full_linux_acceptance="HOLD")
    try:
        source = sequential.SOURCE.read_bytes()
        row = strict.compile_twice(Path(views_compiler).resolve(), output, "sequential-guard",
                                  strict.provider_source(source, "vfs_exec_io_syscalls"))
        row.update(original_source=str(sequential.SOURCE.relative_to(ROOT)),
                   original_source_sha256=sha(source), original_body_unchanged=True)
        standalone["sequential_guard"] = row
        standalone["object_paths"].append(row["path"])
        standalone["object_sha256"].append(row["object_sha256"])
        # Five objects fit the original unchanged gate; the unified builder
        # admits the combined bundle through its separately locked 24-object gate.
        linked_dir = output / "standalone-link"
        linked_dir.mkdir()
        linked = strict.admit_and_link(Path(core_compiler).resolve(), linked_dir,
                                      [Path(p) for p in standalone["object_paths"]],
                                      exported=standalone["exported"],
                                      expected_object_sha256=standalone["object_sha256"])
        standalone.update(linked, status="PASS", same_sealed_objects_admitted_and_linked=True)
    finally:
        (output / "standalone-report.json").write_text(json.dumps(standalone, indent=2, sort_keys=True) + "\n")
    return standalone


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disjoint-compiler-dir", type=Path, required=True)
    parser.add_argument("--views-compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build_bundle(args.disjoint_compiler_dir / "compiler-rebuilt-2",
                          args.views_compiler_dir / "compiler-rebuilt-2",
                          args.core_compiler, args.output)
    print(json.dumps(dict(status=report["status"], objects=len(report["object_paths"]),
                          exported=report["exported"], report=str(args.output / "standalone-report.json"))))


if __name__ == "__main__":
    main()

