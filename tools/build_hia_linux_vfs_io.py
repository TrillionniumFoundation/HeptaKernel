#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the native Linux-number entry and its three unchanged I/O objects."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_linked_io as strict

SOURCE = ROOT / "src/x86_linux_vfs_io_dispatch.hepta"
EXPORT = "native_linux_vfs_io_dispatch"
sha = strict.sha


def build_bundle(compiler: Path, core_compiler: Path, output: Path, *,
                 entry_source: bytes | None = None, symbol_suffix: str = "") -> dict:
    """Compile HIA bytes twice, admit four objects and bind relocated text.

    The mutable request is a caller-owned working copy, separate from the raw
    capture. The original dispatcher and provider bodies retain their contracts.
    A source override or symbol suffix is recorded as a separate control.
    """
    compiler = Path(compiler).resolve()
    core_compiler = Path(core_compiler).resolve()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert not symbol_suffix or re.fullmatch(r"_[A-Za-z0-9_]+", symbol_suffix)
    paths = {SOURCE, Path(__file__).resolve(), Path(strict.__file__).resolve(),
             ROOT / "tools/hia_object_snapshot.py", ROOT / "src/hia_view_prelink.hepta",
             ROOT / "compatibility/hia-toolchain-lock.json",
             ROOT / "compatibility/hia-link-views-toolchain-lock.json"}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    paths = sorted(paths)
    inputs = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    source = SOURCE.read_bytes() if entry_source is None else bytes(entry_source)
    exported = EXPORT + symbol_suffix
    if symbol_suffix:
        source = re.sub(rb"\b" + EXPORT.encode() + rb"\b", exported.encode(), source)
    report = dict(schema="heptakernel.native-linux-vfs-io-build.v1", status="FAIL",
                  exported=exported, source_inputs=inputs, production=entry_source is None and not symbol_suffix,
                  entry_control=entry_source is not None, symbol_suffix=symbol_suffix,
                  full_linux_acceptance="HOLD", native_guest_executions=0,
                  request_contract="exclusive 128-byte working copy, separate from raw capture",
                  external_buffers_must_be_disjoint=True, object_paths=[])

    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    try:
        for path in paths:
            target = output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        save()
        providers = strict.build_bundle(compiler, core_compiler, output / "providers")
        assert providers["production"] and providers["production_provider_bodies_unchanged"]
        report["provider_build"] = providers
        entry = strict.compile_twice(compiler, output, "linux-entry", source)
        entry["exported"] = exported
        report["entry_object"] = entry
        report["object_paths"] = [*providers["object_paths"], entry["path"]]
        objects = [Path(name) for name in report["object_paths"]]
        expected_objects = [providers["objects"][name]["object_sha256"]
                            for name in ("router", "sequential", "positional")] + [entry["object_sha256"]]
        assert [sha(path.read_bytes()) for path in objects] == expected_objects
        save()
        report.update(strict.admit_and_link(core_compiler, output, objects, exported,
                      expected_object_sha256=expected_objects))
        assert (report["prelink"]["objects"], report["prelink"]["records"],
                report["prelink"]["relocations"]) == (4, 7, 3)
        assert [row["object_sha256"] for row in report["linked"]["bindings"]] == expected_objects
        assert report["prelink"]["admitted_object_sha256"] == expected_objects
        assert report["prelink"]["immutable_link_inputs"]
        assert report["linked"]["admitted_objects_match_linked_objects"]
        assert [sha(path.read_bytes()) for path in objects] == expected_objects
        assert inputs == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
        report.update(status="PASS", all_source_and_object_inputs_reread=True,
                      strict_dispatcher_unchanged=True, production_provider_bodies_unchanged=True,
                      compiler_outputs_bound_to_sealed_link_inputs=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--entry-source", type=Path)
    parser.add_argument("--symbol-suffix", default="")
    args = parser.parse_args()
    report = build_bundle(args.compiler_dir / "compiler-rebuilt-2", args.core_compiler, args.output,
                          entry_source=args.entry_source.read_bytes() if args.entry_source else None,
                          symbol_suffix=args.symbol_suffix)
    print(json.dumps(dict(status=report["status"], exported=report["exported"],
                          object_paths=report["object_paths"], linked=report["linked"]["path"],
                          native_objects=report["prelink"]["objects"],
                          native_relocations=report["prelink"]["relocations"]), sort_keys=True))


if __name__ == "__main__":
    main()
