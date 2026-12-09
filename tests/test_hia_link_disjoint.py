#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify static sibling proofs using actual native compilers and guarded calls."""
from __future__ import annotations

import argparse
import ctypes as C
import difflib
import json
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LEGACY_ROUTER = ROOT / "tests/fixtures/hia_disjoint_legacy_router.hepta"
LEGACY_ROUTER_SHA256 = "649e51330c167a941c81d5bd82983b6d0ed2000a1a9531d9a61f92d87b7bab1f"
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_link_disjoint as bootstrap
import bootstrap_hia_link_subviews as prior_bootstrap
import bootstrap_hia_link_views as views_bootstrap
import bootstrap_hia_kernel as kernel_bootstrap
import hia_link_disjoint_support as support
import hia_link_subviews_support as previous
import build_hia_vfs_linked_io as io_build
from hia_link_disjoint_overlay import CONTROLS
from hia_link_scalar_support import elf, sha, run
from test_hia_link_scalar import compile_object
from test_hia_link_subviews import ffi, positive, inaccessible


def compile_entry(compiler, candidate, output):
    source = candidate.read_bytes().replace(b" selfhost_exec\n", b" selfhost_elf\n", 1)
    made = subprocess.run([str(compiler)], input=source, env={"PATH": ""}, capture_output=True, timeout=120)
    (output / "compiler-entry.hepta").write_bytes(source)
    (output / "compiler-entry.stdout").write_bytes(made.stdout)
    (output / "compiler-entry.stderr").write_bytes(made.stderr)
    assert made.returncode == 0 and made.stdout[:4] == b"\x7fELF"
    obj, shared = output / "compiler-entry.o", output / "compiler-entry.so"
    obj.write_bytes(made.stdout)
    assert not run(["nm", "-u", str(obj)]).strip()
    run(["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), str(obj)])
    original = elf(made.stdout)["sections"][".text"]["data"]
    assert original == elf(shared.read_bytes())["sections"][".text"]["data"]
    library = C.CDLL(str(shared))
    function = library.f0
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    assert C.string_at(C.cast(function, C.c_void_p).value, len(original)) == original
    function._keep = library
    return function, dict(source_sha256=sha(source), object_sha256=sha(made.stdout),
                          shared_sha256=sha(shared.read_bytes()), loaded_text_sha256=sha(original),
                          complete_loaded_text_unchanged=True)


def dirty_workspace(function, compiler, directory):
    directory.mkdir()
    fresh = support.caller("dirty_good", [(0, 8), (8, 8)], after_end_branch=True)
    _, _, old_cfg = previous.slice_caller("mut", cfg=True)
    cases = [("new-static", fresh, True), ("old-cfg-after-new", old_cfg, True),
             ("dynamic-after-literals", support.refusals()["two-functions-dynamic-reuse"], False),
             ("old-header-after-refusal", old_cfg, True), ("new-static-again", fresh, True)]
    rows = []
    for side in ("start", "end"):
        scratch = support.ExactGuardedView(b"\xa5" * (2 << 20), side=side)
        try:
            for name, source, accepted in cases:
                before = scratch.observed()
                src = support.ExactGuardedView(source, readonly=True, side=side, salt=0x31)
                target = support.ExactGuardedView(b"\x5a" * (1 << 20), side=side, salt=0x79)
                try:
                    expected = subprocess.run([str(compiler)], input=source, env={"PATH": ""}, capture_output=True, timeout=120)
                    assert expected.returncode == (0 if accepted else 2)
                    code = int(function(src.address, src.length, target.address, target.length,
                                        scratch.address, scratch.length))
                    observed = target.observed()[target.offset:target.offset + target.length]
                    error = struct.unpack_from("<Q", scratch.observed(), scratch.offset + 40)[0]
                    if accepted:
                        assert code == len(expected.stdout) and observed[:code] == expected.stdout
                        assert observed[code:] == b"\x5a" * (target.length - code)
                    else:
                        assert code == 0xffffffff and error in (62, 85) and not expected.stdout
                    src.check(source)
                    assert scratch.observed()[:scratch.offset] == scratch.initial[:scratch.offset]
                    assert scratch.observed()[scratch.offset + scratch.length:] == scratch.initial[scratch.offset + scratch.length:]
                    assert target.observed()[:target.offset] == target.initial[:target.offset]
                    assert target.observed()[target.offset + target.length:] == target.initial[target.offset + target.length:]
                    rows.append(dict(name=name, side=side, accepted=accepted, source_sha256=sha(source),
                                     return_u32=code, compiler_error=error, cli_output_sha256=sha(expected.stdout),
                                     before_workspace_sha256=sha(before), after_workspace_sha256=sha(scratch.observed()),
                                     same_workspace_reused=True, exact_page_guards=True,
                                     source_unchanged=True, complete_success_output_equal_cli=accepted))
                finally:
                    src.close()
                    target.close()
        finally:
            scratch.close()
    (directory / "report.json").write_text(json.dumps(rows, sort_keys=True, indent=2) + "\n")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "compiler-dir", "subviews-compiler-dir", "views-compiler-dir",
                 "kernel-compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--composition-source", type=Path)
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    compiler = args.compiler_dir / "compiler-rebuilt-2"
    old = args.subviews_compiler_dir / "compiler-rebuilt-2"
    views = args.views_compiler_dir / "compiler-rebuilt-2"
    producer = args.kernel_compiler_dir / "compiler-rebuilt-2"
    qualification = bootstrap.validate_compiler(args.compiler_dir)
    prior = prior_bootstrap.validate_compiler(args.subviews_compiler_dir)
    view_qualification = views_bootstrap.validate_compiler(args.views_compiler_dir)
    producer_qualification = kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)
    upstream = bootstrap.validate_upstream(args.root)
    assert sha(LEGACY_ROUTER.read_bytes()) == LEGACY_ROUTER_SHA256
    import test_x86_vfs_scalar_syscalls as scalar_model
    paths = set(bootstrap.input_paths()) | {Path(__file__), ROOT / "tests/hia_link_disjoint_support.py",
                                          ROOT / "src/x86_vfs_scalar_syscalls.hepta",
                                          LEGACY_ROUTER}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
    for path in paths:
        dest = output / "inputs" / path.relative_to(ROOT)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(path.read_bytes())
    report = dict(schema="heptakernel.native-hia-link-disjoint.v1", status="FAIL", full_linux_acceptance="HOLD",
                  guest_executions=0, compiler_qualification=qualification, prior_subview_qualification=prior,
                  prior_view_qualification=view_qualification, producer_qualification=producer_qualification,
                  upstream=upstream, source_inputs=frozen, unchanged_HIALVW01_contract=True,
                  legacy_router_fixture=dict(path=str(LEGACY_ROUTER.relative_to(ROOT)),
                                             sha256=LEGACY_ROUTER_SHA256),
                  original_root_origin_parent_retained=True, static_direct_parent_only=True,
                  derived_loans_block_local=True, runtime_public_alias_check=False,
                  disjoint_external_parameter_precondition_retained=True,
                  parent_metadata_length_observation_retains_existing_semantics=True,
                  objects=[], refusals=[], calls=[], bundles=[], legacy=[], controls=[])
    hashes = {}

    def save():
        (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def compile(name, source, *, selected=compiler, accepted=True, directory=output):
        obj, receipt = compile_object(directory, name, source, compiler=selected, accepted=accepted)
        report["objects" if accepted else "refusals"].append(receipt)
        if accepted:
            hashes[obj.resolve()] = receipt["output_sha256"]
        save()
        return obj

    def link(name, objects, exported, *, view_count=1, scalar_count=0):
        directory = output / (name + "-linked")
        directory.mkdir()
        bundle = io_build.admit_and_link(args.core_compiler, directory, objects, exported,
                                        expected_object_sha256=[hashes[obj.resolve()] for obj in objects])
        report["bundles"].append(dict(name=name, **bundle))
        save()
        return ffi(bundle["linked"]["path"], exported, view_count, scalar_count)

    try:
        save()
        refused = support.refusals()
        for name, source in refused.items():
            compile("refuse-" + name, source, accepted=False)
        good = support.caller("new_header_probe", [(0, 8), (8, 8)])
        compile("old-compiler-new-header", good, selected=old, accepted=False)
        compile("new-header-executable", good.replace(b" selfhost_elf\n", b" selfhost_exec\n", 1), accepted=False)
        # Freeze source identity comparisons separately from target execution.
        legacy_cases = [("old-length", previous.range_length(), True),
                        ("old-copy", previous.copy_caller(), True),
                        ("old-unified-router", (LEGACY_ROUTER).read_bytes(), True),
                        ("old-self-rebuild", (args.subviews_compiler_dir / "candidate/candidate-self.hepta").read_bytes(), True)]
        for mode in ("read", "mut"):
            for kind in ("direct", "nested", "cfg"):
                _, _, data = previous.slice_caller(mode, nested=kind == "nested", cfg=kind == "cfg")
                legacy_cases.append(("old-" + mode + "-" + kind, data, True))
        legacy_cases += [("old-refuse-" + name, data, False) for name, data in previous.refusals().items()]
        legacy_dir = output / "legacy"
        legacy_dir.mkdir()
        for name, source, accepted in legacy_cases:
            observations, outputs = {}, []
            for label, selected in (("previous", old), ("candidate", compiler)):
                made = subprocess.run([str(selected)], input=source, env={"PATH": ""}, capture_output=True, timeout=120)
                (legacy_dir / (name + "." + label + ".stdout")).write_bytes(made.stdout)
                (legacy_dir / (name + "." + label + ".stderr")).write_bytes(made.stderr)
                observations[label] = dict(exit=made.returncode, bytes=len(made.stdout), sha256=sha(made.stdout))
                outputs.append(made.stdout)
            assert outputs[0] == outputs[1] and all(v["exit"] == (0 if accepted else 2) for v in observations.values()), (name, observations)
            assert bool(outputs[0]) == accepted
            if name == "old-self-rebuild":
                assert outputs[0] == old.read_bytes()
            report["legacy"].append(dict(name=name, source_sha256=sha(source), accepted=accepted,
                                         byte_identical=True, observations=observations))
        save()
        providers = {"pair": compile("copy-provider", previous.copy_provider(), selected=views),
                     "mut": compile("mut-provider", support.provider_mut_pair(), selected=views),
                     "three": compile("three-provider", support.provider_three(), selected=views)}
        cases = [
            ("adjacent", [(0, 8), (8, 8)], 16, {}),
            ("reverse", [(16, 8), (0, 8)], 32, {}),
            ("mut-pair", [(0, 7), (7, 9)], 16, dict(mutable_first=True)),
            ("three", [(0, 7), (7, 5), (16, 9)], 32, {}),
            ("empty-inside", [(4, 0), (0, 8)], 16, {}),
            ("empty-adjacent", [(8, 8), (0, 0)], 16, {}),
            ("all-empty", [(0, 0), (0, 0), (0, 0)], 0, {}),
            ("nested", [(0, 4), (4, 8), (16, 4)], 32, dict(nested=(4, 24))),
            ("dynamic-helper", [(0, 8), (8, 8), (16, 8)], 24, dict(dynamic_helper=True)),
            ("ended-cfg", [(0, 8), (8, 8)], 16, dict(after_end_branch=True)),
            ("iovec-transaction", [(4192, 48), (4240, 4216), (8456, 4128)], 33264, {}),
            ("iovec-plan", [(20840, 80), (12584, 8256), (0, 4096)], 33264, {}),
        ]
        case_functions = {}
        for name, ranges, length, options in cases:
            exported = "probe_" + name.replace("-", "_")
            obj = compile(name, support.caller(exported, ranges, **options))
            key = "three" if len(ranges) == 3 else "mut" if options.get("mutable_first") else "pair"
            function = link(name, [providers[key], obj], exported)
            case_functions[name] = function
            for side in ("start", "end"):
                payload = bytes((i * 37 + 13) & 255 for i in range(length))
                expected, after = support.expected(payload, ranges, mutable_first=options.get("mutable_first", False), nested=options.get("nested"))
                report["calls"].append(dict(name=name, ranges=ranges, options=options,
                    **positive(function, [payload], [False], [], expected, [after], side)))
            save()
        # Even empty sibling descriptors must not wrap their derived pointer.
        empty_wrap_source = support.caller("empty_wrap", [(8, 0), (16, 0)])
        empty_wrap = compile("empty-wrap", empty_wrap_source)
        empty_function = link("empty-wrap", [providers["pair"], empty_wrap], "empty_wrap")
        observed = support.isolated_call(empty_function, [support.MAX - 3, 16])
        assert observed["signal"] == signal.SIGILL
        report["empty_sibling_pointer_wrap"] = dict(native=observed, expected_signal=signal.SIGILL,
                                                     deliberately_invalid_external_descriptor=True)
        length_source = previous.range_length().replace(previous.PROFILE, support.PROFILE)
        length_obj = compile("range-length", length_source)
        length_function = link("range-length", [length_obj], "subview_length", scalar_count=2)
        report["invalid_ranges"] = inaccessible(length_function)
        # Original three-buffer scalar provider, now fed by three genuine
        # disjoint subranges of one parent allocation, with complete model bytes.
        owner_source = (ROOT / "src/x86_vfs_scalar_syscalls.hepta").read_bytes()
        owner = compile("original-scalar-owner", io_build.provider_source(owner_source, "vfs_scalar_syscalls"), selected=views)
        adapter = support.module("one_arena_scalar", ["mutbuf"], "u32", '''  q_at:usize = const() {"value":1280}
  q_size:usize = const() {"value":128}
  r_at:usize = const() {"value":2048}
  r_size:usize = const() {"value":96}
  s_at:usize = const() {"value":8192}
  s_size:usize = const() {"value":8992}
  request:readbuf = borrow.read_range(a0,q_at,q_size)
  reply:mutbuf = borrow.mut_range(a0,r_at,r_size)
  state:mutbuf = borrow.mut_range(a0,s_at,s_size)
  result:u32 = call(request,reply,state) {"function":"vfs_scalar_syscalls"}
  _ = loan.end(state)
  _ = loan.end(reply)
  _ = loan.end(request)
  ret(result)
''', effects="read,write,trap", imports="import vfs_scalar_syscalls(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n")
        owner_adapter = compile("original-scalar-adapter", adapter)
        owner_fn = link("original-scalar", [owner, owner_adapter], "one_arena_scalar")
        report["original_provider"] = dict(source_sha256=sha(owner_source), retained_body_sha256=sha(owner_source.split(b"\n", 1)[1]), calls=[])
        for side in ("start", "end"):
            for offset in (0, 1, (1 << 32) + 13, -1):
                model = scalar_model.opened(cursor=7)
                data = bytearray((i * 19 + 11) & 255 for i in range(33264))
                data[1280:1408] = scalar_model.saved(8, 0, offset, 0)
                data[8192:17184] = model.encode()
                before = bytes(data)
                wanted, _ = model.operate(7, 0, offset, 0)
                data[2048:2144] = scalar_model.normalized(wanted)
                data[8192:17184] = model.encode()
                report["original_provider"]["calls"].append(dict(offset=offset, full64_result=wanted & support.MAX,
                    **positive(owner_fn, [before], [False], [], 0, [bytes(data)], side)))
        entry, entry_receipt = compile_entry(compiler, args.compiler_dir / "candidate/candidate-self.hepta", output)
        report["native_compiler_entry"] = entry_receipt
        report["dirty_workspace"] = dirty_workspace(entry, compiler, output / "dirty-workspace")
        if args.composition_source:
            composition = args.composition_source.read_bytes()
            compile("real-iovec-composition", composition)
            report["composition_admission"] = dict(path=str(args.composition_source), sha256=sha(composition),
                                                     actual_source_retained=True, execution_qualified_separately=True)
        save()
        good_author = (args.compiler_dir / "candidate/authoring-source.txt").read_text()
        rejected_controls = {"ignore-static-overlap": "overlap-read-0-0", "nonliteral-proof": "dynamic-sibling",
                             "skip-static-overflow": "static-overflow", "fresh-disjoint-root": "overlap-read-0-0",
                             "ignore-parent-loans": "parent-with-one-live", "skip-proof-reset": "two-functions-dynamic-reuse"}
        for control in CONTROLS:
            directory = output / ("control-" + control)
            directory.mkdir()
            authored = subprocess.run([sys.executable, "-I", "-S", "-B", str(ROOT / "tools/hia_link_disjoint_overlay.py"),
                "--root", str(args.root), "--output", str(directory / "candidate"), "--control", control],
                capture_output=True, timeout=120)
            (directory / "authoring.stdout").write_bytes(authored.stdout)
            (directory / "authoring.stderr").write_bytes(authored.stderr)
            assert authored.returncode == 0, authored.stderr
            author = (directory / "candidate/authoring-source.txt").read_text()
            difference = "".join(difflib.unified_diff(good_author.splitlines(True), author.splitlines(True), fromfile="qualified", tofile=control))
            assert difference
            (directory / "source.diff").write_text(difference)
            seed = (directory / "candidate/candidate-seed.hepta").read_bytes()
            made = subprocess.run([str(producer)], input=seed, env={"PATH": ""}, capture_output=True, timeout=120)
            (directory / "compiler.stdout").write_bytes(made.stdout)
            (directory / "compiler.stderr").write_bytes(made.stderr)
            assert made.returncode == 0 and made.stdout[:4] == b"\x7fELF" and made.stdout != compiler.read_bytes()
            selected = directory / "compiler"
            selected.write_bytes(made.stdout)
            selected.chmod(0o755)
            row = dict(name=control, compiler_sha256=sha(made.stdout), seed_sha256=sha(seed),
                       source_diff_sha256=sha(difference.encode()), native_producer_sha256=sha(producer.read_bytes()))
            if control in rejected_controls:
                name = rejected_controls[control]
                compile("improperly-accepted", refused[name], selected=selected, directory=directory)
                row.update(detected=True, original_refusal=name, mutant_admitted_invalid_source=True,
                           unsafe_object_executed=False)
            elif control == "skip-subview-range-guard":
                obj = compile("unguarded", length_source, selected=selected, directory=directory)
                function = link(control, [obj], "subview_length", scalar_count=2)
                view = support.ExactGuardedView(b"x" * 16, readonly=True, side="start")
                try:
                    actual = support.isolated_call(function, [view.address, 16, 17, 0])
                    assert actual == dict(signal=None, exit=0, value=0)
                    view.check(b"x" * 16)
                finally:
                    view.close()
                row.update(detected=True, native=actual, expected_signal=signal.SIGILL)
            else:
                source = support.caller("wrong_pointer", [(3, 5), (16, 5)])
                obj = compile("wrong-pointer", source, selected=selected, directory=directory)
                function = link(control, [providers["pair"], obj], "wrong_pointer")
                payload = bytes((i * 23 + 17) & 255 for i in range(32))
                wanted, after = support.expected(payload, [(3, 5), (16, 5)])
                view = support.ExactGuardedView(payload, side="start")
                try:
                    actual = support.isolated_call(function, [view.address, view.length])
                    expected = bytearray(view.initial)
                    expected[view.offset:view.offset + view.length] = after
                    observed = view.observed()
                    assert actual["exit"] == 0 and actual["signal"] is None
                    assert actual["value"] != wanted or observed != expected
                    row.update(detected=True, native=actual, expected_value=wanted,
                               expected_whole_mapping_sha256=sha(bytes(expected)), actual_whole_mapping_sha256=sha(observed),
                               normal_native_return=True)
                finally:
                    view.close()
            report["controls"].append(row)
            save()
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
        assert hashes == {path: sha(path.read_bytes()) for path in hashes}
        assert bootstrap.validate_compiler(args.compiler_dir) == qualification
        assert prior_bootstrap.validate_compiler(args.subviews_compiler_dir) == prior
        assert views_bootstrap.validate_compiler(args.views_compiler_dir) == view_qualification
        assert kernel_bootstrap.validate_compiler(args.kernel_compiler_dir) == producer_qualification
        if args.composition_source:
            assert sha(args.composition_source.read_bytes()) == report["composition_admission"]["sha256"]
        report.update(status="PASS", full_byte_native_calls=len(report["calls"]) + len(report["original_provider"]["calls"]),
                      compiled_controls_detected=len(report["controls"]), refusal_count=len(report["refusals"]),
                      all_sources_and_compilers_reread_unchanged=True, old_profile_outputs_byte_identical=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ("status", "full_byte_native_calls", "compiled_controls_detected", "refusal_count")}, sort_keys=True))


if __name__ == "__main__":
    main()
