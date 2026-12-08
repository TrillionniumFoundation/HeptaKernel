#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native HIA borrowed-view calls, prelink admission and exact legacy output."""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from hia_link_scalar_support import sha, elf, gate_call, load_gate
from test_hia_link_scalar import compile_object
from hia_link_views_support import (VIEWS, WEIGHTS, abi_records, bundle, gate_call_guarded,
    call_module, linked, module, observe_views, register_shapes, weighted_lengths)
import bootstrap_hia_link_views as bootstrap
import bootstrap_hia_kernel as kernel_bootstrap
import bootstrap_hia_link_scalar as scalar_bootstrap


def dependencies(require_integration):
    names = (
        "compatibility/hia-toolchain-lock.json", "compatibility/hia-kernel-toolchain-lock.json",
        "compatibility/hia-link-scalar-toolchain-lock.json", "compatibility/hia-link-views-toolchain-lock.json",
        "tools/bootstrap_hia.py", "tools/bootstrap_hia_kernel.py", "tools/bootstrap_hia_link_scalar.py",
        "tools/bootstrap_hia_link_views.py", "tools/hia_link_scalar_overlay.py", "tools/hia_link_views_overlay.py",
        "tools/author_hia_scalar_prelink.py", "tools/author_hia_view_prelink.py", "src/hia_view_prelink.hepta",
        "tests/hia_link_scalar_support.py", "tests/test_hia_link_scalar.py", "tests/test_hia_link_scalar_legacy.py",
        "tests/hia_link_views_support.py", "tests/test_hia_link_views.py", "tests/test_hia_link_views_legacy.py",
        "src/kernel.hepta", "src/vfs_open_owner.hepta", "src/vfs_iovec.hepta", "src/x86_vfs_scalar_syscalls.hepta",
        "src/x86_vfs_lifecycle_syscalls.hepta", "src/x86_vfs_dupfd_syscalls.hepta",
    )
    paths = {ROOT / name for name in names}
    if require_integration:
        paths.update(ROOT / name for name in ("Makefile", "tools/hia_link_views.mk",
                     ".github/workflows/native-hia-borrowed-link.yml", "docs/native-hia-borrowed-link.md"))
        assert "include tools/hia_link_views.mk" in (ROOT / "Makefile").read_text()
    assert all(p.is_file() for p in paths)
    return sorted(paths)


def tool_identities(args):
    paths = dict(python=Path(sys.executable).resolve(), core=args.core_compiler.resolve(),
                 views=(args.compiler_dir / "compiler-rebuilt-2").resolve(),
                 scalar=(args.scalar_compiler_dir / "compiler-rebuilt-2").resolve(),
                 producer=(args.kernel_compiler_dir / "compiler-rebuilt-2").resolve())
    for name in ("ld", "nm", "readelf", "objdump"):
        found = shutil.which(name)
        assert found, name
        paths[name] = Path(found).resolve()
    return {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in paths.items()}


def refusal_sources():
    good = call_module("view_caller", "view_provider", VIEWS, effects="read,write,trap")
    duplicate_mut = module("alias_caller", ["mutbuf"], "u64",
        '  result:u64 = call(a0,a0) {"function":"pair_provider"}\n  ret(result)\n',
        imports="import pair_provider(mutbuf,mutbuf) -> (u64) effects()\n")
    read_mut = module("read_mut_caller", ["mutbuf"], "u64",
        '  child:readbuf = borrow.read(a0)\n  result:u64 = call(child,a0) {"function":"read_mut_provider"}\n'
        '  _ = loan.end(child)\n  ret(result)\n',
        imports="import read_mut_provider(readbuf,mutbuf) -> (u64) effects()\n")
    ended = module("ended_caller", ["mutbuf"], "u64",
        '  child:mutbuf = borrow.mut(a0)\n  _ = loan.end(child)\n'
        '  result:u64 = call(child) {"function":"ended_provider"}\n  ret(result)\n',
        imports="import ended_provider(mutbuf) -> (u64) effects()\n")
    parent = module("parent_caller", ["mutbuf"], "u64",
        '  child:mutbuf = borrow.mut(a0)\n  result:u64 = call(a0) {"function":"parent_provider"}\n'
        '  _ = loan.end(child)\n  ret(result)\n',
        imports="import parent_provider(mutbuf) -> (u64) effects()\n")
    return {
        "import-four-views": good.replace(b"view_provider(readbuf,mutbuf,mutbuf)", b"view_provider(readbuf,mutbuf,mutbuf,readbuf)"),
        "provider-four-views": weighted_lengths("four", ["readbuf"] * 4),
        "provider-seven-register-words": weighted_lengths("seven", ["readbuf", "u64", "u64", "u64", "u64", "u64"]),
        "import-owner": good.replace(b"view_provider(readbuf,mutbuf,mutbuf)", b"view_provider(buffer,mutbuf,mutbuf)"),
        "export-owner": module("owner", ["buffer"], "u64", '  value:u64 = const() {"value":1}\n  ret(value)\n'),
        "borrowed-import-result": good.replace(b"import view_provider(readbuf,mutbuf,mutbuf) -> (u64)", b"import view_provider(readbuf,mutbuf,mutbuf) -> (readbuf)"),
        "borrowed-export-result": module("returned", ["readbuf"], "readbuf", "  ret(a0)\n"),
        "alloc-effect": good.replace(b"effects(read,write,trap)", b"effects(alloc,read,write,trap)"),
        "caller-missing-effect": good.replace(b"fn view_caller(a0:readbuf,a1:mutbuf,a2:mutbuf) -> (u64) effects(read,write,trap)",
                                               b"fn view_caller(a0:readbuf,a1:mutbuf,a2:mutbuf) -> (u64) effects(read,trap)"),
        "readonly-promoted-to-mut": good.replace(b"view_provider(readbuf,mutbuf,mutbuf)", b"view_provider(mutbuf,mutbuf,mutbuf)"),
        "duplicate-mutable-argument": duplicate_mut,
        "read-mutable-same-root": read_mut,
        "ended-reborrow": ended,
        "parent-while-reborrow-live": parent,
        "unclosed-reborrow": call_module("unclosed", "pair_provider", ["mutbuf", "mutbuf"], reborrow=True).replace(b"  _ = loan.end(child0)\n", b""),
        "missing-exports": good.replace(b"exports(view_caller)\n", b""),
        "unused-import": good.replace(b"import view_provider", b"import unused() -> (u64) effects()\nimport view_provider"),
        "duplicate-import": good.replace(b"import view_provider(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n",
                                            b"import view_provider(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)\n" * 2),
        "import-local-collision": good.replace(b"view_provider", b"view_caller"),
        "allocator-hook": good.replace(b"view_provider", b"malloc"),
        "non-elf-target": good.replace(b"selfhost_elf", b"selfhost_exec"),
        "ordinary-core-view-import": good.replace(b"hepta.hia.program.link-views.v1", b"hepta.hia.program.v8"),
        "scalar-profile-view-import": good.replace(b"hepta.hia.program.link-views.v1", b"hepta.hia.program.link-scalar.v1"),
    }


def malformed_bundles(provider, caller):
    """Mutate untrusted parser inputs; never execute them as provider code."""
    raw = bundle([provider.read_bytes(), caller.read_bytes()])
    objects = [elf(p.read_bytes()) for p in (provider, caller)]
    starts = [struct.unpack_from("<Q", raw, 16 + i * 16)[0] for i in range(2)]
    headers = [starts[i] + struct.unpack_from("<Q", raw, starts[i] + 40)[0] for i in range(2)]
    abi = starts[0] + objects[0]["sections"][".hia.abi"]["offset"]
    record = abi + 32
    symbols = starts[0] + objects[0]["sections"][".symtab"]["offset"]
    strings = starts[0] + objects[0]["sections"][".strtab"]["offset"]
    relocations = starts[1] + objects[1]["sections"][".rela.text"]["offset"]
    result = [("valid-guarded", raw, 0, 256, 65536), ("empty", b"", 2, 256, 65536),
              ("short-header", raw[:15], 2, 256, 65536), ("truncated-table", raw[:32], 2, 256, 65536),
              ("truncated-object", raw[:-1], 2, 256, 65536), ("trailing-byte", raw + b"\0", 2, 256, 65536),
              ("short-output", raw, 1, 255, 65536), ("short-workspace", raw, 1, 256, 65535)]
    def changed(name, offset, value, size, code):
        data = bytearray(raw)
        data[offset:offset + size] = value.to_bytes(size, "little")
        result.append((name, bytes(data), code, 256, 65536))
    maximum = (1 << 64) - 1
    changed("envelope-magic", 0, 0, 8, 2)
    changed("zero-objects", 8, 0, 8, 2)
    changed("too-many-objects", 8, 17, 8, 2)
    changed("noncontiguous-object", 16, 0, 8, 2)
    changed("short-object-header", 24, 63, 8, 2)
    changed("oversized-object", 24, 1048577, 8, 2)
    changed("ELF-class", starts[0] + 4, 1, 1, 3)
    changed("ELF-machine", starts[0] + 18, 0, 2, 3)
    changed("section-table-overflow", starts[0] + 40, maximum, 8, 3)
    changed("text-flags", headers[0] + 64 + 8, 0, 8, 4)
    changed("symbol-table-overflow", headers[0] + 128 + 24, maximum, 8, 4)
    changed("metadata-offset-overflow", headers[0] + 448 + 24, maximum, 8, 4)
    changed("zero-records", abi + 16, 0, 8, 5)
    changed("record-count-overflow", abi + 16, maximum, 8, 5)
    changed("record-stride", abi + 24, 312, 8, 5)
    changed("unused-parameter-word", record + 40 + 10 * 8, 1, 8, 5)
    changed("contract-word", record + 312, 0, 8, 5)
    changed("string-table-null", strings, 1, 1, 6)
    changed("export-symbol-extent", symbols + 2 * 24 + 8, maximum, 8, 6)
    changed("relocation-offset-overflow", relocations, maximum, 8, 7)
    changed("relocation-addend", relocations + 16, maximum - 2, 8, 7)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "root", "compiler-dir", "core-compiler", "kernel-compiler-dir", "scalar-compiler-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--require-integration", action="store_true")
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler_dir.resolve() / "compiler-rebuilt-2"
    qualification = bootstrap.validate_compiler(args.compiler_dir)
    producer_qualification = kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)
    scalar_qualification = scalar_bootstrap.validate_compiler(args.scalar_compiler_dir)
    upstream = bootstrap.validate_upstream(args.root)
    lock = bootstrap.load_lock()
    gate_source = ROOT / "src/hia_view_prelink.hepta"
    assert sha(gate_source.read_bytes()) == lock["prelink_source_sha256"]
    paths = dependencies(args.require_integration)
    frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
    for path in paths:
        target = args.output / "inputs" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    identities = tool_identities(args)
    gate_lib, gate, gate_receipt = load_gate(args.output, gate_source, args.core_compiler)
    report = dict(schema="heptakernel.native-hia-link-views.v1", status="FAIL", full_linux_acceptance="HOLD",
                  source_inputs=frozen, tools=identities, bootstrap_qualification=qualification,
                  kernel_producer_qualification=producer_qualification, scalar_qualification=scalar_qualification,
                  upstream=upstream, native_prelink=gate_receipt, guest_executions=0,
                  public_view_runtime_alias_check=False, valid_disjoint_external_buffer_transport_required=True,
                  formal_compiler_or_object_provenance_proof=False, general_ownership_proof=False,
                  compiler_refusals=[], objects=[], gate_observations=[], malformed_input_observations=[],
                  actual_calls=[], native_compiler_controls=[])
    def save():
        (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    def compile(name, source, *, accepted=True, selected=compiler):
        obj, receipt = compile_object(args.output, name, source, compiler=selected, accepted=accepted)
        report["objects" if accepted else "compiler_refusals"].append(receipt)
        save()
        return obj
    def admit(name, objects, expected):
        payload = bundle([p.read_bytes() for p in objects])
        (args.output / (name + ".bundle")).write_bytes(payload)
        code, output, workspace = gate_call(gate, payload)
        (args.output / (name + ".gate-output")).write_bytes(output)
        (args.output / (name + ".gate-workspace")).write_bytes(workspace)
        row = dict(name=name, expected=expected, actual=code, input_sha256=sha(payload),
                   objects=[dict(name=p.name, sha256=sha(p.read_bytes())) for p in objects],
                   output_sha256=sha(output), workspace_sha256=sha(workspace),
                   complete_readonly_input_unchanged=True,
                   refused_output_unchanged=output == b"\xa5" * 256 if expected else None)
        report["gate_observations"].append(row)
        save()
        assert code == expected and (expected == 0 or output == b"\xa5" * 256), row
        if expected == 0:
            records = [r for p in objects for r in abi_records(p)]
            relocations = sum(elf(p.read_bytes())["sections"][".rela.text"]["size"] // 24 for p in objects)
            assert all(r["contract"] == 1 and r["register_words"] <= 6 for r in records)
            assert output[:8] == b"HIALVO01"
            assert struct.unpack_from("<QQQ", output, 8) == (len(objects), len(records), relocations)
            order = list(struct.unpack_from("<" + "Q" * len(objects), output, 32))
            assert sorted(order) == list(range(len(objects)))
            assert output[32 + 8 * len(objects):] == b"\0" * (224 - 8 * len(objects))
            row["native_acceptance"] = dict(objects=len(objects), records=len(records), relocations=relocations, order=order)
        return row
    def observe(name, objects, exported, parameters, vectors):
        lib, function, receipt = linked(args.output / (name + "-linked"), objects, exported, parameters)
        row = dict(name=name, linked=receipt, observations=[])
        report["actual_calls"].append(row)
        for values, expected, payloads, guard in vectors:
            row["observations"].append(observe_views(function, parameters, values, expected,
                                      expected_payloads=payloads, guard_end=guard))
            save()
        return row
    try:
        authored = subprocess.run([sys.executable, "-I", "-S", "-B", str(ROOT / "tools/author_hia_view_prelink.py"),
                                  "--root", str(args.root.resolve()), "--output", str(args.output / "prelink-authoring")],
                                 capture_output=True, timeout=120)
        (args.output / "prelink-authoring.stdout").write_bytes(authored.stdout)
        (args.output / "prelink-authoring.stderr").write_bytes(authored.stderr)
        assert authored.returncode == 0, authored.stderr.decode(errors="replace")
        assert (args.output / "prelink-authoring/prelink.hepta").read_bytes() == gate_source.read_bytes()
        report["prelink_source_reproduced_exactly"] = True
        refusals = refusal_sources()
        for name, raw in refusals.items():
            compile("refuse-" + name, raw, accepted=False)
        # Every scalar/two-word-view packing that exactly fills the six SysV lanes.
        for shape_index, parameters in enumerate(register_shapes()):
            parameters = list(parameters)
            name = "lanes-" + str(shape_index)
            provider = compile(name + "-provider", weighted_lengths("lane_provider", parameters))
            caller = compile(name + "-caller", call_module("lane_caller", "lane_provider", parameters))
            admit(name, [provider, caller], 0)
            vectors = []
            for variant in range(3):
                values = [bytes([(i * 37 + variant) & 255]) * (0 if variant == 0 else (i + 1) * (3 if variant == 1 else 257))
                          if typ == "readbuf" else (1 << (32 + i)) + 31 * i + variant for i, typ in enumerate(parameters)]
                expected = sum((len(value) if isinstance(value, bytes) else value) * WEIGHTS[i]
                               for i, value in enumerate(values)) & ((1 << 64) - 1)
                vectors.append((values, expected, None, variant == 2))
            observe(name, [provider, caller], "lane_caller", parameters, vectors)

        provider_source = weighted_lengths("view_provider", VIEWS, mutate=True, effects="read,write,trap")
        provider = compile("mutation-provider", provider_source)
        caller_source = call_module("view_caller", "view_provider", VIEWS, effects="read,write,trap")
        caller = compile("mutation-caller", caller_source)
        for style in ("direct", "reborrow", "twice", "three-object-chain"):
            if style == "direct":
                objects, exported = [provider, caller], "view_caller"
            elif style == "three-object-chain":
                outer = compile("chain-caller", call_module("chain_caller", "view_caller", VIEWS, effects="read,write,trap"))
                objects, exported = [provider, caller, outer], "chain_caller"
            else:
                alternate = compile(style + "-caller", call_module("alternate", "view_provider", VIEWS,
                    effects="read,write,trap", reborrow=style == "reborrow", twice=style == "twice"))
                objects, exported = [provider, alternate], "alternate"
            admit("mutation-" + style, objects, 0)
            vectors = []
            for guard in (False, True):
                for lengths in ((0, 0, 0), (1, 2, 3), (17, 5, 9), (7, 31, 4096), (4096, 4096, 1)):
                    a, b, c = [bytes((j * (i + 3) + 11) & 255 for j in range(n)) for i, n in enumerate(lengths)]
                    count = min(len(a), len(b))
                    payloads = {1: a[:count] + b[count:], 2: b"[" * len(c)}
                    expected = sum(n * w for n, w in zip(lengths, WEIGHTS)) * (2 if style == "twice" else 1)
                    vectors.append(([a, b, c], expected, payloads, guard))
            observe("mutation-" + style, objects, exported, VIEWS, vectors)

        # Repeated read-only identities are legal and are passed as one real mapping.
        ro_provider = compile("readonly-provider", weighted_lengths("ro_provider", ["readbuf", "readbuf"]))
        ro_caller = compile("readonly-alias-caller", module("ro_caller", ["readbuf"], "u64",
            '  result:u64 = call(a0,a0) {"function":"ro_provider"}\n  ret(result)\n',
            imports="import ro_provider(readbuf,readbuf) -> (u64) effects()\n"))
        admit("readonly-shared-identity", [ro_provider, ro_caller], 0)
        observe("readonly-shared-identity", [ro_provider, ro_caller], "ro_caller", ["readbuf"],
                [([b"shared-read"], len(b"shared-read") * 4, None, True)])

        # Void providers and full-width signed results keep scalar return semantics.
        void_provider = compile("void-provider", module("void_provider", ["mutbuf"], "",
            '  marker:u8 = const() {"value":23}\n  _ = buffer.fill(a0,marker)\n  ret()\n', effects="write,trap"))
        void_caller = compile("void-caller", module("void_caller", ["mutbuf"], "u64",
            '  _ = call(a0) {"function":"void_provider"}\n  value:u64 = const() {"value":4294967297}\n  ret(value)\n',
            imports="import void_provider(mutbuf) -> () effects(write,trap)\n", effects="write,trap"))
        admit("void-mutation", [void_provider, void_caller], 0)
        observe("void-mutation", [void_provider, void_caller], "void_caller", ["mutbuf"],
                [([b"abcdefgh"], 4294967297, {0: bytes([23]) * 8}, True)])
        signed_provider = compile("signed-provider", module("signed_provider", ["readbuf", "i64"], "i64", "  ret(a1)\n"))
        signed_caller = compile("signed-caller", call_module("signed_caller", "signed_provider", ["readbuf", "i64"], "i64"))
        admit("signed-view", [signed_provider, signed_caller], 0)
        lib, function, receipt = linked(args.output / "signed-view-linked", [signed_provider, signed_caller],
                                        "signed_caller", ["readbuf", "i64"], C.c_int64)
        report["actual_calls"].append(dict(name="signed-view", linked=receipt, observations=[
            observe_views(function, ["readbuf", "i64"], [b"typed", value], value, guard_end=True)
            for value in (-1, -(1 << 63), (1 << 63) - 1)]))

        status_provider = compile("status-provider", module("status_provider", VIEWS, "u32",
            '  status:u32 = const() {"value":4294967282}\n  ret(status)\n'))
        status_caller = compile("status-caller", call_module("status_caller", "status_provider", VIEWS, "u32"))
        admit("three-view-u32-status", [status_provider, status_caller], 0)
        lib, function, receipt = linked(args.output / "three-view-u32-status-linked", [status_provider, status_caller],
                                        "status_caller", VIEWS, C.c_uint32)
        report["actual_calls"].append(dict(name="three-view-u32-status", linked=receipt, observations=[
            observe_views(function, VIEWS, [b"request", b"user", b"state"], 4294967282, guard_end=True)]))
        noargs_provider = compile("noargs-provider", module("noargs_provider", [], "u64",
            '  value:u64 = const() {"value":4294967297}\n  ret(value)\n'))
        noargs_caller = compile("noargs-caller", call_module("noargs_caller", "noargs_provider", []))
        admit("zero-parameters", [noargs_provider, noargs_caller], 0)
        observe("zero-parameters", [noargs_provider, noargs_caller], "noargs_caller", [], [([], 4294967297, None, False)])

        admit("missing-provider", [caller], 10)
        admit("duplicate-provider", [provider, caller, provider], 9)
        mismatch_sources = {
            "read-versus-mut": weighted_lengths("view_provider", ["readbuf", "readbuf", "mutbuf"], effects="read,write,trap"),
            "ordered-views": weighted_lengths("view_provider", ["mutbuf", "readbuf", "mutbuf"], effects="read,write,trap"),
            "effects": weighted_lengths("view_provider", VIEWS),
            "result-width": module("view_provider", VIEWS, "u32", '  result:u32 = const() {"value":0}\n  ret(result)\n', effects="read,write,trap"),
            "arity": weighted_lengths("view_provider", ["readbuf", "mutbuf"], effects="read,write,trap"),
        }
        for name, raw in mismatch_sources.items():
            other = compile("mismatch-" + name, raw)
            admit("mismatch-" + name, [other, caller], 8)
        ca = compile("cycle-a", call_module("cycle_a", "cycle_b", ["readbuf"]))
        cb = compile("cycle-b", call_module("cycle_b", "cycle_a", ["readbuf"]))
        admit("object-cycle", [ca, cb], 11)
        legacy = compile("legacy-scalar-provider", weighted_lengths("legacy", ["u64"]).replace(
                         b"hepta.hia.program.link-views.v1", b"hepta.hia.program.link-scalar.v1"))
        admit("wrong-profile-metadata", [legacy], 5)

        for name, payload, expected, output_size, scratch_size in malformed_bundles(provider, caller):
            prefix = args.output / ("raw-parser-" + name)
            prefix.with_suffix(".bundle").write_bytes(payload)
            code, output, scratch, memory = gate_call_guarded(gate, payload,
                output_size=output_size, scratch_size=scratch_size)
            prefix.with_suffix(".output").write_bytes(output)
            prefix.with_suffix(".workspace").write_bytes(scratch)
            row = dict(name=name, expected=expected, actual=code, input_sha256=sha(payload),
                       output_sha256=sha(output), scratch_sha256=sha(scratch),
                       output_bytes=output_size, workspace_bytes=scratch_size, memory=memory,
                       mutated_objects_executed=False, refused_output_unchanged=output == b"\xa5" * output_size if expected else None)
            report["malformed_input_observations"].append(row)
            save()
            assert code == expected and (expected == 0 or output == b"\xa5" * output_size), row
            if expected == 0:
                assert output[:8] == b"HIALVO01" and struct.unpack_from("<QQQ", output, 8) == (2, 3, 1)

        length_provider = compile("length-provider", weighted_lengths("length_provider", VIEWS))
        length_caller_source = call_module("length_caller", "length_provider", VIEWS)
        length_caller = compile("length-caller", length_caller_source)
        for control, expected_code in (("wrong-contract", 5), ("wrong-view-type", 8), ("overflow-register-lanes", 5),
                                       ("wrong-relocation-addend", 7), ("wrong-metadata-call-count", 7),
                                       ("wrong-call-length", 0), ("wrong-export-length", 0), ("skip-import-loans", None)):
            directory = args.output / ("compiler-source-" + control)
            authored = subprocess.run([sys.executable, "-I", "-S", "-B", str(ROOT / "tools/hia_link_views_overlay.py"),
                "--root", str(args.root.resolve()), "--output", str(directory), "--control", control],
                capture_output=True, timeout=120)
            (args.output / (control + ".author.stdout")).write_bytes(authored.stdout)
            (args.output / (control + ".author.stderr")).write_bytes(authored.stderr)
            assert authored.returncode == 0, authored.stderr.decode(errors="replace")
            producer = args.kernel_compiler_dir.resolve() / "compiler-rebuilt-2"
            seed = (directory / "candidate-seed.hepta").read_bytes()
            generated = subprocess.run([str(producer)], input=seed, env={"PATH": ""}, capture_output=True, timeout=120)
            (args.output / (control + ".compiler.stdout")).write_bytes(generated.stdout)
            (args.output / (control + ".compiler.stderr")).write_bytes(generated.stderr)
            assert generated.returncode == 0 and generated.stdout[:4] == b"\x7fELF"
            bad_compiler = args.output / (control + ".compiler")
            bad_compiler.write_bytes(generated.stdout)
            bad_compiler.chmod(0o755)
            row = dict(name=control, seed_sha256=sha(seed), compiler_sha256=sha(generated.stdout),
                       producer_sha256=sha(producer.read_bytes()), compiler_source_authored_as_hia=True,
                       subject_machine_code_emitted_by_native_hia=True, machine_code_patched=False)
            report["native_compiler_controls"].append(row)
            if control == "skip-import-loans":
                subjects = []
                for name in ("parent-while-reborrow-live", "read-mutable-same-root"):
                    subject = compile(control + "-" + name, refusals[name], selected=bad_compiler)
                    subjects.append(dict(name=name, subject_sha256=sha(subject.read_bytes())))
                row.update(original_compiler_refuses=True, broken_compiler_incorrectly_accepts=True,
                           subjects=subjects, unsafe_subject_executed=False)
            elif control in ("wrong-call-length", "wrong-export-length"):
                wrong_provider = control == "wrong-export-length"
                raw = weighted_lengths("length_provider", VIEWS) if wrong_provider else length_caller_source
                subject = compile(control, raw, selected=bad_compiler)
                objects = [subject, length_caller] if wrong_provider else [length_provider, subject]
                admit(control, objects, 0)
                lib, function, receipt = linked(args.output / (control + "-linked"), objects, "length_caller", VIEWS)
                row.update(structural_gate_accepts=True, linked=receipt,
                           bad_transport_detected=observe_views(function, VIEWS, [b"a" * 3, b"b" * 5, b"c" * 7], 67,
                                                                expect_match=False, guard_end=True))
            else:
                raw = caller_source
                original = caller
                if control == "wrong-view-type":
                    raw, original = provider_source, provider
                elif control == "overflow-register-lanes":
                    raw = weighted_lengths("overflow_provider", ["u64"] * 6)
                    original = compile("overflow-original", raw)
                subject = compile(control, raw, selected=bad_compiler)
                assert elf(subject.read_bytes())["sections"][".text"]["data"] == elf(original.read_bytes())["sections"][".text"]["data"]
                objects = [subject, caller] if control == "wrong-view-type" else [provider, subject]
                if control == "overflow-register-lanes":
                    objects = [subject]
                admit(control, objects, expected_code)
                row.update(expected_gate_code=expected_code, subject_text_unchanged=True,
                           subject_sha256=sha(subject.read_bytes()))
            save()

        result = subprocess.run([sys.executable, "-I", "-S", "-B", str(ROOT / "tests/test_hia_link_views_legacy.py"),
            "--core-compiler", str(args.core_compiler.resolve()), "--scalar-compiler-dir", str(args.scalar_compiler_dir.resolve()),
            "--compiler", str(compiler), "--output", str(args.output / "legacy")], capture_output=True, timeout=300)
        (args.output / "legacy.stdout").write_bytes(result.stdout)
        (args.output / "legacy.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        legacy_report = json.loads((args.output / "legacy/report.json").read_bytes())
        assert legacy_report["status"] == "PASS"
        report["legacy"] = dict(report_sha256=sha((args.output / "legacy/report.json").read_bytes()),
                                cases=len(legacy_report["rows"]), all_recorded_outputs_and_refusals_identical=True)
        assert {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths} == frozen
        assert tool_identities(args) == identities and bootstrap.validate_upstream(args.root) == upstream
        assert bootstrap.validate_compiler(args.compiler_dir) == qualification
        assert kernel_bootstrap.validate_compiler(args.kernel_compiler_dir) == producer_qualification
        assert scalar_bootstrap.validate_compiler(args.scalar_compiler_dir) == scalar_qualification
        report.update(status="PASS", inputs_and_tools_reread_unchanged=True,
                      actual_cross_object_view_abi_qualified=True, tracked_root_mutable_alias_refusal=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps(dict(status=report["status"], compiler_refusals=len(report["compiler_refusals"]),
                         gate_observations=len(report["gate_observations"]), call_profiles=len(report["actual_calls"]),
                         actual_calls=sum(len(r["observations"]) for r in report["actual_calls"]),
                         native_compiler_controls=len(report["native_compiler_controls"]),
                         malformed_input_observations=len(report["malformed_input_observations"]), guest_executions=0)))


if __name__ == "__main__":
    main()
