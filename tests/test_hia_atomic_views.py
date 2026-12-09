#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the isolated shared-atomic-view native compiler and contract-2 gate."""
from __future__ import annotations
import argparse
import ctypes as C
import json
from pathlib import Path
import resource
import shutil
import signal
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_atomic_views as bootstrap
import bootstrap_hia_link_views as old_bootstrap
import bootstrap_hia_kernel as kernel_bootstrap
import hia_atomic_prelink as native_gate
import hia_atomic_views_support as support
import hia_atomic_views_overlay as overlay
import author_hia_atomic_prelink as gate_author
from hia_link_scalar_support import elf, sha, run, load_gate as load_unlocked_gate
from hia_link_views_support import module as old_module, gate_call_guarded
from test_hia_link_scalar import compile_object
from test_hia_link_views import refusal_sources as old_refusals

PARAMETERS = ["atomicbuf", "usize", "u64", "u64"]


def save_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def observe_compare(function, *, initial, expected, desired, offset=8, side="end", alias=False, tail=False):
    payload = bytearray(struct.pack("<4Q", 0xBADDCAFE12345678, 0x123456789ABCDEF0, 0xABCD, 0xFFFF))
    struct.pack_into("<Q", payload, offset, initial)
    view = support.ExactGuardedView(payload, side=side)
    try:
        arguments = [view.address, view.length, offset, expected, desired] + ([2] if tail else [])
        observed = support.isolated_call(function, arguments)
        after = desired if initial == expected else initial
        value = initial
        if alias:
            value = initial ^ after
            if after == expected:
                after = expected
        target = bytearray(payload); struct.pack_into("<Q", target, offset, after)
        assert observed == dict(signal=None, exit=0, value=value), (observed, initial, expected, desired)
        memory = view.check(bytes(target))
        return dict(initial=initial, expected=expected, desired=desired, offset=offset, side=side,
                    matched=initial==expected, observed=observed, memory=memory, alias=alias, tail=tail)
    finally:
        view.close()


def observe_lanes(function, parameters, *, alias=False, side="end"):
    views, arguments, expected = [], [], 0
    payload = struct.pack("<2Q", 0xBADDCAFE, support.SEED)
    seen_views = 0
    try:
        for i, typ in enumerate(parameters):
            if typ == "atomicbuf":
                if not alias or not views:
                    views.append(support.ExactGuardedView(payload, side=side))
                view = views[0] if alias else views[-1]
                arguments.extend((view.address, view.length))
                value = support.DESIRED if alias and seen_views else support.SEED
                seen_views += 1
            else:
                value = (1 << (33 + i)) + i * 127 + 19
                arguments.append(value)
            expected = (expected + value * support.WEIGHTS[i]) & support.MAX
        observed = support.isolated_call(function, arguments)
        assert observed == dict(signal=None, exit=0, value=expected), (parameters, alias, observed, expected)
        memories = [view.check(struct.pack("<2Q", 0xBADDCAFE, support.DESIRED)) for view in views]
        return dict(parameters=list(parameters), aliased=alias, side=side, result=observed, expected=expected, memories=memories)
    finally:
        for view in views: view.close()


def guard_cases(view):
    p = view.address
    return {
        "minimum-zero": (p, 0, 0), "minimum-seven": (p, 7, 0),
        "length-nine": (p, 9, 0), "length-fifteen": (p, 15, 0),
        "unaligned-pointer": (p + 1, 16, 0), "unaligned-offset": (p, 16, 1),
        "one-past-range": (p, 8, 8), "past-range": (p, 16, 24),
        "offset-u64-high": (p, 16, 1 << 63), "offset-u64-last-aligned": (p, 16, support.MAX - 7),
        "wrap-with-mapped-base": (p, support.MAX - 7, 0),
        "exact-exclusive-end-wrap": (support.MAX - 7, 8, 0),
        "large-base-plus-offset-wrap": (support.MAX - 15, 32, 16),
        "inaccessible-empty": (view.accessible + view.size, 0, 0),
        "inaccessible-end-range": (view.accessible + view.size, 8, 8),
    }


def observe_guard(function, name, *, tail=False, require_trap=True):
    payload = struct.pack("<8Q", *range(8))
    view = support.ExactGuardedView(payload, side="end")
    try:
        pointer, length, offset = guard_cases(view)[name]
        observed = support.isolated_call(function, [pointer, length, offset, support.MAX, 0xBADDCAFE] + ([2] if tail else []))
        if require_trap:
            assert observed == dict(signal=signal.SIGILL, exit=None, value=None), (name, observed)
        memory = view.check(payload)
        return dict(name=name, pointer=pointer, length=length, offset=offset, observed=observed,
                    expected_signal=signal.SIGILL, correct_trap=observed["signal"]==signal.SIGILL, memory=memory)
    finally:
        view.close()


def compile_entry(compiler, candidate, directory):
    directory.mkdir(parents=True, exist_ok=False)
    source = candidate.read_bytes().replace(b" selfhost_exec\n", b" selfhost_elf\n", 1)
    result = subprocess.run([str(compiler)], input=source, env={"PATH":""}, capture_output=True, timeout=120)
    (directory / "compiler-entry.hepta").write_bytes(source)
    (directory / "compiler-entry.stdout").write_bytes(result.stdout)
    (directory / "compiler-entry.stderr").write_bytes(result.stderr)
    assert result.returncode == 0 and result.stdout[:4] == b"\x7fELF"
    obj, shared = directory / "compiler-entry.o", directory / "compiler-entry.so"
    obj.write_bytes(result.stdout)
    assert not run(["nm", "-u", str(obj)]).strip()
    run(["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), str(obj)])
    text = elf(result.stdout)["sections"][".text"]["data"]
    assert text == elf(shared.read_bytes())["sections"][".text"]["data"]
    library = C.CDLL(str(shared))
    function = library.f0
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    assert C.string_at(C.cast(function, C.c_void_p).value, len(text)) == text
    function._keep = library
    return function, dict(source_sha256=sha(source), object_sha256=sha(result.stdout),
                          shared_sha256=sha(shared.read_bytes()), complete_loaded_text_sha256=sha(text),
                          complete_loaded_text_unchanged=True)


def dirty_workspace(function, compiler, directory, *, detect_control=False):
    directory.mkdir(parents=True, exist_ok=False)
    old = old_module("old_length", ["readbuf"], "usize", "  length:usize = buffer.len(a0)\n  ret(length)\n", effects="read")
    old_atomic = support.refusals()["old-header-type-only-link-views"]
    rows = []
    detected = False
    cases = [("new-atomic", support.compare_source(), True), ("old-after-new", old, True),
             ("old-header-atomic-refused", old_atomic, False), ("new-after-failure", support.compare_source(), True),
             ("new-forged-descriptor", support.refusals()["const-descriptor"], False), ("old-after-refusal", old, True)]
    for side in ("start", "end"):
        workspace = support.ExactGuardedView(b"\xa5" * (2 << 20), side=side)
        try:
            for name, source, accepted in cases:
                original = subprocess.run([str(compiler)], input=source, env={"PATH":""}, capture_output=True, timeout=60)
                assert original.returncode == (0 if accepted else 2)
                src = support.ExactGuardedView(source, readonly=True, side=side)
                out = support.ExactGuardedView(b"\x5a" * (1 << 20), side=side)
                try:
                    before = workspace.observed()
                    code = int(function(src.address, src.length, out.address, out.length, workspace.address, workspace.length))
                    result = out.observed()[out.offset:out.offset+out.length]
                    same = (code == len(original.stdout) and result[:code] == original.stdout and result[code:] == b"\x5a" * (out.length-code)) if accepted else code == 0xffffffff
                    detected |= not same
                    if not detect_control: assert same, (name, code, len(original.stdout))
                    src.check(source)
                    for view in (workspace, out):
                        assert view.observed()[:view.offset] == view.initial[:view.offset]
                        assert view.observed()[view.offset+view.length:] == view.initial[view.offset+view.length:]
                    rows.append(dict(name=name, side=side, accepted=accepted, code=code, same_as_locked_cli=same,
                                     source_sha256=sha(source), output_sha256=sha(result),
                                     before_workspace_sha256=sha(before), after_workspace_sha256=sha(workspace.observed()),
                                     compiler_error=struct.unpack_from("<Q", workspace.observed(), workspace.offset+40)[0],
                                     reused_dirty_workspace=True, guards_unchanged=True))
                finally:
                    src.close(); out.close()
        finally:
            workspace.close()
    assert detected == detect_control
    save_json(directory / "report.json", rows)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "compiler-dir", "views-compiler-dir", "kernel-compiler-dir", "core-compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items(): setattr(args, name, value.resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    compiler = args.compiler_dir / "compiler-rebuilt-2"
    old_compiler = args.views_compiler_dir / "compiler-rebuilt-2"
    producer = args.kernel_compiler_dir / "compiler-rebuilt-2"
    qualification = bootstrap.validate_compiler(args.compiler_dir)
    previous = old_bootstrap.validate_compiler(args.views_compiler_dir)
    producer_receipt = kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)
    upstream = bootstrap.validate_upstream(args.root)
    paths = set(bootstrap.input_paths()) | {Path(__file__), ROOT / "tests/hia_atomic_views_support.py",
                                         ROOT / "tools/hia_atomic_prelink.py", ROOT / "src/atomic_shared_counter.hepta",
                                         ROOT / "src/kernel.hepta", ROOT / "src/vfs_open_owner.hepta",
                                         ROOT / "src/vfs_iovec.hepta", ROOT / "src/x86_vfs_scalar_syscalls.hepta"}
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file(): paths.add(path)
    frozen = {str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in sorted(paths)}
    for path in paths:
        target = args.output / "inputs" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
    tools = {"compiler":compiler, "old_views_compiler":old_compiler, "producer":producer,
             "core":args.core_compiler, "python":Path(sys.executable).resolve()}
    for name in ("ld", "nm", "objdump"):
        tools[name] = Path(shutil.which(name)).resolve()
    ids = {name:dict(path=str(path),sha256=sha(path.read_bytes())) for name,path in tools.items()}
    report = dict(schema="heptakernel.native-hia-atomic-views.v1", status="FAIL", full_linux_acceptance="HOLD",
                  compiler_qualification=qualification, old_views_qualification=previous,
                  native_producer_qualification=producer_receipt, upstream=upstream, tools=ids,
                  source_inputs=frozen, guest_executions=0, shared_type=17, metadata_contract=2,
                  ordinary_buffers_in_atomic_profile=False, old_loan_rules_unchanged=True,
                  kernel_initialization_publication_reclamation_bridge="OPEN", objects=[], refusals=[],
                  admitted_bundles=[], calls=[], guards=[], legacy=[], gate_cases=[], controls=[], gate_controls=[])
    hashes = {}
    libraries = []

    def save(): save_json(args.output / "report.json", report)

    def compile(name, source, *, selected=compiler, accepted=True, directory=args.output):
        obj, receipt = compile_object(directory, name, source, compiler=selected, accepted=accepted)
        report["objects" if accepted else "refusals"].append(receipt)
        if accepted: hashes[obj.resolve()] = receipt["output_sha256"]
        save()
        return obj

    def linked(name, objects, symbol, parameters):
        function, receipt = support.admitted_link(args.output / name, gate, objects, hashes, symbol, parameters)
        report["admitted_bundles"].append(dict(name=name, **receipt)); save()
        libraries.append(function)
        return function

    def gate_case(name, raw, *, selected=None, accepted=False, record=True):
        code, answer, workspace, memory = gate_call_guarded(gate if selected is None else selected, raw)
        directory = args.output / "gate-cases"; directory.mkdir(exist_ok=True)
        (directory / (name + ".input")).write_bytes(raw)
        (directory / (name + ".output")).write_bytes(answer)
        (directory / (name + ".workspace")).write_bytes(workspace)
        row = dict(name=name, code=code, accepted=code==0, input_sha256=sha(raw), output_sha256=sha(answer),
                   workspace_sha256=sha(workspace), memory=memory, refused_output_unchanged=answer==b"\xa5"*256 if code else None)
        if record: report["gate_cases"].append(row); save()
        assert (code == 0) == accepted and (code == 0 or answer == b"\xa5"*256), row
        return row

    try:
        gate_dir = args.output / "gate"; gate_dir.mkdir()
        gate_library, gate, gate_receipt = native_gate.load_gate(gate_dir, args.core_compiler)
        libraries.append(gate_library); report["gate_qualification"] = gate_receipt
        authored_dir = args.output / "gate-authored"
        result = subprocess.run([sys.executable,"-I","-S","-B",str(ROOT / "tools/author_hia_atomic_prelink.py"),
                                 "--root",str(args.root),"--output",str(authored_dir)], capture_output=True, timeout=120)
        (args.output / "gate-authoring.stdout").write_bytes(result.stdout)
        (args.output / "gate-authoring.stderr").write_bytes(result.stderr)
        assert result.returncode == 0 and (authored_dir / "prelink.hepta").read_bytes() == native_gate.SOURCE.read_bytes()
        report["gate_source_reproduced_exactly"] = True; save()
        for name, source in support.refusals().items(): compile("refuse-" + name, source, accepted=False)

        counter = compile("counter", (ROOT / "src/atomic_shared_counter.hepta").read_bytes())
        compare = linked("counter-linked", [counter], "native_atomic_compare", PARAMETERS)
        shared = args.output / "counter-linked/native_atomic_compare.so"
        increment = support.bind(shared, "native_atomic_increment", ["atomicbuf","usize"])
        store_then_load = support.bind(shared, "native_atomic_store_then_load", ["atomicbuf","atomicbuf"])
        disassembly = run(["objdump","-dr",str(counter)])
        (args.output / "counter.disassembly").write_bytes(disassembly)
        assert disassembly.count(b"lock cmpxchg") == 4
        report["counter_disassembly_sha256"] = sha(disassembly)
        values = (0,1,0xffffffff,0x100000000,1<<63,support.MAX,support.SEED,support.DESIRED)
        for side in ("start","end"):
            for offset in (0,8,24):
                for value in values:
                    for success in (False,True):
                        expected = value if success else value ^ 0x8000000000000001
                        desired = value ^ 0xDEADBEEF01234567
                        report["calls"].append(dict(name="compare",**observe_compare(compare,initial=value,expected=expected,desired=desired,offset=offset,side=side)))
        save()
        guard_view = support.ExactGuardedView(bytes(64))
        guard_names = list(guard_cases(guard_view)); guard_view.close()
        for name in guard_names: report["guards"].append(observe_guard(compare,name))
        save()
        helper = compile("helper", support.compare_source("atomic_helper"))
        transport_objects = {}
        for kind in ("edge","internal","import","tail","alias"):
            symbol, parameters, source = support.transport(kind)
            obj = compile("transport-"+kind,source); transport_objects[kind] = obj
            function = linked("transport-"+kind+"-linked", [helper,obj] if kind=="import" else [obj],symbol,parameters)
            for side in ("start","end"):
                report["calls"].append(dict(name=kind,**observe_compare(function,initial=support.SEED,expected=support.SEED,desired=support.DESIRED,side=side,alias=kind=="alias",tail=kind=="tail")))
            report["guards"].append(dict(transport=kind,**observe_guard(function,"one-past-range",tail=kind=="tail")))
        save()
        for index, parameters in enumerate(support.register_shapes()):
            if "atomicbuf" not in parameters: continue
            provider = compile(f"lane-{index}-provider",support.lane_source(parameters))
            caller = compile(f"lane-{index}-caller",support.lane_caller(parameters))
            function = linked(f"lane-{index}-linked",[provider,caller],"atomic_lane_caller",parameters)
            for alias in (False,True):
                for side in ("start","end"):
                    report["calls"].append(dict(name=f"lane-{index}",**observe_lanes(function,parameters,alias=alias,side=side)))
        save()
        report["contention"] = [support.compete(increment,args.output/"contention-zero"),
                                support.compete(increment,args.output/"contention-wrap",initial=support.MAX-10000)]
        report["ordering"] = support.ordering(store_then_load,args.output/"ordering")
        save()

        # The new compiler preserves exact output/refusal behavior of old
        # Core/scalar/view source; it does not replace the separate subviews
        # or disjoint compiler profiles.
        legacy_sources = [old_module("old_read",["readbuf"],"usize","  n:usize = buffer.len(a0)\n  ret(n)\n",effects="read"),
                          old_module("old_mut",["mutbuf"],"u64",'  value:u8 = const() {"value":3}\n  _ = buffer.fill(a0,value)\n  result:u64 = const() {"value":0}\n  ret(result)\n',effects="write")]
        for name in ("src/kernel.hepta","src/vfs_open_owner.hepta","src/vfs_iovec.hepta","src/x86_vfs_scalar_syscalls.hepta"):
            legacy_sources.append((ROOT/name).read_bytes())
        legacy_sources += list(old_refusals().values())
        for index, source in enumerate(legacy_sources):
            old_run = subprocess.run([str(old_compiler)],input=source,env={"PATH":""},capture_output=True,timeout=60)
            new_run = subprocess.run([str(compiler)],input=source,env={"PATH":""},capture_output=True,timeout=60)
            assert (old_run.returncode,old_run.stdout,old_run.stderr)==(new_run.returncode,new_run.stdout,new_run.stderr),(index,old_run.returncode,new_run.returncode)
            for name,data in (("source",source),("old.stdout",old_run.stdout),("new.stdout",new_run.stdout),("old.stderr",old_run.stderr),("new.stderr",new_run.stderr)):
                (args.output/f"legacy-{index}.{name}").write_bytes(data)
            report["legacy"].append(dict(index=index,source_sha256=sha(source),exit=new_run.returncode,output_sha256=sha(new_run.stdout),exact_old_compiler_match=True))
        # This fixture exercises reuse of the exact same guarded private
        # workspace across new/old headers and failures.
        entry, entry_receipt = compile_entry(compiler,args.compiler_dir/"candidate/candidate-self.hepta",args.output/"compiler-entry")
        report["compiler_entry"] = entry_receipt
        report["workspace_reuse"] = dirty_workspace(entry,compiler,args.output/"workspace-reuse")
        save()

        provider_raw = helper.read_bytes()
        parsed = elf(provider_raw); abi_at = parsed["sections"][".hia.abi"]["offset"]
        def alter(offset,value,size=8):
            raw = bytearray(provider_raw);raw[offset:offset+size] = value.to_bytes(size,"little");return bytes(raw)
        malformed = {
            "contract-one":alter(abi_at+32+312,1), "contract-zero":alter(abi_at+32+312,0),
            "ordinary-mut":alter(abi_at+32+40,7), "ordinary-read":alter(abi_at+32+40,6),
            "unknown-type":alter(abi_at+32+40,18), "returned-view":alter(abi_at+32+24,17),
            "privilege-effect":alter(abi_at+32+32,62), "alloc-effect":alter(abi_at+32+32,47),
            "unknown-effect":alter(abi_at+32+32,110), "metadata-version":alter(abi_at+8,2),
            "old-magic":alter(abi_at,int.from_bytes(b"HIALVW01","little")),
        }
        wide = bytearray(provider_raw)
        for i in range(4):struct.pack_into("<Q",wide,abi_at+32+40+i*8,17)
        malformed["too-many-words"] = bytes(wide)
        for name,raw in malformed.items(): gate_case(name,support.bundle([raw]))
        gate_case("truncated",support.bundle([provider_raw])[:-1])
        gate_case("trailing",support.bundle([provider_raw])+b"x")
        gate_case("duplicate-export",support.bundle([provider_raw,provider_raw]))
        gate_case("unresolved",support.bundle([transport_objects["import"].read_bytes()]))
        call_raw = transport_objects["import"].read_bytes()
        relocation = elf(call_raw)["sections"][".rela.text"]["offset"]
        altered_call = bytearray(call_raw);struct.pack_into("<q",altered_call,relocation+16,-3)
        gate_case("relocation-addend",support.bundle([provider_raw,bytes(altered_call)]))
        mismatch = bytearray(provider_raw);struct.pack_into("<Q",mismatch,abi_at+32+40+2*8,2)
        gate_case("signature-mismatch",support.bundle([bytes(mismatch),call_raw]))
        gate_case("valid-import",support.bundle([provider_raw,call_raw]),accepted=True)
        old_object = compile("old-gate-provider",legacy_sources[0],selected=old_compiler)
        gate_case("old-view-object",support.bundle([old_object.read_bytes()]))
        for source in ("src/hia_view_prelink.hepta","src/hia_view_prelink24.hepta"):
            directory=args.output/Path(source).stem;directory.mkdir()
            library,old_gate,receipt=load_unlocked_gate(directory,ROOT/source,args.core_compiler);libraries.append(library)
            report.setdefault("old_gate_bindings",[]).append(receipt)
            gate_case(Path(source).stem+"-new-envelope",support.bundle([provider_raw]),selected=old_gate)
            gate_case(Path(source).stem+"-old-envelope",b"HIALVS01"+support.bundle([provider_raw])[8:],selected=old_gate)
        tiny=[]
        for i in range(17):
            tiny.append(compile(f"capacity-{i}",support.module(f"capacity_{i}",[],"u64",support.constant("value",i,"u64")+"  ret(value)\n",effects="")))
        gate_case("sixteen-objects",support.bundle([p.read_bytes() for p in tiny[:16]]),accepted=True)
        gate_case("seventeen-objects",support.bundle([p.read_bytes() for p in tiny]))
        save()
        for control in overlay.CONTROLS:
            directory = args.output / ("control-" + control); directory.mkdir()
            authored = directory / "authoring"
            result = subprocess.run([sys.executable,"-I","-S","-B",str(ROOT / "tools/hia_atomic_views_overlay.py"),
                                     "--root",str(args.root),"--output",str(authored),"--control",control],
                                    capture_output=True,timeout=120)
            (directory / "authoring.stdout").write_bytes(result.stdout)
            (directory / "authoring.stderr").write_bytes(result.stderr)
            assert result.returncode == 0,(control,result.stderr.decode(errors="replace"))
            control_source = (authored / "candidate-seed.hepta").read_bytes()
            made = subprocess.run([str(producer)],input=control_source,env={"PATH":""},capture_output=True,timeout=120)
            (directory / "compiler.stdout").write_bytes(made.stdout)
            (directory / "compiler.stderr").write_bytes(made.stderr)
            assert made.returncode == 0 and made.stdout[:4]==b"\x7fELF" and sha(made.stdout)!=qualification["compiler_sha256"]
            mutated = directory / "compiler";mutated.write_bytes(made.stdout);mutated.chmod(0o755)
            row = dict(name=control,compiler_source_sha256=sha(control_source),compiler_sha256=sha(made.stdout),
                       producer_sha256=sha(producer.read_bytes()),compiler_returned_normally=True,detected=False)
            report["controls"].append(row);save()
            if control == "skip-profile-reset":
                entry_control, receipt = compile_entry(mutated,authored/"candidate-self.hepta",directory/"entry")
                rows = dirty_workspace(entry_control,compiler,directory/"workspace",detect_control=True)
                row.update(detected=True,entry=receipt,workspace_observations=rows)
            elif control == "wrong-contract":
                obj = compile("subject",support.compare_source(),selected=mutated,directory=directory)
                row.update(detected=True,gate=gate_case("control-wrong-contract",support.bundle([obj.read_bytes()])))
            elif control == "unlocked-cas":
                obj = compile("subject",(ROOT/"src/atomic_shared_counter.hepta").read_bytes(),selected=mutated,directory=directory)
                linked("control-unlocked-linked",[obj],"native_atomic_compare",PARAMETERS)
                function = support.bind(args.output/"control-unlocked-linked/native_atomic_compare.so","native_atomic_increment",["atomicbuf","usize"])
                row.update(contention=support.compete(function,directory/"race",count=50000,expect_correct=False),detected=True,
                           subject_returned_normally=True)
            else:
                kind = {"wrong-call-length":"import","wrong-internal-length":"internal","wrong-edge-length":"edge","wrong-tail-length":"tail"}.get(control)
                if kind:
                    symbol, parameters, source = support.transport(kind)
                else:
                    symbol, parameters, source = "atomic_compare", PARAMETERS, support.compare_source()
                obj = compile("subject",source,selected=mutated,directory=directory)
                function = linked("control-"+control+"-linked",[helper,obj] if kind=="import" else [obj],symbol,parameters)
                guards = {"skip-pointer-alignment":"unaligned-pointer", "skip-length-alignment":"length-nine",
                          "skip-minimum-length":"minimum-zero", "skip-pointer-wrap":"wrap-with-mapped-base",
                          "skip-offset-alignment":"unaligned-offset", "skip-range":"one-past-range",
                          "wrong-call-length":"one-past-range", "wrong-export-length":"one-past-range",
                          "wrong-internal-length":"one-past-range", "wrong-edge-length":"one-past-range",
                          "wrong-tail-length":"one-past-range"}
                if control in guards:
                    observation=observe_guard(function,guards[control],tail=kind=="tail",require_trap=False)
                    assert observation["observed"]["exit"]==0 and not observation["correct_trap"],observation
                    row.update(detected=True,guard=observation,subject_returned_normally=True)
                else:
                    payload=struct.pack("<4Q",0xBADDCAFE,support.SEED,0x12345678,0x87654321)
                    view=support.ExactGuardedView(payload,side="end")
                    try:
                        observed=support.isolated_call(function,[view.address,view.length,8,support.SEED,support.DESIRED])
                        actual=view.observed();expected=bytearray(view.initial)
                        struct.pack_into("<Q",expected,view.offset+8,support.DESIRED)
                        assert observed["exit"]==0
                        assert observed["value"]!=support.SEED or actual!=bytes(expected)
                        assert actual[:view.offset+8]==view.initial[:view.offset+8]
                        assert actual[view.offset+16:]==view.initial[view.offset+16:]
                        row.update(detected=True,subject_returned_normally=True,observed=observed,expected_old=support.SEED,
                                   actual_memory_sha256=sha(actual),expected_memory_sha256=sha(bytes(expected)),
                                   actual_cell=struct.unpack_from("<Q",actual,view.offset+8)[0],expected_cell=support.DESIRED,
                                   complete_guard_bytes_unchanged=True)
                    finally:
                        view.close()
            save()
        for control in gate_author.CONTROLS:
            directory=args.output/("gate-control-"+control);directory.mkdir()
            authored=directory/"authoring"
            result=subprocess.run([sys.executable,"-I","-S","-B",str(ROOT/"tools/author_hia_atomic_prelink.py"),
                                   "--root",str(args.root),"--output",str(authored),"--control",control],capture_output=True,timeout=120)
            (directory/"authoring.stdout").write_bytes(result.stdout);(directory/"authoring.stderr").write_bytes(result.stderr)
            assert result.returncode==0,(control,result.stderr.decode(errors="replace"))
            library,wrong_gate,receipt=load_unlocked_gate(directory,authored/"prelink.hepta",args.core_compiler);libraries.append(library)
            case={"permit-ordinary-view":"ordinary-mut","skip-contract":"contract-one","one-word-atomic":"too-many-words","permit-privilege":"privilege-effect"}[control]
            observation=gate_case("gate-control-"+control,support.bundle([malformed[case]]),selected=wrong_gate,accepted=True)
            assert receipt["source_sha256"]!=gate_receipt["source_sha256"] and receipt["object_sha256"]!=gate_receipt["object_sha256"]
            report["gate_controls"].append(dict(name=control,native_gate=receipt,observation=observation,detected=True,normally_returned_wrong_acceptance=True))
            save()
        assert len(report["controls"])==len(overlay.CONTROLS) and all(r["detected"] for r in report["controls"])
        assert len(report["gate_controls"])==len(gate_author.CONTROLS)
        assert {str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in paths} == frozen
        assert {name:sha(path.read_bytes()) for name,path in tools.items()} == {name:row["sha256"] for name,row in ids.items()}
        assert bootstrap.validate_upstream(args.root) == upstream
        bootstrap.validate_compiler(args.compiler_dir)
        report.update(status="PASS", source_and_tools_reread_unchanged=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({"status":report["status"],"native_calls":len(report["calls"]),"refusals":len(report["refusals"]),
                      "guards":len(report["guards"]),"legacy":len(report["legacy"]),"gate_cases":len(report["gate_cases"]),
                      "compiler_controls":len(report["controls"]),"gate_controls":len(report["gate_controls"])}))


if __name__ == "__main__":
    main()
